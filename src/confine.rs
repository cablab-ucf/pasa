//! The sync process sees only `store/v/` and `net/`. Its parent has no socket.

use std::path::{Path, PathBuf};
use std::process::Command;

/// TLS roots named by the environment: public, so readable.
fn certs() -> Vec<PathBuf> {
    let vars = ["SSL_CERT_FILE", "SSL_CERT_DIR", "NIX_SSL_CERT_FILE"];
    let set = vars.iter().filter_map(std::env::var_os);
    set.flat_map(|v| std::env::split_paths(&v).collect::<Vec<_>>()).collect()
}

pub fn command(dir: &Path, exe: &Path, args: &[&str]) -> Command {
    #[cfg(target_os = "macos")]
    if let Some(profile) = profile(dir, exe) {
        let mut c = Command::new("/usr/bin/sandbox-exec");
        c.arg("-p").arg(profile).arg(exe).args(args);
        c.env("PASA_SANDBOX", "1").env("PASA_DIR", dir);
        return c;
    }
    let mut c = Command::new(exe);
    c.args(args).env("PASA_DIR", dir);
    c
}

/// How far [`confine`] went.
#[derive(PartialEq, Debug)]
pub enum Confined {
    Fully,
    /// What this kernel lacks.
    Partly(String),
    No,
}

/// Call before any socket. No signals, abstract sockets or (ABI 9) unix
/// sockets by path but `unix` itself; on Linux without `unix`, seccomp
/// refuses new unix sockets on any kernel, whatever Landlock managed.
#[cfg(any(target_os = "linux", target_os = "android"))]
pub fn confine(dir: &Path, unix: Option<&Path>) -> anyhow::Result<Confined> {
    #[cfg(target_os = "linux")]
    let seccomp = unix.is_none().then(no_unix_sockets).and_then(Result::err);
    #[cfg(not(target_os = "linux"))]
    let seccomp: Option<anyhow::Error> = None;
    let lock = landlock(dir, unix);
    let lacks = |what: String| match &seccomp {
        Some(e) => format!("{what}; unix sockets stay open ({e:#})"),
        None => what,
    };
    Ok(match lock? {
        landlock::RulesetStatus::FullyEnforced if seccomp.is_none() => {
            Confined::Fully
        }
        landlock::RulesetStatus::FullyEnforced => {
            Confined::Partly(lacks(String::new()))
        }
        // What is left open, not what Landlock lacks: unix sockets by path
        // are seccomp's when it applies.
        landlock::RulesetStatus::PartiallyEnforced => {
            use landlock::{Access, RulesetAttr};
            let mut gaps = vec![];
            if !has(|r| r.scope(landlock::Scope::from_all(landlock::ABI::V6))) {
                gaps.push("signals and abstract sockets");
            }
            let path = |r: landlock::Ruleset| {
                r.handle_access(landlock::AccessFs::ResolveUnix)
            };
            if unix.is_some() && !has(path) {
                gaps.push("unix sockets by path");
            }
            match gaps.is_empty() && seccomp.is_none() {
                true => Confined::Fully,
                false => Confined::Partly(lacks(format!(
                    "this kernel's Landlock leaves open: {}",
                    gaps.join(", ")
                ))),
            }
        }
        landlock::RulesetStatus::NotEnforced => Confined::No,
    })
}

/// Whether this kernel's Landlock has what `f` asks for (tried, not applied).
#[cfg(any(target_os = "linux", target_os = "android"))]
fn has(
    f: impl FnOnce(
        landlock::Ruleset,
    ) -> Result<landlock::Ruleset, landlock::RulesetError>,
) -> bool {
    use landlock::{CompatLevel, Compatible, Ruleset};
    let r = Ruleset::default().set_compatibility(CompatLevel::HardRequirement);
    f(r).and_then(|r| r.create()).is_ok()
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn landlock(
    dir: &Path,
    unix: Option<&Path>,
) -> anyhow::Result<landlock::RulesetStatus> {
    use landlock::{
        ABI, Access, AccessFs, Ruleset, RulesetAttr, RulesetCreatedAttr, Scope,
        path_beneath_rules,
    };
    let abi = ABI::V9;
    let own = [crate::versions(dir), dir.join("net")];
    own.iter().try_for_each(std::fs::create_dir_all)?;
    let system = [
        "/etc",
        "/usr",
        "/lib",
        "/lib64",
        "/nix/store",
        "/run/current-system",
        "/system",
        "/apex",
        "/vendor",
    ];
    // resolv.conf's folder where its manager rewrites it (systemd-resolved,
    // NetworkManager, resolvconf, netconfig: under /run), else DNS asks
    // public resolvers, which a network may block.
    let dns = std::fs::canonicalize("/etc/resolv.conf").ok();
    let dns = dns.as_deref().and_then(Path::parent);
    let dns =
        dns.filter(|d| d.starts_with("/run") && d.components().count() > 2);
    let s = Ruleset::default()
        .handle_access(AccessFs::from_all(abi))?
        .scope(Scope::from_all(abi))?
        .create()?
        .add_rules(path_beneath_rules(&own, AccessFs::from_all(abi)))?
        .add_rules(path_beneath_rules(system, AccessFs::from_read(abi)))?
        .add_rules(path_beneath_rules(dns, AccessFs::from_read(abi)))?
        .add_rules(path_beneath_rules(certs(), AccessFs::from_read(abi)))?
        .add_rules(path_beneath_rules(unix, AccessFs::ResolveUnix))?
        .restrict_self()?;
    Ok(s.ruleset)
}

/// seccomp: `socket(AF_UNIX)` and io_uring (which makes sockets past it)
/// fail, x32's numbers too; another architecture's calls kill.
#[cfg(target_os = "linux")]
fn no_unix_sockets() -> anyhow::Result<()> {
    use seccompiler::{SeccompAction, SeccompCmpArgLen as Len, SeccompCmpOp};
    use seccompiler::{SeccompCondition, SeccompFilter, SeccompRule};
    let unix = SeccompCondition::new(
        0,
        Len::Dword,
        SeccompCmpOp::Eq,
        libc::AF_UNIX as u64,
    )?;
    let socket =
        || Ok::<_, anyhow::Error>(vec![SeccompRule::new(vec![unix.clone()])?]);
    let x32 = if cfg!(target_arch = "x86_64") { 0x4000_0000 } else { 0 };
    let mut rules = std::collections::BTreeMap::new();
    for n in [0, x32] {
        rules.insert(libc::SYS_socket | n, socket()?);
        rules.insert(libc::SYS_io_uring_setup | n, vec![]);
    }
    let f = SeccompFilter::new(
        rules,
        SeccompAction::Allow,
        SeccompAction::Errno(libc::EACCES as u32),
        std::env::consts::ARCH.try_into()?,
    )?;
    let p: seccompiler::BpfProgram = f.try_into()?;
    seccompiler::apply_filter(&p)?;
    Ok(())
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
pub fn confine(_: &Path, _: Option<&Path>) -> anyhow::Result<Confined> {
    Ok(match std::env::var_os("PASA_SANDBOX") {
        Some(_) => Confined::Fully,
        None => Confined::No,
    })
}

/// Denies user file areas but `v/`, `net/`, the exe and certs; allows the rest.
#[cfg(target_os = "macos")]
fn profile(dir: &Path, exe: &Path) -> Option<String> {
    let at = |p: &Path| {
        let p = std::fs::canonicalize(p).ok()?;
        Some(format!("{:?}", p.to_str()?))
    };
    let own = [crate::versions(dir), dir.join("net")];
    own.iter().try_for_each(std::fs::create_dir_all).ok()?;
    let (v, net, exe) = (at(&own[0])?, at(&own[1])?, at(exe)?);
    let certs: String = certs()
        .iter()
        .filter_map(|c| at(c.as_path()))
        .map(|c| format!(" (subpath {c})"))
        .collect();
    Some(format!(
        "(version 1)(allow default)
         (deny file-read-data file-write*
           (require-all
             (require-any (subpath \"/Users\") (subpath \"/Volumes\")
               (subpath \"/private/var/folders\") (subpath \"/private/tmp\")
               (subpath \"/private/var/root\"))
             (require-not (require-any (subpath {v}) (subpath {net})
               (literal {exe}){certs}))))"
    ))
}

#[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
mod tests {
    use super::*;
    use std::fs;

    /// Runs in the confined child: confinement cannot be undone.
    fn probe(dir: &Path) {
        assert_ne!(confine(dir, None).unwrap(), Confined::No, "not confined");
        #[cfg(target_os = "linux")]
        {
            use std::os::unix::net::UnixDatagram;
            assert!(UnixDatagram::unbound().is_err(), "a unix socket");
            let parent = std::os::unix::process::parent_id() as i32;
            let parent = rustix::process::Pid::from_raw(parent).unwrap();
            let out = rustix::process::test_kill_process(parent);
            assert!(out.is_err(), "a signal out");
            assert!(std::net::UdpSocket::bind("127.0.0.1:0").is_ok(), "udp");
        }
        // Sync still gets through: QUIC, TLS and irnet's sealed channel.
        tokio::runtime::Runtime::new().unwrap().block_on(async {
            use iroh::RelayMode;
            let bind = || {
                let alpn = vec![b"probe".to_vec()];
                irnet::endpoint()
                    .alpns(alpn)
                    .relay_mode(RelayMode::Disabled)
                    .bind()
            };
            let (a, b) = (bind().await.unwrap(), bind().await.unwrap());
            let at = b.addr();
            let srv = tokio::spawn(async move {
                let c = b.accept().await.unwrap().await.unwrap();
                let (_, mut tx, _rx) =
                    irnet::psk::accept(&c, &[&[7; 32]]).await.unwrap();
                tx.send(b"through").await.unwrap();
                tx.finish().await.unwrap();
            });
            let c = a.connect(at, b"probe").await.unwrap();
            let (_tx, mut rx) = irnet::psk::dial(&c, &[7; 32]).await.unwrap();
            assert_eq!(rx.recv(64).await.unwrap(), b"through");
            rx.end().await.unwrap();
            srv.await.unwrap();
        });
        // DNS as the system has it: stat is not confined, a read is.
        let dns = Path::new("/etc/resolv.conf");
        assert!(!dns.exists() || fs::read(dns).is_ok(), "resolv.conf");
        assert!(fs::read(crate::versions(dir).join("x")).is_ok(), "v/");
        assert!(fs::write(dir.join("net/peers"), b"").is_ok(), "net/");
        assert!(fs::read(dir.join("key")).is_err(), "the key file");
        assert!(fs::read(dir.join("dev")).is_err(), "dev");
        assert!(fs::write(dir.join("key"), b"").is_err(), "over the key");
        assert!(fs::read_dir(dir).is_err(), "the store's directory");
        let beside = dir.parent().unwrap().join("beside");
        assert!(fs::read(&beside).is_err(), "a file beside the store");
        if let Some(h) = std::env::home_dir() {
            assert!(fs::read_dir(h).is_err(), "home");
        }
    }

    #[test]
    fn the_network_side_sees_v_and_net_alone() {
        if let Some(d) = std::env::var_os("PASA_PROBE") {
            return probe(Path::new(&d));
        }
        #[cfg(target_os = "linux")]
        if let Some(s) = std::env::var_os("PASA_PROBE_UNIX") {
            // `listen`: pushir's socket, by path.
            let s = Path::new(&s);
            let d = s.parent().unwrap().join("store");
            assert_ne!(
                confine(&d, Some(s)).unwrap(),
                Confined::No,
                "not confined"
            );
            assert!(std::os::unix::net::UnixStream::connect(s).is_ok());
            return;
        }
        let d = crate::tests::dir("confine").join("store");
        fs::create_dir_all(crate::versions(&d)).unwrap();
        fs::write(crate::versions(&d).join("x"), b"age").unwrap();
        fs::write(d.join("key"), b"sealed").unwrap();
        fs::write(d.join("dev"), b"sealed").unwrap();
        fs::write(d.parent().unwrap().join("beside"), b"mine").unwrap();
        let exe = std::env::current_exe().unwrap();
        let name = "confine::tests::the_network_side_sees_v_and_net_alone";
        let mut c = command(&d, &exe, &["--exact", name, "--nocapture"]);
        let o = c.env("PASA_PROBE", &d).output().unwrap();
        let said = String::from_utf8_lossy(&o.stdout).to_string()
            + &String::from_utf8_lossy(&o.stderr);
        assert!(o.status.success(), "{said}");
        assert!(said.contains("1 passed"), "{said}");
        #[cfg(target_os = "linux")]
        {
            let s = d.parent().unwrap().join("sock");
            let _l = std::os::unix::net::UnixListener::bind(&s).unwrap();
            let mut c = command(&d, &exe, &["--exact", name, "--nocapture"]);
            let o = c.env("PASA_PROBE_UNIX", &s).output().unwrap();
            let said = String::from_utf8_lossy(&o.stdout).to_string()
                + &String::from_utf8_lossy(&o.stderr);
            assert!(o.status.success() && said.contains("1 passed"), "{said}");
        }
    }
}
