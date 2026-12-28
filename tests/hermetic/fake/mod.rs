//! A fake internet on loopback and a resolver pointed at it.
//!
//! [`lab`] starts both. The standard world, which every test gets:
//!
//! | Zone | Server | Signed | |
//! | --- | --- | --- | --- |
//! | `.` | 127.66.0.1 | NSEC | |
//! | `test.` | .2 | NSEC | |
//! | `lab.` | .3 | NSEC3 | |
//! | `nsec.test.` | .10 | NSEC | names in `fixtures/zones/nsec.test.zone` |
//! | `nsec3.test.` | .11 | NSEC3 | the same names |
//! | `plain.test.` | .12 | no | proven unsigned with NSEC |
//! | `plain.lab.` | .13 | no | proven unsigned with NSEC3 |
//! | `remote.lab.` | .14 | NSEC | targets for CNAMEs from other zones |
//!
//! A test adds what it needs to the [`Plan`], from .20 up, and can change zones
//! and server behaviour while the resolver runs.

pub mod lists;
pub mod net;
pub mod zone;

use std::{
    fs, io,
    net::Ipv4Addr,
    path::PathBuf,
    process::ExitStatus,
    sync::{
        Mutex, MutexGuard, PoisonError,
        atomic::{AtomicU32, Ordering},
    },
};

pub use net::{Act, Net, Plan, SERVERS, Seen, ip};
pub use zone::{Denial, Zone, name};

use crate::common::{self, Launch, Server, Subject};

pub const ROOT: Ipv4Addr = ip(1);
pub const TEST: Ipv4Addr = ip(2);
pub const NSEC: Ipv4Addr = ip(10);
pub const NSEC3: Ipv4Addr = ip(11);
pub const PLAIN: Ipv4Addr = ip(12);

/// Zone, server, how to sign it at test time, its source, and BIND's version.
macro_rules! world {
    ($($origin:literal $server:literal $denial:path, $file:literal;)*) => {
        [$((
            $origin,
            ip($server),
            $denial,
            include_str!(concat!("../fixtures/zones/", $file, ".zone")),
            include_str!(concat!("../fixtures/signed/", $file, ".wire")),
        )),*]
    };
}

const WORLD: [(&str, Ipv4Addr, Denial, &str, &str); 8] = world! {
    "." 1 Denial::Nsec, "root";
    "test." 2 Denial::Nsec, "test";
    "lab." 3 Denial::NSEC3, "lab";
    "nsec.test." 10 Denial::Nsec, "nsec.test";
    "nsec3.test." 11 Denial::NSEC3, "nsec3.test";
    "plain.test." 12 Denial::Unsigned, "plain.test";
    "plain.lab." 13 Denial::Unsigned, "plain.lab";
    "remote.lab." 14 Denial::Nsec, "remote.lab";
};

/// Who signed the zones.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Signer {
    /// This process, with Hickory's Ed25519. Tests can add and break zones.
    Here,
    /// BIND, ahead of time. See `fixtures/regenerate.py`. Nothing can be added.
    Bind,
}

/// A resolver under test and the internet it sees.
pub struct Lab {
    pub server: Server,
    pub net: Net,
    /// What the binary was started with, to start another like it.
    pub args: Vec<String>,
    _files: Files,
    _turn: Option<MutexGuard<'static, ()>>,
}

/// Starts the standard world plus whatever `build` adds, and a cold resolver.
///
/// `None` means that this machine cannot run the test, which has been reported.
pub fn lab(build: impl FnOnce(&mut Plan)) -> Option<Lab> {
    lab_signed_by(Signer::Here, build)
}

pub fn lab_signed_by(signer: Signer, build: impl FnOnce(&mut Plan)) -> Option<Lab> {
    launch_lab(signer, build, Launch::default())
}

/// The standard world, and our binary with more settings. Not for Unbound.
#[track_caller]
pub fn lab_with(launch: Launch, build: impl FnOnce(&mut Plan)) -> Option<Lab> {
    assert_eq!(common::subject(), Subject::Binnacle);
    launch_lab(Signer::Here, build, launch)
}

#[track_caller]
fn launch_lab(signer: Signer, build: impl FnOnce(&mut Plan), launch: Launch) -> Option<Lab> {
    // Unbound can only query port 53, so its tests take turns.
    static TURN: Mutex<()> = Mutex::new(());
    let (port, turn) = match common::subject() {
        Subject::Binnacle => (0, None),
        Subject::Unbound => {
            let turn = TURN.lock().unwrap_or_else(PoisonError::into_inner);
            (53, Some(turn))
        }
    };
    let net = internet(signer, port, build)?;

    let files = Files::new();
    let hints = files.write("root.hints", &net.hints());
    let anchor = files.write("root.key", &net.anchor);
    let args = vec![
        format!("--root-hints={hints}"),
        format!("--trust-anchor={anchor}"),
        format!("--upstream-port={}", net.port),
        format!("--allow-nameserver-net={SERVERS}"),
    ];
    let server = match common::subject() {
        Subject::Binnacle => Server::launch(&on_this_internet(&args, launch)),
        Subject::Unbound => Server::start_unbound(&hints, &anchor, |config| {
            files.write("unbound.conf", config)
        }),
    };
    Some(Lab {
        server,
        net,
        args,
        _files: files,
        _turn: turn,
    })
}

fn on_this_internet(args: &[String], mut launch: Launch) -> Launch {
    launch.args.splice(0..0, args.iter().cloned());
    launch
}

impl Lab {
    /// Stops the binary, which must exit cleanly, and starts it again with other
    /// settings on the same fake internet.
    #[track_caller]
    pub fn restart(&mut self, launch: Launch) {
        let status = self.server.stop();
        assert!(status.success(), "{status}");
        self.server = Server::launch(&on_this_internet(&self.args, launch));
    }

    /// Starts a second binary, or says why it does not start.
    pub fn try_another(&self, launch: Launch) -> Result<Server, (ExitStatus, Vec<String>)> {
        Server::try_launch(&on_this_internet(&self.args, launch))
    }

    /// Starts a second binary on the same fake internet, with more arguments
    /// and environment variables.
    pub fn another(&self, args: &[&str], env: &[(&str, &str)]) -> Server {
        let all = self.args.iter().map(String::as_str);
        Server::start_with(&all.chain(args.iter().copied()).collect::<Vec<_>>(), env)
    }
}

/// Starts the fake servers alone. Port 0 means any.
pub fn internet(signer: Signer, port: u16, build: impl FnOnce(&mut Plan)) -> Option<Net> {
    let mut plan = Plan::default();
    for (origin, server, denial, zone, signed) in WORLD {
        match signer {
            Signer::Here => plan.file(origin, server, denial, zone),
            Signer::Bind => plan.presigned(origin, server, signed),
        }
    }
    build(&mut plan);
    match plan.start(port) {
        Ok(net) => Some(net),
        // No right to use the port, or no such loopback address (macOS).
        Err(error)
            if matches!(
                error.kind(),
                io::ErrorKind::PermissionDenied | io::ErrorKind::AddrNotAvailable
            ) =>
        {
            common::skip(&format!("cannot bind {SERVERS} port {port}: {error}"));
            None
        }
        Err(error) => panic!("cannot start the fake servers: {error}"),
    }
}

/// A directory that is removed when dropped.
pub struct Files(PathBuf);

impl Files {
    pub fn new() -> Self {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let unique = format!(
            "lab-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        );
        let directory = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(unique);
        fs::create_dir_all(&directory).unwrap();
        Self(directory)
    }

    /// Creates an empty directory and returns its path.
    pub fn directory(&self, name: &str) -> PathBuf {
        let path = self.0.join(name);
        fs::create_dir(&path).unwrap();
        path
    }

    /// Writes a file and returns its path.
    pub fn write(&self, name: &str, text: &str) -> String {
        let path = self.0.join(name);
        fs::write(&path, text).unwrap();
        path.to_str().unwrap().to_owned()
    }
}

impl Drop for Files {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
