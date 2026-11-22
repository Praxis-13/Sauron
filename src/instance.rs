//! One BeauCold per account.
//!
//! The first copy holds a lock in the account's private runtime folder
//! (`$XDG_RUNTIME_DIR`, only this account can enter it) for as long as it
//! runs, and listens on a socket beside it. A second copy finds the lock
//! taken, asks the first to show its window, and exits. The lock is released
//! by the kernel when the first copy exits, however it exits.
use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    os::unix::{
        fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
        io::AsRawFd,
        net::{UnixListener, UnixStream},
    },
    path::{Path, PathBuf},
    sync::OnceLock,
    time::{Duration, Instant},
};

/// What a second copy sends: show your window.
const SHOW: &[u8] = b"show\n";

/// This copy's lock and socket, kept for the whole run.
static HELD: OnceLock<(File, UnixListener)> = OnceLock::new();

pub enum Start {
    /// This is the only copy.
    First,
    /// Another copy is running; it was asked to show its window (`true`) or
    /// left alone (`false`).
    Running { asked_to_show: bool },
}

/// The private folder for the lock and socket (and other short-lived
/// files): inside `$XDG_RUNTIME_DIR`
/// when it is this account's own (mode 0700), else a per-account folder in
/// the system temporary folder, which must be ours and private too.
pub fn folder() -> Result<PathBuf, String> {
    let uid = unsafe { libc::geteuid() };
    let private = |dir: &Path| {
        fs::symlink_metadata(dir)
            .is_ok_and(|m| m.is_dir() && m.uid() == uid && m.mode() & 0o077 == 0)
    };
    let base = std::env::var_os("XDG_RUNTIME_DIR")
        .map(PathBuf::from)
        .filter(|dir| dir.is_absolute() && private(dir));
    let dir = match base {
        Some(base) => base.join("beaucold"),
        None => std::env::temp_dir().join(format!("beaucold-{uid}")),
    };
    match fs::DirBuilder::new().mode(0o700).create(&dir) {
        Ok(()) => (),
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => (),
        Err(e) => return Err(format!("Can't create {}: {e}", dir.display())),
    }
    if !private(&dir) {
        return Err(format!("{} isn't private to this account", dir.display()));
    }
    Ok(dir)
}

fn try_lock(file: &File) -> bool {
    unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) == 0 }
}

/// Ask the running copy to show its window.
fn ask_to_show(socket: &Path) -> bool {
    UnixStream::connect(socket)
        .and_then(|mut s| {
            s.set_write_timeout(Some(Duration::from_secs(2)))?;
            s.write_all(SHOW)
        })
        .is_ok()
}

/// Become the only running copy, or find the one that is.
///
/// `wait` is how long to wait for a copy that is closing, as after an
/// update restarts BeauCold. `show` asks a running copy to show its window
/// (not wanted at login, where BeauCold starts in the background).
///
/// If the lock can't be set up at all, BeauCold runs anyway: being able to
/// run matters more than being the only copy.
pub fn claim(wait: Duration, show: bool) -> Result<Start, String> {
    claim_in(&folder()?, wait, show)
}

fn claim_in(dir: &Path, wait: Duration, show: bool) -> Result<Start, String> {
    let lock = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(dir.join("instance.lock"))
        .map_err(|e| format!("Can't open the instance lock: {e}"))?;
    let socket = dir.join("instance.sock");
    let deadline = Instant::now() + wait;
    while !try_lock(&lock) {
        if Instant::now() >= deadline {
            let asked_to_show = show && ask_to_show(&socket);
            return Ok(Start::Running { asked_to_show });
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    // We hold the lock, so any socket left here is from a copy that ended.
    let _ = fs::remove_file(&socket);
    let listener =
        UnixListener::bind(&socket).map_err(|e| format!("Can't listen for other copies: {e}"))?;
    let _ = HELD.set((lock, listener));
    Ok(Start::First)
}

/// Wait for another copy to ask this one to show its window. `None` when
/// this copy isn't listening (the lock couldn't be set up).
pub fn wait_for_show() -> Option<()> {
    let (_, listener) = HELD.get()?;
    loop {
        let Ok((mut stream, _)) = listener.accept() else {
            continue;
        };
        let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
        let mut message = [0u8; SHOW.len()];
        if stream.read_exact(&mut message).is_ok() && message == SHOW {
            return Some(());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_second_copy_finds_the_first_and_asks_it_to_show() {
        let dir = std::env::temp_dir().join(format!("bc-instance-{}", std::process::id()));
        fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
        // The first copy: hold the lock and listen, as claim_in does.
        let lock = File::create(dir.join("instance.lock")).unwrap();
        assert!(try_lock(&lock));
        let listener = UnixListener::bind(dir.join("instance.sock")).unwrap();
        // A second copy, giving up at once, asks it to show its window.
        let second = std::thread::spawn({
            let dir = dir.clone();
            move || claim_in(&dir, Duration::ZERO, true)
        });
        let (mut stream, _) = listener.accept().unwrap();
        let mut message = Vec::new();
        stream.read_to_end(&mut message).unwrap();
        assert_eq!(message, SHOW);
        assert!(matches!(
            second.join().unwrap(),
            Ok(Start::Running {
                asked_to_show: true
            })
        ));
        // At login it leaves the running copy alone.
        assert!(matches!(
            claim_in(&dir, Duration::ZERO, false),
            Ok(Start::Running {
                asked_to_show: false
            })
        ));
        // A copy that is closing: the new one waits for it, then takes over.
        let waiting = std::thread::spawn({
            let dir = dir.clone();
            move || claim_in(&dir, Duration::from_secs(5), true)
        });
        std::thread::sleep(Duration::from_millis(300));
        drop(listener);
        drop(lock);
        assert!(matches!(waiting.join().unwrap(), Ok(Start::First)));
        fs::remove_dir_all(&dir).unwrap();
    }
}
