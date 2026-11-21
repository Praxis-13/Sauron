//! Observe logind's remote user sessions for the current account.
use std::{
    collections::BTreeSet,
    process::Command,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    time::{Duration, Instant},
};

fn loginctl(args: &[&str]) -> Result<String, ()> {
    let output = Command::new(beaucold::tools::path("loginctl"))
        .args(args)
        .output()
        .map_err(|_| ())?;
    if !output.status.success() {
        return Err(());
    }
    String::from_utf8(output.stdout).map_err(|_| ())
}

fn snapshot() -> Result<BTreeSet<String>, ()> {
    let uid = unsafe { libc::getuid() }.to_string();
    let ids = loginctl(&["show-user", &uid, "--property=Sessions", "--value"])?;
    let mut sessions = BTreeSet::new();
    for id in ids.split_whitespace() {
        let properties = loginctl(&[
            "show-session",
            "-p",
            "User",
            "-p",
            "Remote",
            "-p",
            "Class",
            "-p",
            "State",
            "-p",
            "Id",
            "--",
            id,
        ])?;
        if remote_user(&properties, &uid, id)? {
            sessions.insert(id.to_owned());
        }
    }
    Ok(sessions)
}

fn remote_user(properties: &str, uid: &str, id: &str) -> Result<bool, ()> {
    let get = |key| {
        properties
            .lines()
            .filter_map(|line| line.split_once('='))
            .find(|(name, _)| *name == key)
            .map(|(_, value)| value)
            .ok_or(())
    };
    Ok(get("Id")? == id
        && get("User")? == uid
        && get("Remote")? == "yes"
        && matches!(
            get("Class")?,
            "user" | "user-early" | "user-light" | "user-early-light"
        )
        && matches!(get("State")?, "active" | "online"))
}

/// Logind keeps one file per session in this folder; watching it tells
/// BeauCold the moment anyone logs in or out, at no cost meanwhile.
const SESSION_FILES: &str = "/run/systemd/sessions";

/// Wakes a waiting poll immediately when the watcher stops.
struct Wake {
    stop: AtomicBool,
    fd: i32,
}

impl Wake {
    fn new() -> Self {
        // SAFETY: plain system call; the descriptor is closed in Drop.
        let fd = unsafe { libc::eventfd(0, libc::EFD_CLOEXEC | libc::EFD_NONBLOCK) };
        Self {
            stop: AtomicBool::new(false),
            fd,
        }
    }

    fn stopped(&self) -> bool {
        self.stop.load(Ordering::Acquire)
    }

    fn signal(&self) {
        self.stop.store(true, Ordering::Release);
        if self.fd >= 0 {
            let one = 1u64.to_ne_bytes();
            // SAFETY: valid eventfd and 8-byte counter increment.
            unsafe { libc::write(self.fd, one.as_ptr().cast(), one.len()) };
        }
    }

    /// Wait for `timeout`, returning early when stopped.
    fn sleep(&self, timeout: Duration) {
        self.wait_with(None, timeout);
    }

    /// Wait for `watch_fd` to become readable or `timeout` to pass, returning
    /// early when stopped. Returns whether `watch_fd` fired.
    fn wait_with(&self, watch_fd: Option<i32>, timeout: Duration) -> bool {
        let deadline = Instant::now() + timeout;
        let mut fds = Vec::with_capacity(2);
        if let Some(fd) = watch_fd {
            fds.push(libc::pollfd {
                fd,
                events: libc::POLLIN,
                revents: 0,
            });
        }
        if self.fd >= 0 {
            fds.push(libc::pollfd {
                fd: self.fd,
                events: libc::POLLIN,
                revents: 0,
            });
        }
        while !self.stopped() {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return false;
            }
            let wait = if self.fd >= 0 {
                remaining
            } else {
                remaining.min(Duration::from_millis(200))
            };
            if fds.is_empty() {
                std::thread::sleep(wait);
                continue;
            }
            for pfd in &mut fds {
                pfd.revents = 0;
            }
            let ms = wait.as_millis().clamp(1, i32::MAX as u128) as i32;
            // SAFETY: valid pollfd slice of length fds.len().
            let n = unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as _, ms) };
            if self.stopped() {
                return false;
            }
            if n < 0 {
                if std::io::Error::last_os_error().kind() != std::io::ErrorKind::Interrupted {
                    return false;
                }
                continue;
            }
            if n > 0 && watch_fd.is_some() && fds[0].revents != 0 {
                return true;
            }
        }
        false
    }
}

impl Drop for Wake {
    fn drop(&mut self) {
        if self.fd >= 0 {
            // SAFETY: closing the descriptor this owns.
            unsafe { libc::close(self.fd) };
        }
    }
}

/// Waits for logind to add or remove a session.
struct SessionFiles {
    fd: i32,
}

impl SessionFiles {
    fn new() -> Option<Self> {
        // SAFETY: plain system calls; the descriptor is closed in Drop.
        let fd = unsafe { libc::inotify_init1(libc::IN_CLOEXEC | libc::IN_NONBLOCK) };
        if fd < 0 {
            return None;
        }
        let path = std::ffi::CString::new(SESSION_FILES).ok()?;
        let mask = libc::IN_CREATE | libc::IN_DELETE | libc::IN_MOVED_TO | libc::IN_CLOSE_WRITE;
        // SAFETY: valid descriptor and NUL-terminated path.
        if unsafe { libc::inotify_add_watch(fd, path.as_ptr(), mask) } < 0 {
            // SAFETY: closing the descriptor just opened.
            unsafe { libc::close(fd) };
            return None;
        }
        Some(Self { fd })
    }

    fn drain(&self) {
        let mut buffer = [0u8; 4096];
        // SAFETY: reads into a buffer of the given length.
        while unsafe { libc::read(self.fd, buffer.as_mut_ptr().cast(), buffer.len()) } > 0 {}
    }

    /// Block until a session file changes, `timeout` passes, or `wake` stops.
    fn wait_or_stop(&self, timeout: Duration, wake: &Wake) {
        if wake.wait_with(Some(self.fd), timeout) {
            // Logind writes a session's file in a few steps; let it finish,
            // then drain every event so the next wait starts fresh.
            wake.sleep(Duration::from_millis(50));
            if !wake.stopped() {
                self.drain();
            }
        }
    }
}

impl Drop for SessionFiles {
    fn drop(&mut self) {
        // SAFETY: closing the descriptor this owns.
        unsafe { libc::close(self.fd) };
    }
}

/// Stops [`watch`] immediately when dropped.
pub struct Watcher {
    wake: Arc<Wake>,
}

impl Drop for Watcher {
    fn drop(&mut self) {
        self.wake.signal();
    }
}

/// Watch remote user sessions until the returned [`Watcher`] is dropped.
/// `send` receives each snapshot from a background thread.
pub fn watch(
    send: impl Fn(Result<BTreeSet<String>, ()>) + Send + 'static,
) -> Result<Watcher, String> {
    let wake = Arc::new(Wake::new());
    let thread_wake = Arc::clone(&wake);
    std::thread::Builder::new()
        .name("remote sessions".into())
        .spawn(move || {
            let mut files = SessionFiles::new();
            while !thread_wake.stopped() {
                let result = snapshot();
                if thread_wake.stopped() {
                    break;
                }
                send(result);
                files = files.or_else(SessionFiles::new);
                match &files {
                    Some(f) => f.wait_or_stop(Duration::from_secs(30), &thread_wake),
                    None => thread_wake.sleep(Duration::from_secs(5)),
                }
            }
        })
        .map_err(|e| e.to_string())?;
    Ok(Watcher { wake })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn remote_flag_account_and_session_class_are_required() {
        let record = "Id=c1\nUser=1000\nClass=user\nState=online\nRemote=yes\nTTY=pts/4";
        assert_eq!(remote_user(record, "1000", "c1"), Ok(true));
        assert_eq!(remote_user(record, "1001", "c1"), Ok(false));
        for (from, to) in [
            ("Remote=yes", "Remote=no"),
            ("online", "closing"),
            ("Class=user", "Class=greeter"),
        ] {
            assert_eq!(
                remote_user(&record.replace(from, to), "1000", "c1"),
                Ok(false)
            );
        }
    }
}

#[cfg(test)]
mod watch_tests {
    use std::{
        sync::Arc,
        time::{Duration, Instant},
    };

    #[test]
    fn the_session_folder_can_be_watched_here() {
        if std::path::Path::new(super::SESSION_FILES).is_dir() {
            let files = super::SessionFiles::new().expect("watch logind's session folder");
            let wake = super::Wake::new();
            // Nothing changes: the wait ends at its timeout.
            let start = Instant::now();
            files.wait_or_stop(Duration::from_millis(100), &wake);
            assert!(start.elapsed() >= Duration::from_millis(100));
        }
    }

    #[test]
    fn stopping_wakes_a_long_wait_immediately() {
        let wake = Arc::new(super::Wake::new());
        let signal = Arc::clone(&wake);
        let handle = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(50));
            signal.signal();
        });
        let start = Instant::now();
        match super::SessionFiles::new() {
            Some(files) => files.wait_or_stop(Duration::from_secs(30), &wake),
            None => wake.sleep(Duration::from_secs(30)),
        }
        handle.join().unwrap();
        assert!(start.elapsed() < Duration::from_secs(1));
    }
}
