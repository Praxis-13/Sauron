//! Observe logind's remote user sessions for the current account.
use std::{collections::BTreeSet, process::Command};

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

pub fn snapshot() -> Result<BTreeSet<String>, ()> {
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

/// Waits for logind to add or remove a session.
pub struct SessionFiles {
    fd: i32,
}

impl SessionFiles {
    pub fn new() -> Option<Self> {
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

    /// Block until a session file changes or `timeout` passes.
    pub fn wait(&self, timeout: std::time::Duration) {
        let mut pfd = libc::pollfd {
            fd: self.fd,
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: one valid pollfd.
        unsafe {
            libc::poll(
                &mut pfd,
                1,
                timeout.as_millis().min(i32::MAX as u128) as i32,
            )
        };
        // Logind writes a session's file in a few steps; let it finish, then
        // drain every event so the next wait starts fresh.
        std::thread::sleep(std::time::Duration::from_millis(50));
        let mut buffer = [0u8; 4096];
        // SAFETY: reads into a buffer of the given length.
        while unsafe { libc::read(self.fd, buffer.as_mut_ptr().cast(), buffer.len()) } > 0 {}
    }
}

impl Drop for SessionFiles {
    fn drop(&mut self) {
        // SAFETY: closing the descriptor this owns.
        unsafe { libc::close(self.fd) };
    }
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
    #[test]
    fn the_session_folder_can_be_watched_here() {
        if std::path::Path::new(super::SESSION_FILES).is_dir() {
            let files = super::SessionFiles::new().expect("watch logind's session folder");
            // Nothing changes: the wait ends at its timeout.
            let start = std::time::Instant::now();
            files.wait(std::time::Duration::from_millis(100));
            assert!(start.elapsed() >= std::time::Duration::from_millis(100));
        }
    }
}
