//! Other accounts active on this computer: anyone else's process on a
//! terminal (an administrator's SSH shell, say), and anyone else running a
//! tool that watches the screen, the keyboard, programs or the network.
//! Each is reported once, with its account, process ID, terminal and full
//! command line.
use std::{
    collections::{HashMap, HashSet},
    fs,
    os::unix::fs::MetadataExt,
    path::Path,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    time::Duration,
};

/// Tools that take screenshots, inject input, trace programs or capture
/// network traffic.
const TOOLS: &[&str] = &[
    "scrot",
    "import",
    "xwd",
    "xdotool",
    "xspy",
    "strace",
    "ltrace",
    "gdb",
    "tcpdump",
    "wireshark",
    "tshark",
    "gnome-screenshot",
];

/// Why a process is reported.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Reason {
    /// Another account's process on one of this computer's terminals.
    Terminal,
    /// Another account running this watching tool.
    Tool(&'static str),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Activity {
    pub user: String,
    pub uid: u32,
    pub pid: u32,
    /// `pts/3`, or `?` when the process has no terminal.
    pub tty: String,
    /// The full command line, as run.
    pub command: String,
    pub reason: Reason,
}

impl Activity {
    /// For the alert: the command shortened so long hashes and tokens don't
    /// drown it.
    pub fn summary(&self) -> String {
        let command = readable(&self.command);
        match &self.reason {
            Reason::Terminal => format!(
                "{} is active on terminal {} of this computer (pid {}): {command}",
                self.user, self.tty, self.pid
            ),
            Reason::Tool(tool) => format!(
                "{} is running {tool} (pid {}, terminal {}): {command}",
                self.user, self.pid, self.tty
            ),
        }
    }

    /// For the logs: everything, the full command included.
    pub fn record(&self) -> String {
        let why = match &self.reason {
            Reason::Terminal => "process on a terminal".to_string(),
            Reason::Tool(tool) => format!("watching tool: {tool}"),
        };
        format!(
            "{why}; user={} uid={} pid={} tty={} cmd='{}'",
            self.user, self.uid, self.pid, self.tty, self.command
        )
    }
}

/// A command line made readable: words over 40 characters (hashes, tokens,
/// encoded data) shortened to their start, and the whole kept under 400.
pub fn readable(command: &str) -> String {
    let mut out = String::new();
    for word in command.split(' ') {
        if !out.is_empty() {
            out.push(' ');
        }
        if word.chars().count() > 40 {
            out.extend(word.chars().take(16));
            out.push('…');
        } else {
            out.push_str(word);
        }
    }
    if out.chars().count() > 400 {
        out = out.chars().take(399).collect();
        out.push('…');
    }
    out
}

/// Whether `command` runs one of the watching tools: the tool's name as a
/// whole word, at the start or after `/` or a space, and followed by a space
/// or the end. ffmpeg counts when it reads the display (`:0`, `x11grab`).
pub fn watching_tool(command: &str) -> Option<&'static str> {
    let bytes = command.as_bytes();
    let starts_word = |at: usize| at == 0 || matches!(bytes[at - 1], b'/' | b' ');
    let ends_word = |at: usize| at == bytes.len() || bytes[at] == b' ';
    let words = |name: &str| {
        command
            .match_indices(name)
            .any(|(at, _)| starts_word(at) && ends_word(at + name.len()))
    };
    if let Some(tool) = TOOLS.iter().find(|name| words(name)) {
        return Some(tool);
    }
    let ffmpeg = command
        .match_indices("ffmpeg")
        .find(|(at, _)| starts_word(*at))
        .map(|(at, _)| &command[at..]);
    if let Some(rest) = ffmpeg {
        let display = rest.match_indices(":0").any(|(at, _)| {
            let after = at + 2;
            after == rest.len() || rest.as_bytes()[after] == b' '
        });
        if display || rest.contains("x11grab") {
            return Some("ffmpeg");
        }
    }
    None
}

/// A terminal's name from its device number, as `ps` shows it.
pub fn tty_name(tty_nr: i64) -> String {
    let major = (tty_nr >> 8) & 0xfff;
    let minor = (tty_nr & 0xff) | ((tty_nr >> 12) & 0xfff00);
    match major {
        0 => "?".into(),
        136..=143 => format!("pts/{}", (major - 136) * 256 + minor),
        4 if minor < 64 => format!("tty{minor}"),
        _ => format!("{major}:{minor}"),
    }
}

/// Account names by uid, looked up once each.
#[derive(Default)]
pub struct Names(HashMap<u32, String>);

impl Names {
    pub fn get(&mut self, uid: u32) -> String {
        self.0
            .entry(uid)
            .or_insert_with(|| {
                let mut pwd: libc::passwd = unsafe { std::mem::zeroed() };
                let mut buf = vec![0 as libc::c_char; 4096];
                let mut found: *mut libc::passwd = std::ptr::null_mut();
                // SAFETY: getpwuid_r writes only into the given struct and buffer.
                let rc = unsafe {
                    libc::getpwuid_r(uid, &mut pwd, buf.as_mut_ptr(), buf.len(), &mut found)
                };
                if rc == 0 && !found.is_null() {
                    // SAFETY: pw_name points into `buf`, NUL-terminated.
                    unsafe { std::ffi::CStr::from_ptr(pwd.pw_name) }
                        .to_string_lossy()
                        .into_owned()
                } else {
                    uid.to_string()
                }
            })
            .clone()
    }
}

/// Every reportable process under `proc` now: other accounts' processes on
/// a terminal, and other accounts' watching tools.
pub fn scan(proc: &Path, own_uid: u32, names: &mut Names) -> Vec<Activity> {
    let mut found = Vec::new();
    for entry in fs::read_dir(proc).into_iter().flatten().flatten() {
        let Some(pid) = entry
            .file_name()
            .to_str()
            .and_then(|n| n.parse::<u32>().ok())
        else {
            continue;
        };
        let dir = entry.path();
        let Ok(meta) = fs::metadata(&dir) else {
            continue;
        };
        if meta.uid() == own_uid {
            continue;
        }
        let Ok(stat) = fs::read_to_string(dir.join("stat")) else {
            continue;
        };
        // The name sits in parentheses and may hold spaces: read after it.
        let tty_nr = stat
            .rsplit_once(')')
            .and_then(|(_, rest)| rest.split_whitespace().nth(4))
            .and_then(|t| t.parse::<i64>().ok())
            .unwrap_or(0);
        let tty = tty_name(tty_nr);
        let command = fs::read(dir.join("cmdline"))
            .map(|raw| {
                String::from_utf8_lossy(&raw)
                    .trim_end_matches('\0')
                    .replace('\0', " ")
                    .chars()
                    .filter(|c| !c.is_control())
                    .collect::<String>()
            })
            .unwrap_or_default();
        let reason = if tty.starts_with("pts/") {
            Reason::Terminal
        } else if let Some(tool) = watching_tool(&command) {
            Reason::Tool(tool)
        } else {
            continue;
        };
        let command = if command.is_empty() {
            // Like ps, show the name of a process without a command line.
            let name = stat
                .split_once('(')
                .and_then(|(_, rest)| rest.rsplit_once(')'))
                .map_or("", |(name, _)| name);
            format!("[{name}]")
        } else {
            command
        };
        found.push(Activity {
            user: names.get(meta.uid()),
            uid: meta.uid(),
            pid,
            tty,
            command,
            reason,
        });
    }
    found.sort_by_key(|a| a.pid);
    found
}

/// Stops [`watch`] when dropped.
pub struct Watcher {
    stop: Arc<AtomicBool>,
}

impl Drop for Watcher {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
    }
}

/// Look twice a second, from a background thread, and report each new
/// activity once through `send`, until the returned [`Watcher`] is dropped.
/// What is already running when watching starts is reported too.
pub fn watch(send: impl Fn(Activity) + Send + 'static) -> Result<Watcher, String> {
    let stop = Arc::new(AtomicBool::new(false));
    let stopped = Arc::clone(&stop);
    let own = unsafe { libc::getuid() };
    std::thread::Builder::new()
        .name("other accounts".into())
        .spawn(move || {
            let mut names = Names::default();
            let mut seen: HashSet<(u32, u32, String)> = HashSet::new();
            while !stopped.load(Ordering::Acquire) {
                let now = scan(Path::new("/proc"), own, &mut names);
                let current: HashSet<_> = now
                    .iter()
                    .map(|a| (a.uid, a.pid, a.command.clone()))
                    .collect();
                for activity in now {
                    if seen.insert((activity.uid, activity.pid, activity.command.clone())) {
                        send(activity);
                    }
                }
                seen.retain(|key| current.contains(key));
                std::thread::sleep(Duration::from_millis(500));
            }
        })
        .map_err(|e| e.to_string())?;
    Ok(Watcher { stop })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_watching_tools_like_the_shell_monitor() {
        for command in [
            "strace -p 4242",
            "/usr/bin/gdb -p 99",
            "sudo tcpdump -i any port 22",
            "xdotool type hello",
            "import -window root shot.png",
            "ffmpeg -f x11grab -i :0 out.mp4",
            "ffmpeg -video_size 1920x1080 -i :0",
            "gnome-screenshot",
        ] {
            assert!(watching_tool(command).is_some(), "{command}");
        }
        for command in [
            "python3 -m importlib",
            "/usr/bin/gdbus monitor",
            "vim notes-about-strace.txt",
            "ffmpeg -i song.mp3 out.ogg",
            "bash",
        ] {
            assert_eq!(watching_tool(command), None, "{command}");
        }
        assert_eq!(watching_tool("strace ls"), Some("strace"));
    }

    #[test]
    fn names_terminals_like_ps() {
        assert_eq!(tty_name(0), "?");
        assert_eq!(tty_name(136 << 8), "pts/0");
        assert_eq!(tty_name((136 << 8) | 7), "pts/7");
        assert_eq!(tty_name((137 << 8) | 1), "pts/257");
        assert_eq!(tty_name((4 << 8) | 2), "tty2");
    }

    #[test]
    fn long_commands_stay_readable_but_the_log_keeps_everything() {
        let hash = "a".repeat(64);
        let activity = Activity {
            user: "bocal".into(),
            uid: 1500,
            pid: 77,
            tty: "pts/0".into(),
            command: format!("bash -c echo {hash}"),
            reason: Reason::Terminal,
        };
        let summary = activity.summary();
        assert!(summary.contains("bocal is active on terminal pts/0"));
        assert!(summary.contains("aaaaaaaaaaaaaaaa…") && !summary.contains(&hash));
        assert!(activity.record().contains(&hash), "the log has it all");
        assert!(readable(&"word ".repeat(200)).chars().count() <= 400);
    }

    #[test]
    fn reports_other_accounts_on_terminals_and_their_tools_only() {
        let proc = std::env::temp_dir().join(format!("bc-foreign-{}", std::process::id()));
        let _ = fs::remove_dir_all(&proc);
        let make = |pid: u32, tty_nr: i64, cmd: &str| {
            let dir = proc.join(pid.to_string());
            fs::create_dir_all(&dir).unwrap();
            fs::write(
                dir.join("stat"),
                format!("{pid} (some name) S 1 1 1 {tty_nr} 0 0"),
            )
            .unwrap();
            fs::write(dir.join("cmdline"), cmd.replace(' ', "\0")).unwrap();
        };
        make(10, 136 << 8, "-bash");
        make(11, 0, "strace -p 1");
        make(12, 0, "sleep 100");
        // Everything here belongs to this test's account: as someone else's
        // they'd be reported, as our own none are.
        let mut names = Names::default();
        let me = unsafe { libc::getuid() };
        assert!(scan(&proc, me, &mut names).is_empty());
        let other = scan(&proc, me + 1, &mut names);
        let pids: Vec<u32> = other.iter().map(|a| a.pid).collect();
        assert_eq!(pids, [10, 11]);
        assert_eq!(other[0].reason, Reason::Terminal);
        assert_eq!(other[0].tty, "pts/0");
        assert_eq!(other[1].reason, Reason::Tool("strace"));
        assert_eq!(other[1].command, "strace -p 1");
        fs::remove_dir_all(&proc).unwrap();
    }
}
