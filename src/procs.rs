//! Find screen-sharing and classroom-monitoring programs running on this machine.
//!
//! Any account can normally list every process in /proc, including ones started
//! by root or an administrator. When /proc is mounted with `hidepid`, other
//! users' processes are invisible and the scan reports limited coverage.
use std::{fs, os::unix::fs::MetadataExt, path::Path};

/// A running program known to share or watch the screen.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Sharer {
    pub pid: u32,
    pub uid: u32,
    pub program: String,
    pub tool: &'static str,
}

impl Sharer {
    pub fn detail(&self) -> String {
        format!(
            "{} is running ({}, pid {}, uid {})",
            self.tool, self.program, self.pid, self.uid
        )
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Scan {
    pub found: Vec<Sharer>,
    /// Other users' processes are hidden from this account.
    pub hidden: bool,
}

/// Executable names, matched exactly against the program's base name.
const KNOWN: &[(&str, &str)] = &[
    ("x11vnc", "x11vnc VNC server"),
    ("Xvnc", "VNC server"),
    ("Xtigervnc", "VNC server"),
    ("x0vncserver", "VNC server"),
    ("x0tigervncserver", "VNC server"),
    ("vncserver", "VNC server"),
    ("wayvnc", "wayvnc VNC server"),
    ("vino-server", "GNOME screen sharing (Vino)"),
    ("gnome-remote-desktop-daemon", "GNOME Remote Desktop"),
    ("krfb", "KDE desktop sharing"),
    ("krdp", "KDE remote desktop"),
    ("xrdp", "xrdp"),
    ("xrdp-sesman", "xrdp"),
    ("veyon-server", "Veyon"),
    ("veyon-worker", "Veyon"),
    ("epoptes-client", "Epoptes"),
    ("italc", "iTALC"),
    ("teamviewerd", "TeamViewer"),
    ("TeamViewer", "TeamViewer"),
    ("anydesk", "AnyDesk"),
    ("rustdesk", "RustDesk"),
    ("nxserver.bin", "NoMachine"),
    ("nxnode.bin", "NoMachine"),
    ("nxd", "NoMachine"),
    ("chrome-remote-desktop-host", "Chrome Remote Desktop"),
    ("remoting_me2me_host", "Chrome Remote Desktop"),
];

/// Interpreters whose first argument names the real program (e.g. `sh epoptes-client`).
const INTERPRETERS: &[&str] = &["sh", "bash", "dash", "python", "python3", "perl"];

fn base(arg: &[u8]) -> &str {
    let name = arg.rsplit(|&b| b == b'/').next().unwrap_or(arg);
    std::str::from_utf8(name).unwrap_or("")
}

fn known(name: &str) -> Option<&'static str> {
    KNOWN
        .iter()
        .find(|(program, _)| *program == name)
        .map(|(_, tool)| *tool)
}

/// The names a process is identified by: its program, a script run by an
/// interpreter, and the kernel's (15-byte) command name.
fn identify(cmdline: &[u8], comm: &str) -> Option<(String, &'static str)> {
    let mut args = cmdline.split(|&b| b == 0).filter(|a| !a.is_empty());
    let first = args.next().map(base).unwrap_or("");
    let mut names = vec![first];
    if INTERPRETERS.contains(&first) {
        if let Some(script) = args.find(|a| !a.starts_with(b"-")) {
            names.push(base(script));
        }
    }
    names.push(comm.trim_end());
    names
        .into_iter()
        .find_map(|name| known(name).map(|tool| (name.to_owned(), tool)))
}

/// True when the /proc mount hides other users' processes.
fn hides_pids(mountinfo: &str) -> bool {
    mountinfo.lines().any(|line| {
        let mount_point = line.split_whitespace().nth(4);
        let Some((_, tail)) = line.split_once(" - ") else {
            return false;
        };
        let mut fields = tail.split_whitespace();
        mount_point == Some("/proc")
            && fields.next() == Some("proc")
            && fields.nth(1).is_some_and(|options| {
                options.split(',').any(|o| {
                    matches!(
                        o,
                        "hidepid=1" | "hidepid=2" | "hidepid=invisible" | "hidepid=noaccess"
                    )
                })
            })
    })
}

pub fn scan() -> Result<Scan, ()> {
    let mountinfo = fs::read_to_string("/proc/self/mountinfo").unwrap_or_default();
    scan_root(Path::new("/proc"), &mountinfo)
}

pub fn scan_root(root: &Path, mountinfo: &str) -> Result<Scan, ()> {
    let mut found = Vec::new();
    for entry in fs::read_dir(root).map_err(|_| ())? {
        let Ok(entry) = entry else { continue };
        let Some(pid) = entry
            .file_name()
            .to_str()
            .and_then(|n| n.parse::<u32>().ok())
        else {
            continue;
        };
        // Processes can exit between listing and reading; skip them quietly.
        let dir = entry.path();
        let Ok(meta) = fs::metadata(&dir) else {
            continue;
        };
        let cmdline = fs::read(dir.join("cmdline")).unwrap_or_default();
        let comm = fs::read_to_string(dir.join("comm")).unwrap_or_default();
        if let Some((program, tool)) = identify(&cmdline, &comm) {
            found.push(Sharer {
                pid,
                uid: meta.uid(),
                program,
                tool,
            });
        }
    }
    found.sort();
    Ok(Scan {
        found,
        hidden: hides_pids(mountinfo),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identifies_programs_scripts_and_truncated_names() {
        assert_eq!(
            identify(b"/usr/bin/x11vnc\0-display\0:0\0", "x11vnc\n"),
            Some(("x11vnc".into(), "x11vnc VNC server"))
        );
        assert_eq!(
            identify(
                b"/bin/sh\0-e\0/usr/sbin/epoptes-client\0",
                "epoptes-client\n"
            ),
            Some(("epoptes-client".into(), "Epoptes"))
        );
        assert_eq!(
            identify(
                b"/usr/libexec/gnome-remote-desktop-daemon\0",
                "gnome-remote-de\n"
            ),
            Some(("gnome-remote-desktop-daemon".into(), "GNOME Remote Desktop"))
        );
        // Kernel threads have no command line; only the command name is checked.
        assert_eq!(
            identify(b"", "anydesk\n"),
            Some(("anydesk".into(), "AnyDesk"))
        );
    }

    #[test]
    fn ignores_editors_and_viewers_that_only_mention_a_tool() {
        assert_eq!(identify(b"/usr/bin/vim\0x11vnc.conf\0", "vim\n"), None);
        assert_eq!(
            identify(b"/usr/bin/vncviewer\0host:1\0", "vncviewer\n"),
            None
        );
        assert_eq!(
            identify(b"/usr/bin/python3\0-m\0http.server\0", "python3\n"),
            None
        );
    }

    #[test]
    fn detects_hidden_processes() {
        let open = "22 1 0:21 / /proc rw,nosuid shared:12 - proc proc rw\n";
        let hidden = "22 1 0:21 / /proc rw,nosuid shared:12 - proc proc rw,hidepid=invisible\n";
        let other = "30 1 0:40 / /mnt rw - proc proc rw,hidepid=2\n";
        assert!(!hides_pids(open));
        assert!(hides_pids(hidden));
        assert!(!hides_pids(other));
    }

    #[test]
    fn scans_a_proc_tree() {
        let root = std::env::temp_dir().join(format!(
            "bc-procs-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        for (pid, cmd, comm) in [
            ("41", "/usr/bin/veyon-server\0", "veyon-server\n"),
            ("42", "/usr/bin/bash\0", "bash\n"),
        ] {
            fs::create_dir_all(root.join(pid)).unwrap();
            fs::write(root.join(pid).join("cmdline"), cmd).unwrap();
            fs::write(root.join(pid).join("comm"), comm).unwrap();
        }
        fs::create_dir_all(root.join("self")).unwrap();
        let scan = scan_root(&root, "").unwrap();
        fs::remove_dir_all(&root).unwrap();
        assert_eq!(scan.found.len(), 1);
        assert_eq!((scan.found[0].pid, scan.found[0].tool), (41, "Veyon"));
        assert!(!scan.hidden);
    }
}
