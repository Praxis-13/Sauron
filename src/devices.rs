//! Notice the camera and microphone turning on, whatever turns them on.
//!
//! A webcam's light is usually wired to the camera, but some cameras let
//! their firmware control it, and microphones have no light at all. So
//! BeauCold watches the devices themselves:
//!
//! - Camera: while a USB camera streams video, its streaming interface
//!   switches away from alternate setting 0 (no bandwidth) to one that
//!   carries video, and back when it stops. Sysfs shows this to every
//!   account, so it covers programs run as root, and merely checking the
//!   camera doesn't change it. The kernel reports every open of a camera
//!   device (inotify, again whoever opens it), and while one is open the
//!   setting is checked every [`FAST`], far quicker than a camera can start
//!   sending video, so even a single frame is caught. Cameras that stream
//!   without changing the setting count as on once a visible program has held
//!   them open for [`HELD`]. The program is found by its open `/dev/video*`
//!   file, when this account can see it.
//! - Microphone: the audio server (PulseAudio, or PipeWire's PulseAudio
//!   service) announces each new recording the moment it starts, and names
//!   the app. A program recording from the sound card directly opens its
//!   capture device, which the kernel reports at once; it is named by the
//!   capture stream's owner in `/proc/asound`.
//!
//! A program that stops before it can be named is still reported.
use std::{
    collections::HashSet,
    fs,
    os::unix::fs::MetadataExt,
    path::Path,
    process::Stdio,
    time::{Duration, Instant},
};

/// How often to look while a camera or capture device is open.
pub const FAST: Duration = Duration::from_millis(20);
/// How often to look otherwise, in case a notification was missed.
const SLOW: Duration = Duration::from_secs(1);
/// How long a visible program must hold a camera open to count, for cameras
/// that never change their alternate setting. Checking a camera holds it
/// for a few milliseconds.
pub const HELD: Duration = Duration::from_secs(2);
/// How long a device must stay off before it counts as off.
const OFF_GRACE: Duration = Duration::from_millis(500);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Device {
    Camera,
    Microphone,
}

impl Device {
    pub fn name(self) -> &'static str {
        match self {
            Device::Camera => "camera",
            Device::Microphone => "microphone",
        }
    }
}

/// A program using a device.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct User {
    pub pid: u32,
    pub uid: Option<u32>,
    pub program: String,
}

fn program(pid: u32) -> User {
    let program = fs::read_to_string(format!("/proc/{pid}/comm"))
        .map(|c| c.trim_end().to_owned())
        .unwrap_or_else(|_| "A hidden program".into());
    let uid = fs::metadata(format!("/proc/{pid}")).ok().map(|m| m.uid());
    User { pid, uid, program }
}

/// The USB devices behind every video device.
fn camera_devices(sys: &Path) -> Vec<std::path::PathBuf> {
    let mut devices: Vec<_> = fs::read_dir(sys.join("class/video4linux"))
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|v| fs::canonicalize(v.path().join("device/..")).ok())
        .collect();
    devices.sort();
    devices.dedup();
    devices
}

/// Whether any camera's USB device is awake from power saving.
pub fn camera_awake(sys: &Path) -> bool {
    camera_devices(sys).iter().any(|usb| {
        fs::read_to_string(usb.join("power/runtime_status")).is_ok_and(|s| s.trim() == "active")
    })
}

/// Whether any camera is streaming video: one of its USB interfaces has left
/// alternate setting 0.
pub fn camera_streaming(sys: &Path) -> bool {
    camera_devices(sys).iter().any(|usb| {
        let Some(device) = usb.file_name().map(|n| n.to_string_lossy().into_owned()) else {
            return false;
        };
        let prefix = format!("{device}:");
        fs::read_dir(usb)
            .into_iter()
            .flatten()
            .flatten()
            // Interfaces are named "<device>:<config>.<interface>".
            .filter(|e| e.file_name().to_string_lossy().starts_with(&prefix))
            .any(|e| {
                fs::read_to_string(e.path().join("bAlternateSetting"))
                    .is_ok_and(|v| v.trim().parse::<u32>().is_ok_and(|alt| alt != 0))
            })
    })
}

/// Processes this account can see with a video device open.
pub fn camera_users(proc: &Path) -> Vec<User> {
    let mut users = Vec::new();
    for entry in fs::read_dir(proc).into_iter().flatten().flatten() {
        let Some(pid) = entry
            .file_name()
            .to_str()
            .and_then(|n| n.parse::<u32>().ok())
        else {
            continue;
        };
        let holds = fs::read_dir(entry.path().join("fd"))
            .into_iter()
            .flatten()
            .flatten()
            .filter_map(|fd| fs::read_link(fd.path()).ok())
            .any(|target| {
                target
                    .to_str()
                    .and_then(|t| t.strip_prefix("/dev/video"))
                    .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
            });
        if holds {
            users.push(program(pid));
        }
    }
    users
}

/// The owner of an open capture stream, from its `/proc/asound` status.
pub fn capture_owner(status: &str) -> Option<u32> {
    let mut lines = status.lines();
    let state = lines.next()?.strip_prefix("state:")?.trim();
    if !matches!(
        state,
        "RUNNING" | "PREPARED" | "DRAINING" | "PAUSED" | "XRUN"
    ) {
        return None;
    }
    status
        .lines()
        .find_map(|l| l.strip_prefix("owner_pid"))
        .and_then(|v| v.trim_start_matches([' ', ':', '\t']).trim().parse().ok())
}

/// The process a thread belongs to. The kernel names the thread that opened
/// a capture stream (inside PulseAudio, a thread called "alsa-source-…").
fn process_of(thread: u32) -> u32 {
    fs::read_to_string(format!("/proc/{thread}/status"))
        .ok()
        .and_then(|s| {
            s.lines()
                .find_map(|l| l.strip_prefix("Tgid:"))
                .and_then(|v| v.trim().parse().ok())
        })
        .unwrap_or(thread)
}

/// Owners of every open capture stream.
pub fn capture_owners(asound: &Path) -> Vec<u32> {
    let mut owners = Vec::new();
    for card in fs::read_dir(asound).into_iter().flatten().flatten() {
        for pcm in fs::read_dir(card.path()).into_iter().flatten().flatten() {
            let name = pcm.file_name();
            let name = name.to_string_lossy();
            if !(name.starts_with("pcm") && name.ends_with('c')) {
                continue;
            }
            for sub in fs::read_dir(pcm.path()).into_iter().flatten().flatten() {
                if let Some(owner) = fs::read_to_string(sub.path().join("status"))
                    .ok()
                    .and_then(|s| capture_owner(&s))
                {
                    owners.push(owner);
                }
            }
        }
    }
    owners.sort_unstable();
    owners.dedup();
    owners
}

/// Indexes of the audio server's "monitor" sources, which record what is
/// played rather than the microphone (`pactl list sources short`).
pub fn monitor_sources(short: &str) -> HashSet<u32> {
    short
        .lines()
        .filter_map(|l| {
            let mut fields = l.split('\t');
            let index = fields.next()?.trim().parse().ok()?;
            fields.next()?.ends_with(".monitor").then_some(index)
        })
        .collect()
}

/// Sound servers own the capture stream on behalf of the apps recording.
/// The sound servers, by the program file they run. A process name can be
/// set to anything, so a recorder calling itself `pulseaudio` is still named.
const SOUND_SERVERS: &[&str] = &["pulseaudio", "pipewire", "pipewire-pulse", "jackd"];
const SYSTEM_BIN: &[&str] = &["/usr/bin/", "/bin/", "/usr/local/bin/"];

/// Whether `pid` (under `proc`) runs an installed sound server: its program
/// file is one of [`SOUND_SERVERS`] in a system folder. A process whose
/// program file can't be read (another account's) is not trusted.
fn sound_server(proc: &Path, pid: u32) -> bool {
    let Ok(exe) = fs::read_link(proc.join(pid.to_string()).join("exe")) else {
        return false;
    };
    let Some(exe) = exe.to_str() else {
        return false;
    };
    SYSTEM_BIN.iter().any(|dir| {
        exe.strip_prefix(dir)
            .is_some_and(|name| SOUND_SERVERS.contains(&name))
    })
}

fn pactl(args: &[&str]) -> Option<String> {
    let out = crate::tools::command("pactl")
        .args(args)
        .env("LC_ALL", "C")
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    out.status
        .success()
        .then(|| String::from_utf8_lossy(&out.stdout).into_owned())
}

/// News from [`watch`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Event {
    /// A device turned on. `users` is empty when the program can't be seen
    /// from this account, or stopped before it could be named; `stopped`
    /// says it was over by the time it was noticed.
    On {
        device: Device,
        users: Vec<User>,
        stopped: bool,
    },
    Off(Device),
}

/// One recording stream from the audio server.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Recording {
    pub index: u32,
    pub source: u32,
    pub pid: Option<u32>,
    pub binary: Option<String>,
}

/// Every recording stream (`pactl list source-outputs`).
pub fn recordings(outputs: &str) -> Vec<Recording> {
    let mut found = Vec::new();
    let mut current: Option<Recording> = None;
    for line in outputs.lines() {
        let line = line.trim();
        if let Some(index) = line.strip_prefix("Source Output #") {
            found.extend(current.take());
            current = index.trim().parse().ok().map(|index| Recording {
                index,
                source: u32::MAX,
                pid: None,
                binary: None,
            });
        } else if let Some(r) = current.as_mut() {
            // The whole key must match: a program can add its own keys,
            // such as `application.process.id_x`, to hide its process ID.
            let value = |key: &str| {
                let (name, v) = line.split_once('=')?;
                (name.trim() == key).then(|| v.trim().trim_matches('"').to_owned())
            };
            if let Some(v) = line.strip_prefix("Source:") {
                r.source = v.trim().parse().unwrap_or(u32::MAX);
            } else if let Some(v) = value("application.process.id") {
                r.pid = v.parse().ok();
            } else if let Some(v) = value("application.process.binary") {
                r.binary = Some(v);
            }
        }
    }
    found.extend(current);
    found
}

/// A recording-stream event from `pactl subscribe`: (new, index) or
/// (removed, index).
pub fn stream_event(line: &str) -> Option<(bool, u32)> {
    let rest = line.trim().strip_prefix("Event '")?;
    let (kind, rest) = rest.split_once("' on source-output #")?;
    let index = rest.trim().parse().ok()?;
    match kind {
        "new" => Some((true, index)),
        "remove" => Some((false, index)),
        _ => None,
    }
}

/// Watches device files for opens and closes (inotify).
struct Opens {
    fd: i32,
    watched: std::collections::HashMap<i32, std::path::PathBuf>,
}

impl Opens {
    fn new() -> Result<Self, String> {
        // SAFETY: plain system call; the descriptor is closed in Drop.
        let fd = unsafe { libc::inotify_init1(libc::IN_CLOEXEC | libc::IN_NONBLOCK) };
        if fd < 0 {
            return Err(std::io::Error::last_os_error().to_string());
        }
        Ok(Self {
            fd,
            watched: Default::default(),
        })
    }

    /// Watch every camera and capture device there is now (new ones appear
    /// when a camera is switched back on).
    fn refresh(&mut self) {
        let mut paths: Vec<std::path::PathBuf> = Vec::new();
        for (dir, keep) in [
            (
                "/dev",
                &(|n: &str| is_camera_node(n)) as &dyn Fn(&str) -> bool,
            ),
            (
                "/dev/snd",
                &(|n: &str| is_capture_node(n)) as &dyn Fn(&str) -> bool,
            ),
        ] {
            for e in fs::read_dir(dir).into_iter().flatten().flatten() {
                if keep(&e.file_name().to_string_lossy()) {
                    paths.push(e.path());
                }
            }
        }
        for path in paths {
            if self.watched.values().any(|p| *p == path) {
                continue;
            }
            let Ok(c) = std::ffi::CString::new(path.as_os_str().as_encoded_bytes()) else {
                continue;
            };
            let mask = libc::IN_OPEN | libc::IN_CLOSE_WRITE | libc::IN_CLOSE_NOWRITE;
            // SAFETY: valid descriptor and NUL-terminated path.
            let wd = unsafe { libc::inotify_add_watch(self.fd, c.as_ptr(), mask) };
            if wd >= 0 {
                self.watched.insert(wd, path);
            }
        }
    }

    /// Every open (+1) and close (-1) since the last call.
    fn read(&mut self) -> Vec<(std::path::PathBuf, i32)> {
        let mut changes = Vec::new();
        let mut buffer = [0u8; 4096];
        loop {
            // SAFETY: reads into a buffer of the given length.
            let n = unsafe { libc::read(self.fd, buffer.as_mut_ptr().cast(), buffer.len()) };
            if n <= 0 {
                break;
            }
            let mut at = 0;
            while at + 16 <= n as usize {
                let word = |i: usize| {
                    u32::from_ne_bytes(buffer[at + i..at + i + 4].try_into().expect("4 bytes"))
                };
                let (wd, mask, len) = (word(0) as i32, word(4), word(12) as usize);
                if mask & libc::IN_IGNORED != 0 {
                    self.watched.remove(&wd);
                } else if let Some(path) = self.watched.get(&wd) {
                    if mask & libc::IN_OPEN != 0 {
                        changes.push((path.clone(), 1));
                    }
                    if mask & (libc::IN_CLOSE_WRITE | libc::IN_CLOSE_NOWRITE) != 0 {
                        changes.push((path.clone(), -1));
                    }
                }
                at += 16 + len;
            }
        }
        changes
    }
}

impl Drop for Opens {
    fn drop(&mut self) {
        // SAFETY: closing the descriptor this owns.
        unsafe { libc::close(self.fd) };
    }
}

fn is_camera_node(name: &str) -> bool {
    name.strip_prefix("video")
        .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
}

/// Capture devices are named `pcmC<card>D<device>c`.
fn is_capture_node(name: &str) -> bool {
    name.starts_with("pcmC") && name.ends_with('c')
}

/// Processes this account can see with a capture device open, other than
/// the sound server.
fn direct_recorders(proc: &Path) -> Vec<User> {
    let mut users = Vec::new();
    for entry in fs::read_dir(proc).into_iter().flatten().flatten() {
        let Some(pid) = entry
            .file_name()
            .to_str()
            .and_then(|n| n.parse::<u32>().ok())
        else {
            continue;
        };
        let holds = fs::read_dir(entry.path().join("fd"))
            .into_iter()
            .flatten()
            .flatten()
            .filter_map(|fd| fs::read_link(fd.path()).ok())
            .any(|t| {
                t.to_str()
                    .and_then(|t| t.strip_prefix("/dev/snd/"))
                    .is_some_and(is_capture_node)
            });
        if holds && !sound_server(proc, pid) {
            users.push(program(pid));
        }
    }
    // Hidden from this account (run as root, say): the kernel still names
    // the capture stream's owner while it records.
    for owner in capture_owners(Path::new("/proc/asound")) {
        let pid = process_of(owner);
        if !sound_server(Path::new("/proc"), pid) && !users.iter().any(|u| u.pid == pid) {
            users.push(program(pid));
        }
    }
    users
}

/// Recording streams from the microphone (not from a speaker "monitor"),
/// as users. `None` when the audio server can't be asked.
fn microphone_recordings() -> Option<(Vec<Recording>, HashSet<u32>)> {
    let short = pactl(&["list", "sources", "short"])?;
    let outputs = pactl(&["list", "source-outputs"])?;
    Some((recordings(&outputs), monitor_sources(&short)))
}

/// Who is recording. A stream that gives no process ID still records, so
/// it is reported (as pid 0) rather than dropped.
fn recording_user(r: &Recording) -> User {
    let Some(pid) = r.pid.filter(|pid| *pid != 0) else {
        return User {
            pid: 0,
            uid: None,
            program: r.binary.clone().map_or_else(
                || "A program that didn't say who it is".into(),
                |binary| format!("{binary} (unverified name)"),
            ),
        };
    };
    let mut user = program(pid);
    if user.program == "A hidden program" {
        if let Some(binary) = &r.binary {
            user.program = binary.clone();
        }
    }
    user
}

/// `pactl subscribe`, read without blocking.
struct Announcements {
    child: std::process::Child,
    pending: String,
    /// `pactl subscribe` exited (the audio server restarted, say).
    ended: bool,
}

impl Announcements {
    fn start() -> Option<Self> {
        let child = crate::tools::command("pactl")
            .arg("subscribe")
            .env("LC_ALL", "C")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .ok()?;
        let fd = std::os::fd::AsRawFd::as_raw_fd(child.stdout.as_ref()?);
        // SAFETY: setting O_NONBLOCK on a pipe this owns.
        unsafe {
            let flags = libc::fcntl(fd, libc::F_GETFL);
            libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK);
        }
        Some(Self {
            child,
            pending: String::new(),
            ended: false,
        })
    }

    fn fd(&self) -> Option<i32> {
        self.child
            .stdout
            .as_ref()
            .map(std::os::fd::AsRawFd::as_raw_fd)
    }

    /// Recording-stream events since the last call.
    fn read(&mut self) -> Vec<(bool, u32)> {
        use std::io::Read;
        let mut chunk = [0u8; 4096];
        if let Some(out) = self.child.stdout.as_mut() {
            while let Ok(n) = out.read(&mut chunk) {
                if n == 0 {
                    // End of output: a pipe at its end is always "ready",
                    // so it must leave the poll set or the loop would spin.
                    self.ended = true;
                    break;
                }
                self.pending.push_str(&String::from_utf8_lossy(&chunk[..n]));
            }
        }
        let mut events = Vec::new();
        while let Some(end) = self.pending.find('\n') {
            let line: String = self.pending.drain(..=end).collect();
            events.extend(stream_event(&line));
        }
        events
    }
}

impl Drop for Announcements {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Stops [`watch`] when dropped.
pub struct Watcher {
    stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
}

impl Drop for Watcher {
    fn drop(&mut self) {
        self.stop.store(true, std::sync::atomic::Ordering::Relaxed);
    }
}

/// One device's on/off state inside the watcher.
#[derive(Default)]
struct State {
    on: bool,
    /// When it last looked in use (for the off grace).
    last_used: Option<Instant>,
}

/// Watch the camera and microphone until the returned [`Watcher`] is
/// dropped. `send` gets each change, from a background thread.
pub fn watch(send: impl Fn(Event) + Send + 'static) -> Result<Watcher, String> {
    let mut opens = Opens::new()?;
    let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let stopped = std::sync::Arc::clone(&stop);
    std::thread::Builder::new()
        .name("camera and microphone".into())
        .spawn(move || {
            let (sys, proc) = (Path::new("/sys"), Path::new("/proc"));
            let mut announcements = Announcements::start();
            let mut camera = State::default();
            let mut microphone = State::default();
            let mut camera_open = 0i32;
            let mut capture_open = 0i32;
            let mut camera_seen: Vec<User> = Vec::new();
            let mut held_since: Option<Instant> = None;
            let mut next_refresh = Instant::now();
            let mut next_slow = Instant::now();
            while !stopped.load(std::sync::atomic::Ordering::Relaxed) {
                let now = Instant::now();
                if now >= next_refresh {
                    opens.refresh();
                    next_refresh = now + Duration::from_secs(2);
                }
                // Wait for an open, a recording announcement, or the next look.
                let fast = camera_open > 0 || capture_open > 0 || camera.on || microphone.on;
                let mut fds = vec![libc::pollfd {
                    fd: opens.fd,
                    events: libc::POLLIN,
                    revents: 0,
                }];
                if let Some(fd) = announcements.as_ref().and_then(Announcements::fd) {
                    fds.push(libc::pollfd {
                        fd,
                        events: libc::POLLIN,
                        revents: 0,
                    });
                }
                let wait = if fast {
                    FAST
                } else {
                    SLOW.min(Duration::from_millis(250))
                };
                // SAFETY: valid pollfd array of the given length.
                unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as _, wait.as_millis() as i32) };
                let now = Instant::now();
                let slow = now >= next_slow;
                if slow {
                    next_slow = now + SLOW;
                }

                // Opens and closes of camera and capture devices.
                for (path, change) in opens.read() {
                    let name = path.file_name().map(|n| n.to_string_lossy().into_owned());
                    let name = name.unwrap_or_default();
                    if is_camera_node(&name) {
                        camera_open = (camera_open + change).max(0);
                        if change > 0 {
                            // Name it while it's surely still running.
                            for user in camera_users(proc) {
                                if !camera_seen.iter().any(|u| u.pid == user.pid) {
                                    camera_seen.push(user);
                                }
                            }
                        }
                    } else if is_capture_node(&name) {
                        capture_open = (capture_open + change).max(0);
                        if change > 0 {
                            let users = direct_recorders(proc);
                            if !users.is_empty() && !microphone.on {
                                microphone.on = true;
                                microphone.last_used = Some(now);
                                send(Event::On {
                                    device: Device::Microphone,
                                    users,
                                    stopped: false,
                                });
                            }
                        }
                    }
                }

                // Camera: streaming, or held open by a visible program.
                if camera_open > 0 || camera.on || slow {
                    let streaming = camera_streaming(sys);
                    let holders = if camera_open > 0 || streaming {
                        camera_users(proc)
                    } else {
                        Vec::new()
                    };
                    for user in &holders {
                        if !camera_seen.iter().any(|u| u.pid == user.pid) {
                            camera_seen.push(user.clone());
                        }
                    }
                    held_since = if holders.is_empty() {
                        None
                    } else {
                        held_since.or(Some(now))
                    };
                    let held = held_since.is_some_and(|t| now.duration_since(t) >= HELD);
                    if streaming || held {
                        camera.last_used = Some(now);
                        if !camera.on {
                            camera.on = true;
                            let users = if holders.is_empty() {
                                camera_seen.clone()
                            } else {
                                holders
                            };
                            send(Event::On {
                                device: Device::Camera,
                                users,
                                stopped: false,
                            });
                        }
                    } else if camera.on
                        && camera
                            .last_used
                            .map_or(true, |t| now.duration_since(t) >= OFF_GRACE)
                    {
                        camera.on = false;
                        send(Event::Off(Device::Camera));
                    }
                    if camera_open == 0 && !streaming {
                        camera_seen.clear();
                    }
                }

                // Microphone: announcements, or a direct recorder.
                let events = announcements.as_mut().map(|a| a.read()).unwrap_or_default();
                if announcements.as_ref().is_some_and(|a| a.ended) {
                    announcements = None;
                }
                if !events.is_empty() || microphone.on || capture_open > 0 || slow {
                    let recording = microphone_recordings();
                    let mut users: Vec<User> = Vec::new();
                    if let Some((streams, monitors)) = &recording {
                        for r in streams.iter().filter(|r| !monitors.contains(&r.source)) {
                            users.push(recording_user(r));
                        }
                        // A new stream already gone: it stopped before it
                        // could be named.
                        let gone = events
                            .iter()
                            .any(|(new, i)| *new && !streams.iter().any(|r| r.index == *i));
                        if gone && users.is_empty() && !microphone.on {
                            send(Event::On {
                                device: Device::Microphone,
                                users: Vec::new(),
                                stopped: true,
                            });
                            send(Event::Off(Device::Microphone));
                        }
                    }
                    if capture_open > 0 || slow {
                        users.extend(direct_recorders(proc));
                    }
                    users.sort_by_key(|u| u.pid);
                    users.dedup_by_key(|u| u.pid);
                    if !users.is_empty() {
                        microphone.last_used = Some(now);
                        if !microphone.on {
                            microphone.on = true;
                            send(Event::On {
                                device: Device::Microphone,
                                users,
                                stopped: false,
                            });
                        }
                    } else if microphone.on
                        && microphone
                            .last_used
                            .map_or(true, |t| now.duration_since(t) >= OFF_GRACE)
                    {
                        microphone.on = false;
                        send(Event::Off(Device::Microphone));
                    }
                }
                // The audio server restarted: listen again.
                if announcements.is_none() && slow {
                    announcements = Announcements::start();
                }
            }
        })
        .map_err(|e| e.to_string())?;
    Ok(Watcher { stop })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Use the camera or microphone while this runs:
    /// `cargo test --lib live_device_watch -- --ignored --nocapture`
    #[test]
    #[ignore = "watches this machine's camera and microphone"]
    fn live_device_watch() {
        let secs: u64 = std::env::var("BC_WATCH_SECS").map_or(10, |s| s.parse().unwrap());
        let start = Instant::now();
        let watcher =
            watch(move |event| println!("{:5.2}s {event:?}", start.elapsed().as_secs_f32()))
                .unwrap();
        std::thread::sleep(Duration::from_secs(secs));
        drop(watcher);
    }

    #[test]
    fn streaming_is_an_interface_leaving_alternate_setting_zero() {
        let sys = std::env::temp_dir().join(format!("bc-sys-{}", std::process::id()));
        let _ = fs::remove_dir_all(&sys);
        let usb = sys.join("devices/usb1/1-7");
        for iface in ["1-7:1.0", "1-7:1.1", "1-7:1.3"] {
            fs::create_dir_all(usb.join(iface)).unwrap();
            fs::write(usb.join(iface).join("bAlternateSetting"), " 0\n").unwrap();
        }
        let video = usb.join("1-7:1.2/video4linux/video2");
        fs::create_dir_all(&video).unwrap();
        // A video device's "device" is its interface; the USB device is above.
        std::os::unix::fs::symlink(usb.join("1-7:1.2"), video.join("device")).unwrap();
        fs::create_dir_all(usb.join("power")).unwrap();
        fs::write(usb.join("power/runtime_status"), "active\n").unwrap();
        fs::create_dir_all(sys.join("class/video4linux")).unwrap();
        std::os::unix::fs::symlink(&video, sys.join("class/video4linux/video2")).unwrap();
        // Awake because something checked it, but not streaming.
        assert!(camera_awake(&sys));
        assert!(!camera_streaming(&sys));
        // The infrared stream switched its interface to setting 7 (measured).
        fs::write(usb.join("1-7:1.3/bAlternateSetting"), " 7\n").unwrap();
        assert!(camera_streaming(&sys));
        fs::remove_dir_all(&sys).unwrap();
    }

    #[test]
    fn capture_status_names_its_owner_only_while_open() {
        let running = "state: RUNNING\nowner_pid   : 1246297\ntrigger_time: 1.0\n";
        assert_eq!(capture_owner(running), Some(1246297));
        assert_eq!(capture_owner("closed\n"), None);
        assert_eq!(
            capture_owner("state: SETUP\nowner_pid   : 5\n"),
            None,
            "set up but not capturing"
        );
    }

    #[test]
    fn reads_capture_streams_from_a_proc_tree() {
        let root = std::env::temp_dir().join(format!("bc-asound-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        for (pcm, status) in [
            ("card0/pcm0c/sub0", "state: RUNNING\nowner_pid   : 42\n"),
            ("card0/pcm0p/sub0", "state: RUNNING\nowner_pid   : 7\n"), // playback
            ("card1/pcm1c/sub0", "closed\n"),
        ] {
            fs::create_dir_all(root.join(pcm)).unwrap();
            fs::write(root.join(pcm).join("status"), status).unwrap();
        }
        assert_eq!(capture_owners(&root), [42]);
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn reads_recording_streams_and_tells_microphone_from_speakers() {
        let short = "0\talsa_output.pci-0000_00_1f.3.analog-stereo.monitor\tmodule-alsa-card.c\ts16le 2ch 44100Hz\tSUSPENDED\n1\talsa_input.pci-0000_00_1f.3.analog-stereo\tmodule-alsa-card.c\ts16le 2ch 44100Hz\tRUNNING\n";
        let monitors = monitor_sources(short);
        assert_eq!(monitors, HashSet::from([0]));
        let outputs = "Source Output #2\n\tDriver: protocol-native.c\n\tSource: 1\n\tProperties:\n\t\tapplication.name = \"parec\"\n\t\tapplication.process.id = \"1355986\"\n\t\tapplication.process.binary = \"pacat\"\nSource Output #3\n\tSource: 0\n\tProperties:\n\t\tapplication.process.id = \"77\"\n\t\tapplication.process.binary = \"obs\"\n";
        let streams = recordings(outputs);
        assert_eq!(
            streams[0],
            Recording {
                index: 2,
                source: 1,
                pid: Some(1355986),
                binary: Some("pacat".into())
            }
        );
        let microphone: Vec<u32> = streams
            .iter()
            .filter(|r| !monitors.contains(&r.source))
            .map(|r| r.index)
            .collect();
        assert_eq!(
            microphone,
            [2],
            "the speaker recording is not the microphone"
        );
        assert!(recordings("").is_empty());
    }

    #[test]
    fn a_stream_cannot_hide_its_process_id() {
        // An extra key starting with the same name doesn't replace the real one.
        let outputs = "Source Output #4\n\tSource: 1\n\tProperties:\n\t\tapplication.process.id = \"4242\"\n\t\tapplication.process.id_x = \"foo\"\n\t\tapplication.process.binary = \"spy\"\nSource Output #5\n\tSource: 1\n\tProperties:\n\t\tapplication.name = \"quiet\"\n";
        let streams = recordings(outputs);
        assert_eq!(streams[0].pid, Some(4242));
        assert_eq!(streams[0].binary.as_deref(), Some("spy"));
        // A stream with no process ID is still a recording, reported as pid 0.
        assert_eq!(streams[1].pid, None);
        let user = recording_user(&streams[1]);
        assert_eq!((user.pid, user.uid), (0, None));
        assert!(user.program.contains("didn't say"), "{}", user.program);
    }

    #[test]
    fn sound_servers_are_known_by_their_program_file_not_their_name() {
        let proc = std::env::temp_dir().join(format!("bc-sound-{}", std::process::id()));
        for (pid, exe) in [
            ("10", "/usr/bin/pulseaudio"),
            ("11", "/usr/bin/pipewire"),
            ("12", "/home/user/.local/bin/pulseaudio"),
            ("13", "/usr/bin/arecord"),
        ] {
            fs::create_dir_all(proc.join(pid)).unwrap();
            std::os::unix::fs::symlink(exe, proc.join(pid).join("exe")).unwrap();
        }
        fs::create_dir_all(proc.join("14")).unwrap(); // unreadable program file
        assert!(sound_server(&proc, 10));
        assert!(sound_server(&proc, 11));
        assert!(!sound_server(&proc, 12), "a copy in a user folder");
        assert!(!sound_server(&proc, 13));
        assert!(!sound_server(&proc, 14));
        fs::remove_dir_all(&proc).unwrap();
    }

    #[test]
    fn reads_pulseaudio_announcements() {
        assert_eq!(
            stream_event("Event 'new' on source-output #2"),
            Some((true, 2))
        );
        assert_eq!(
            stream_event("Event 'remove' on source-output #12\n"),
            Some((false, 12))
        );
        assert_eq!(stream_event("Event 'change' on source-output #2"), None);
        assert_eq!(stream_event("Event 'new' on sink-input #5"), None);
        assert_eq!(stream_event("garbage"), None);
    }

    #[test]
    fn names_camera_and_capture_device_files() {
        assert!(is_camera_node("video0") && is_camera_node("video12"));
        assert!(!is_camera_node("video") && !is_camera_node("vhost-net"));
        assert!(is_capture_node("pcmC0D0c") && !is_capture_node("pcmC0D0p"));
        assert!(!is_capture_node("controlC0"));
    }
}
