//! Notice programs taking pictures of the screen on X11.
//!
//! X11 has no way to refuse a screenshot: any program on the display may ask
//! the X server for the screen's contents. What BeauCold can do is notice
//! every such request as it happens. The X server's RECORD extension shows
//! the requests other programs send; a screenshot is a `GetImage` (or the
//! faster MIT-SHM `ShmGetImage`) of the whole screen, the root window, or of
//! another program's window. Copying another program's window into a picture
//! of one's own (`CopyArea`, `CopyPlane`, RENDER's `CreatePicture`) or naming
//! its contents with Composite (`NameWindowPixmap`, how window capture works)
//! counts too. Every X client gets its own range of resource IDs, so an ID
//! tells who created the window: programs reading back their own windows are
//! not counted, nor is the desktop's compositor, which draws every window.
//! The X-Resource extension then names the program that sent the request.
//!
//! Screenshot tools, VNC servers and screen sharing all work this way, so one
//! alert covers them all: a screenshot alerts once; continuous capture alerts
//! at its first frame and again only after it has been quiet for a while.
//!
//! GNOME can also take the picture itself, inside GNOME Shell, when a program
//! asks over D-Bus: through the desktop portal (any program, no dialog for
//! programs that aren't sandboxed) or GNOME Shell's own screenshot service.
//! Those never reach the X server, so [`watch_dbus`] listens on the session
//! bus for such requests and names the program that sent them.
use std::{
    collections::HashMap,
    fs,
    os::unix::fs::MetadataExt,
    path::Path,
    sync::Arc,
    time::{Duration, Instant},
};
use x11rb::{
    connection::{Connection, RequestConnection},
    protocol::{
        record::{self, ConnectionExt as _},
        res::{self, ConnectionExt as _},
    },
    rust_connection::RustConnection,
};

/// One program reading the whole screen.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Shot {
    /// None for a program connected over the network.
    pub pid: Option<u32>,
    pub uid: Option<u32>,
    pub program: String,
    pub width: u16,
    pub height: u16,
}

impl Shot {
    pub fn detail(&self) -> String {
        // The size isn't shown: many tools read the screen in strips, so the
        // first request says little about how much was captured.
        let who = match (self.pid, self.uid) {
            (Some(pid), Some(uid)) => format!("pid {pid}, uid {uid}"),
            (Some(pid), None) => format!("pid {pid}"),
            _ => "connected over the network".into(),
        };
        format!("{} took a picture of your screen ({who})", self.program)
    }

    /// For a request to record the screen.
    pub fn recording_detail(&self) -> String {
        let who = match (self.pid, self.uid) {
            (Some(pid), Some(uid)) => format!("pid {pid}, uid {uid}"),
            (Some(pid), None) => format!("pid {pid}"),
            _ => "connected over the network".into(),
        };
        format!("{} asked to record your screen ({who})", self.program)
    }
}

#[derive(Clone, Debug)]
pub enum Event {
    /// The watcher is running.
    Watching,
    Shot(Shot),
    /// The watcher can't run here (no X display, or no RECORD extension).
    Unavailable(String),
    /// Part of the watching can't run; worth a line in the activity feed.
    Notice(String),
    /// GNOME saved a screenshot or started saving a screen recording.
    Saved(Saved),
    /// A program asked GNOME (or the desktop portal) to record the screen.
    RecordingAsked(Shot),
}

/// A screenshot or screen recording GNOME Shell made itself (the PrintScreen
/// key, or a program pressing it), which never reaches the X server.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Saved {
    pub path: std::path::PathBuf,
    /// A screen recording rather than a screenshot.
    pub recording: bool,
}

impl Saved {
    pub fn detail(&self) -> String {
        let name = self
            .path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        let (what, how) = if self.recording {
            (
                "GNOME is recording your screen",
                "GNOME's screen recorder (Ctrl+Shift+Alt+R)",
            )
        } else {
            ("GNOME took a screenshot", "the PrintScreen key")
        };
        format!("{what}, saved as {name}. That is {how}, or a program pressing it for you.")
    }
}

/// `GetImage` in the core protocol.
const GET_IMAGE: u8 = 73;
/// `CopyArea` and `CopyPlane` in the core protocol.
const COPY_AREA: u8 = 62;
const COPY_PLANE: u8 = 63;
/// `ShmGetImage` in MIT-SHM.
const SHM_GET_IMAGE: u8 = 4;
/// `NameWindowPixmap` in Composite.
const NAME_WINDOW_PIXMAP: u8 = 6;
/// `CreatePicture` in RENDER.
const CREATE_PICTURE: u8 = 4;
/// RECORD categories.
const FROM_CLIENT: u8 = 1;
const CLIENT_DIED: u8 = 3;
const END_OF_DATA: u8 = 5;
/// A capture counts as new again after this long without requests.
pub const QUIET: Duration = Duration::from_secs(10);

/// A request for a drawable's contents: which drawable, and how much of it
/// (0 by 0 when the request doesn't say).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Read {
    pub drawable: u32,
    pub width: u16,
    pub height: u16,
}

/// The extensions' request numbers on this X server, where it has them.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Majors {
    pub shm: Option<u8>,
    pub composite: Option<u8>,
    pub render: Option<u8>,
}

/// Whether reading `drawable` reads pixels its reader didn't make: the root
/// window (made by the server) or a window or pixmap of another client. The
/// part of an ID outside `mask` is the base of the client that created it.
pub fn foreign(drawable: u32, reader_base: u32, mask: u32) -> bool {
    drawable & !mask != reader_base
}

/// Find requests that read a drawable's contents in RECORD data, which holds
/// one or more whole client requests in the client's byte order.
pub fn image_reads(mut data: &[u8], swapped: bool, majors: Majors) -> Vec<Read> {
    let u16_at = |b: &[u8], i: usize| {
        let v = [b[i], b[i + 1]];
        if swapped == cfg!(target_endian = "little") {
            u16::from_be_bytes(v)
        } else {
            u16::from_le_bytes(v)
        }
    };
    let u32_at = |b: &[u8], i: usize| {
        let v = [b[i], b[i + 1], b[i + 2], b[i + 3]];
        if swapped == cfg!(target_endian = "little") {
            u32::from_be_bytes(v)
        } else {
            u32::from_le_bytes(v)
        }
    };
    let mut found = Vec::new();
    while data.len() >= 4 {
        // Length in 4-byte units; 0 means BIG-REQUESTS, with the real length next.
        let (len, body) = match u16_at(data, 2) as usize {
            0 if data.len() >= 8 => (u32_at(data, 4) as usize * 4, 4),
            0 => break,
            n => (n * 4, 0),
        };
        if len < 4 || len > data.len() {
            break;
        }
        let request = &data[..len];
        let (opcode, minor) = (Some(request[0]), request[1]);
        // (where the drawable is, where its width and height are, the
        // smallest valid request)
        let layout = if opcode == Some(GET_IMAGE) || opcode == majors.shm && minor == SHM_GET_IMAGE
        {
            Some((4, Some(12), 16))
        } else if opcode == Some(COPY_AREA) || opcode == Some(COPY_PLANE) {
            Some((4, Some(24), 28))
        } else if opcode == majors.composite && minor == NAME_WINDOW_PIXMAP {
            Some((4, None, 12))
        } else if opcode == majors.render && minor == CREATE_PICTURE {
            Some((8, None, 20))
        } else {
            None
        };
        if let Some((at, size, min)) = layout {
            if request.len() >= body + min {
                let (width, height) = size.map_or((0, 0), |w| {
                    (u16_at(request, body + w), u16_at(request, body + w + 2))
                });
                found.push(Read {
                    drawable: u32_at(request, body + at),
                    width,
                    height,
                });
            }
        }
        data = &data[len..];
    }
    found
}

/// Decides which reads deserve an alert: one per capture, not one per frame.
#[derive(Default)]
pub struct Throttle {
    last: HashMap<u32, Instant>,
}

impl Throttle {
    /// Record a read by `client`; true when it starts a new capture.
    pub fn fresh(&mut self, client: u32, now: Instant) -> bool {
        let new = self
            .last
            .get(&client)
            .map_or(true, |t| now.duration_since(*t) >= QUIET);
        self.last.insert(client, now);
        self.last.retain(|_, t| now.duration_since(*t) < QUIET * 6);
        new
    }

    /// A client disconnected. The X server hands its id to the next program
    /// that connects, which must count as a new capture.
    pub fn forget(&mut self, client: u32) {
        self.last.remove(&client);
    }
}

fn program(pid: u32) -> (String, Option<u32>) {
    let name = std::fs::read_to_string(format!("/proc/{pid}/comm"))
        .map(|c| c.trim_end().to_owned())
        .unwrap_or_else(|_| "A hidden program".into());
    let uid = std::fs::metadata(format!("/proc/{pid}"))
        .ok()
        .map(|m| m.uid());
    (name, uid)
}

/// The process behind an X client, from X-Resource.
fn client_pid(conn: &RustConnection, xid_base: u32) -> Option<u32> {
    let reply = conn
        .res_query_client_ids(&[res::ClientIdSpec {
            client: xid_base,
            mask: res::ClientIdMask::LOCAL_CLIENT_PID,
        }])
        .ok()?
        .reply()
        .ok()?;
    reply.ids.first()?.value.first().copied()
}

/// The desktop compositor's client base, looked up again every few seconds
/// in case it restarts. It owns the `_NET_WM_CM_S<screen>` selection.
#[derive(Default)]
struct Compositor {
    base: Option<u32>,
    checked: Option<Instant>,
}

impl Compositor {
    fn base(&mut self, conn: &RustConnection, selection: &str, mask: u32) -> Option<u32> {
        use x11rb::protocol::xproto::ConnectionExt as _;
        if self
            .checked
            .map_or(true, |t| t.elapsed() >= Duration::from_secs(5))
        {
            self.checked = Some(Instant::now());
            self.base = (|| {
                let atom = conn
                    .intern_atom(true, selection.as_bytes())
                    .ok()?
                    .reply()
                    .ok()?
                    .atom;
                let owner = conn.get_selection_owner(atom).ok()?.reply().ok()?.owner;
                (atom != 0 && owner != 0).then_some(owner & !mask)
            })();
        }
        self.base
    }
}

/// Stops the watcher when dropped.
pub struct Watcher {
    control: Arc<RustConnection>,
    context: u32,
}

impl Drop for Watcher {
    fn drop(&mut self) {
        // Ends the recording, which ends the watching thread.
        let _ = self.control.record_disable_context(self.context);
        let _ = self.control.record_free_context(self.context);
        let _ = self.control.flush();
    }
}

/// Start watching for screenshots. `send` receives events from a background
/// thread until the returned [`Watcher`] is dropped.
pub fn watch(send: impl Fn(Event) + Send + 'static) -> Result<Watcher, String> {
    let unavailable = |why: &str| format!("Screenshot alerts can't run here: {why}.");
    let (control, screen) = RustConnection::connect(None)
        .map_err(|_| unavailable("no X display (Wayland sessions aren't supported yet)"))?;
    let (data, _) = RustConnection::connect(None).map_err(|_| unavailable("no X display"))?;
    for name in [record::X11_EXTENSION_NAME, res::X11_EXTENSION_NAME] {
        if control.extension_information(name).ok().flatten().is_none() {
            return Err(unavailable(&format!(
                "the X server has no {name} extension"
            )));
        }
    }
    let major = |name: &'static str| {
        control
            .extension_information(name)
            .ok()
            .flatten()
            .map(|e| e.major_opcode)
    };
    let majors = Majors {
        shm: major(x11rb::protocol::shm::X11_EXTENSION_NAME),
        composite: major("Composite"),
        render: major("RENDER"),
    };
    let mask = control.setup().resource_id_mask;
    let none8 = record::Range8 { first: 0, last: 0 };
    let none_ext = record::ExtRange {
        major: none8,
        minor: record::Range16 { first: 0, last: 0 },
    };
    let range = |first: u8, last: u8, ext: Option<(u8, u8)>| record::Range {
        core_requests: record::Range8 { first, last },
        core_replies: none8,
        ext_requests: ext.map_or(none_ext, |(major, minor)| record::ExtRange {
            major: record::Range8 {
                first: major,
                last: major,
            },
            minor: record::Range16 {
                first: u16::from(minor),
                last: u16::from(minor),
            },
        }),
        ext_replies: none_ext,
        delivered_events: none8,
        device_events: none8,
        errors: none8,
        client_started: false,
        client_died: false,
    };
    let mut ranges = vec![
        range(GET_IMAGE, GET_IMAGE, None),
        range(COPY_AREA, COPY_PLANE, None),
    ];
    ranges[0].client_died = true;
    for (major, minor) in [
        (majors.shm, SHM_GET_IMAGE),
        (majors.composite, NAME_WINDOW_PIXMAP),
        (majors.render, CREATE_PICTURE),
    ] {
        if let Some(major) = major {
            ranges.push(range(0, 0, Some((major, minor))));
        }
    }
    let context = control.generate_id().map_err(|e| e.to_string())?;
    control
        .record_create_context(context, 0, &[record::CS::ALL_CLIENTS.into()], &ranges)
        .map_err(|e| e.to_string())?
        .check()
        .map_err(|e| unavailable(&format!("RECORD refused ({e})")))?;
    let control = Arc::new(control);
    let lookup = Arc::clone(&control);
    let own_pid = std::process::id();
    let compositor_selection = format!("_NET_WM_CM_S{screen}");
    std::thread::Builder::new()
        .name(crate::THREAD_NAME.into())
        .spawn(move || {
            let replies = match data.record_enable_context(context) {
                Ok(replies) => replies,
                Err(e) => {
                    send(Event::Unavailable(format!(
                        "Screenshot alerts stopped: {e}"
                    )));
                    return;
                }
            };
            send(Event::Watching);
            let mut throttle = Throttle::default();
            let mut compositor = Compositor::default();
            for reply in replies {
                let Ok(reply) = reply else { break };
                match reply.category {
                    END_OF_DATA => break,
                    CLIENT_DIED => {
                        throttle.forget(reply.xid_base);
                        continue;
                    }
                    FROM_CLIENT => (),
                    _ => continue,
                }
                let screen_reads = image_reads(&reply.data, reply.client_swapped, majors)
                    .into_iter()
                    .filter(|r| foreign(r.drawable, reply.xid_base, mask));
                for read in screen_reads {
                    // The compositor draws every window, so it reads them all.
                    if compositor.base(&lookup, &compositor_selection, mask) == Some(reply.xid_base)
                    {
                        continue;
                    }
                    if !throttle.fresh(reply.xid_base, Instant::now()) {
                        continue;
                    }
                    let pid = client_pid(&lookup, reply.xid_base);
                    if pid == Some(own_pid) {
                        continue;
                    }
                    let (program, uid) = match pid {
                        Some(pid) => program(pid),
                        None => ("A program on another computer".into(), None),
                    };
                    send(Event::Shot(Shot {
                        pid,
                        uid,
                        program,
                        width: read.width,
                        height: read.height,
                    }));
                }
            }
        })
        .map_err(|e| e.to_string())?;
    Ok(Watcher { control, context })
}

/// Requests that make GNOME take a screenshot for the caller.
const SCREENSHOT_CALLS: [&str; 4] = [
    "type='method_call',interface='org.freedesktop.portal.Screenshot',member='Screenshot'",
    "type='method_call',interface='org.gnome.Shell.Screenshot'",
    // Screen recordings: GNOME's own (which can save anywhere, not only to
    // the Videos folder watched for new files), and the portal's.
    "type='method_call',interface='org.gnome.Shell.Screencast'",
    "type='method_call',interface='org.freedesktop.portal.ScreenCast',member='Start'",
];

/// Whether a watched call asks to record the screen rather than take a
/// picture of it.
fn records(interface: Option<&str>) -> bool {
    matches!(
        interface,
        Some("org.gnome.Shell.Screencast" | "org.freedesktop.portal.ScreenCast")
    )
}

/// The desktop portal's backends, which pass portal requests on to GNOME Shell.
const PORTAL_BACKENDS: [&str; 2] = [
    "/usr/libexec/xdg-desktop-portal-gnome",
    "/usr/libexec/xdg-desktop-portal-gtk",
];

/// Whether a request should alert. The portal's backend passes each portal
/// request on to GNOME Shell's own screenshot service; that relay is the same
/// screenshot, already reported when the program asked the portal. The relay
/// is recognized by its program file (`exe`, a link in `/proc`), never by its
/// process name, which any program can set to anything.
pub fn reportable_caller(exe: Option<&Path>, interface: Option<&str>) -> bool {
    let relay = interface == Some("org.gnome.Shell.Screenshot")
        && exe.is_some_and(|exe| PORTAL_BACKENDS.iter().any(|b| exe == Path::new(b)));
    !relay
}

/// Watch the session bus for programs asking GNOME for a screenshot, until
/// the future is dropped. Reports through `send` like [`watch`].
pub async fn watch_dbus(send: impl Fn(Event)) {
    use iced::futures::StreamExt;
    let unavailable = |e: zbus::Error| {
        Event::Notice(format!(
            "Screenshots taken through GNOME's screenshot service can't be watched: {e}"
        ))
    };
    let start = async {
        let monitor = zbus::Connection::session().await?;
        let lookup = zbus::Connection::session().await?;
        let rules = SCREENSHOT_CALLS
            .iter()
            .map(|r| zbus::MatchRule::try_from(*r))
            .collect::<Result<Vec<_>, _>>()?;
        zbus::fdo::MonitoringProxy::new(&monitor)
            .await?
            .become_monitor(&rules, 0)
            .await?;
        let names = zbus::fdo::DBusProxy::new(&lookup).await?;
        Ok::<_, zbus::Error>((monitor, names))
    };
    let (monitor, names) = match start.await {
        Ok(started) => started,
        Err(e) => return send(unavailable(e)),
    };
    let mut calls = zbus::MessageStream::from(&monitor);
    while let Some(message) = calls.next().await {
        let Ok(message) = message else { continue };
        let header = message.header();
        if header.message_type() != zbus::message::Type::MethodCall {
            continue;
        }
        let Some(sender) = header.sender() else {
            continue;
        };
        let pid = names
            .get_connection_unix_process_id(zbus::names::BusName::Unique(sender.to_owned()))
            .await
            .ok();
        let (program, uid) = match pid {
            Some(pid) => program(pid),
            None => ("A program".into(), None),
        };
        let exe = pid.and_then(|pid| fs::read_link(format!("/proc/{pid}/exe")).ok());
        let interface = header.interface().map(|i| i.as_str());
        if pid == Some(std::process::id()) || !reportable_caller(exe.as_deref(), interface) {
            continue;
        }
        let shot = Shot {
            pid,
            uid,
            program,
            width: 0,
            height: 0,
        };
        send(if records(interface) {
            Event::RecordingAsked(shot)
        } else {
            Event::Shot(shot)
        });
    }
}

/// Whether a new file is one of GNOME's screenshots or screen recordings,
/// and which. GNOME names them "Screenshot from …" and "Screencast from …"
/// (and in older versions "Screenshot …").
pub fn gnome_capture(name: &str) -> Option<bool> {
    if name.starts_with('.') {
        return None;
    }
    if name.starts_with("Screencast") {
        Some(true)
    } else if name.starts_with("Screenshot") {
        Some(false)
    } else {
        None
    }
}

/// The folders GNOME saves screenshots and recordings in: the Pictures and
/// Videos folders (from `user-dirs.dirs`) and their `Screenshots` and
/// `Screencasts` subfolders.
fn capture_folders(home: &Path) -> Vec<std::path::PathBuf> {
    let dirs = fs::read_to_string(home.join(".config/user-dirs.dirs")).unwrap_or_default();
    let dir = |key: &str, fallback: &str| {
        dirs.lines()
            .find_map(|l| l.strip_prefix(key)?.strip_prefix('='))
            .map(|v| {
                v.trim()
                    .trim_matches('"')
                    .replace("$HOME", &home.to_string_lossy())
            })
            .map(std::path::PathBuf::from)
            .unwrap_or_else(|| home.join(fallback))
    };
    let pictures = dir("XDG_PICTURES_DIR", "Pictures");
    let videos = dir("XDG_VIDEOS_DIR", "Videos");
    vec![
        pictures.join("Screenshots"),
        pictures,
        videos.join("Screencasts"),
        videos,
    ]
}

/// Stops [`watch_saved`] when dropped.
pub struct SavedWatcher {
    stop: Arc<std::sync::atomic::AtomicBool>,
}

impl Drop for SavedWatcher {
    fn drop(&mut self) {
        self.stop.store(true, std::sync::atomic::Ordering::Relaxed);
    }
}

/// Report GNOME's own screenshots and screen recordings the moment their
/// files appear, until the returned watcher is dropped.
pub fn watch_saved(
    home: &Path,
    send: impl Fn(Event) + Send + 'static,
) -> Result<SavedWatcher, String> {
    // SAFETY: plain system call; the descriptor is closed when the thread ends.
    let fd = unsafe { libc::inotify_init1(libc::IN_CLOEXEC | libc::IN_NONBLOCK) };
    if fd < 0 {
        return Err(std::io::Error::last_os_error().to_string());
    }
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let stopped = Arc::clone(&stop);
    let home = home.to_path_buf();
    std::thread::Builder::new()
        .name(crate::THREAD_NAME.into())
        .spawn(move || {
            let mut watched: HashMap<i32, std::path::PathBuf> = HashMap::new();
            let mut next_refresh = Instant::now();
            let mut buffer = [0u8; 4096];
            while !stopped.load(std::sync::atomic::Ordering::Relaxed) {
                // The subfolders appear with the first screenshot or recording.
                if Instant::now() >= next_refresh {
                    next_refresh = Instant::now() + Duration::from_secs(5);
                    for folder in capture_folders(&home) {
                        if watched.values().any(|w| *w == folder) || !folder.is_dir() {
                            continue;
                        }
                        let Ok(c) = std::ffi::CString::new(folder.as_os_str().as_encoded_bytes())
                        else {
                            continue;
                        };
                        // SAFETY: valid descriptor and NUL-terminated path.
                        let wd = unsafe {
                            libc::inotify_add_watch(
                                fd,
                                c.as_ptr(),
                                libc::IN_CREATE | libc::IN_MOVED_TO,
                            )
                        };
                        if wd >= 0 {
                            watched.insert(wd, folder);
                        }
                    }
                }
                let mut pfd = libc::pollfd {
                    fd,
                    events: libc::POLLIN,
                    revents: 0,
                };
                // SAFETY: one valid pollfd.
                unsafe { libc::poll(&mut pfd, 1, 500) };
                loop {
                    // SAFETY: reads into a buffer of the given length.
                    let n = unsafe { libc::read(fd, buffer.as_mut_ptr().cast(), buffer.len()) };
                    if n <= 0 {
                        break;
                    }
                    let mut at = 0;
                    while at + 16 <= n as usize {
                        let word = |i: usize| {
                            u32::from_ne_bytes(
                                buffer[at + i..at + i + 4].try_into().expect("4 bytes"),
                            )
                        };
                        let (wd, mask, len) = (word(0) as i32, word(4), word(12) as usize);
                        let name = &buffer[at + 16..(at + 16 + len).min(n as usize)];
                        let name = String::from_utf8_lossy(name);
                        let name = name.trim_end_matches('\0');
                        if mask & libc::IN_IGNORED != 0 {
                            watched.remove(&wd);
                        } else if mask & libc::IN_ISDIR == 0 {
                            if let (Some(folder), Some(recording)) =
                                (watched.get(&wd), gnome_capture(name))
                            {
                                send(Event::Saved(Saved {
                                    path: folder.join(name),
                                    recording,
                                }));
                            }
                        }
                        at += 16 + len;
                    }
                }
            }
            // SAFETY: closing the descriptor this thread owns.
            unsafe { libc::close(fd) };
        })
        .map_err(|e| e.to_string())?;
    Ok(SavedWatcher { stop })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A request as a client sends it; `swapped` for a client whose byte
    /// order is the opposite of this machine's.
    fn sent(opcode: u8, minor: u8, drawable: u32, w: u16, h: u16, swapped: bool) -> Vec<u8> {
        let s16 = |v: u16| if swapped { v.swap_bytes() } else { v }.to_ne_bytes();
        let s32 = |v: u32| if swapped { v.swap_bytes() } else { v }.to_ne_bytes();
        let mut r = vec![opcode, minor];
        r.extend_from_slice(&s16(5)); // 5 units = 20 bytes
        r.extend_from_slice(&s32(drawable));
        r.extend_from_slice(&[0; 4]); // x, y
        r.extend_from_slice(&s16(w));
        r.extend_from_slice(&s16(h));
        r.extend_from_slice(&s32(u32::MAX));
        r
    }

    fn request(opcode: u8, minor: u8, drawable: u32, w: u16, h: u16) -> Vec<u8> {
        sent(opcode, minor, drawable, w, h, false)
    }

    #[test]
    fn finds_core_and_shm_screen_reads() {
        let mut data = request(GET_IMAGE, 2, 0x1e5, 1920, 1080);
        data.extend(request(130, SHM_GET_IMAGE, 0x1e5, 800, 600));
        data.extend(request(130, 3, 0x1e5, 10, 10)); // ShmPutImage: not a read
        let shm = Majors {
            shm: Some(130),
            ..Majors::default()
        };
        assert_eq!(
            image_reads(&data, false, shm),
            [
                Read {
                    drawable: 0x1e5,
                    width: 1920,
                    height: 1080
                },
                Read {
                    drawable: 0x1e5,
                    width: 800,
                    height: 600
                },
            ]
        );
        // Without MIT-SHM only the core request counts.
        assert_eq!(image_reads(&data, false, Majors::default()).len(), 1);
        // Truncated or nonsense data is ignored rather than misread.
        assert!(image_reads(&data[..10], false, shm).is_empty());
        assert!(image_reads(&[GET_IMAGE, 0, 0, 0], false, Majors::default()).is_empty());
    }

    /// A request with 32-bit `words` after its 4-byte header.
    fn raw(opcode: u8, minor: u8, words: &[u32]) -> Vec<u8> {
        let mut r = vec![opcode, minor];
        r.extend_from_slice(&(1 + words.len() as u16).to_ne_bytes());
        for w in words {
            r.extend_from_slice(&w.to_ne_bytes());
        }
        r
    }

    #[test]
    fn finds_copies_and_window_captures() {
        let majors = Majors {
            shm: Some(130),
            composite: Some(142),
            render: Some(139),
        };
        // CopyArea src=0x600001 dst=0x400002 gc, src x/y, dst x/y, 640x480.
        let copy = raw(
            COPY_AREA,
            0,
            &[
                0x600001,
                0x400002,
                0x400003,
                0,
                0,
                u32::from_ne_bytes({
                    let mut b = [0; 4];
                    b[..2].copy_from_slice(&640u16.to_ne_bytes());
                    b[2..].copy_from_slice(&480u16.to_ne_bytes());
                    b
                }),
            ],
        );
        let mut data = copy.clone();
        data.extend(raw(
            COPY_PLANE,
            0,
            &[0x600001, 0x400002, 0x400003, 0, 0, 0, 1],
        ));
        data.extend(raw(142, NAME_WINDOW_PIXMAP, &[0x600001, 0x400004]));
        data.extend(raw(142, 7, &[0x600001])); // another Composite request
        data.extend(raw(139, CREATE_PICTURE, &[0x400005, 0x600001, 0x21, 0]));
        data.extend(raw(139, 8, &[0, 0, 0, 0])); // a RENDER drawing request
        let reads = image_reads(&data, false, majors);
        assert_eq!(reads.len(), 4, "{reads:?}");
        assert!(reads.iter().all(|r| r.drawable == 0x600001), "{reads:?}");
        assert_eq!((reads[0].width, reads[0].height), (640, 480));
        // Without the extensions only the core copies count.
        assert_eq!(image_reads(&data, false, Majors::default()).len(), 2);
    }

    #[test]
    fn only_other_programs_pixels_count() {
        let mask = 0x001f_ffff;
        let reader = 0x0060_0000;
        // Its own windows and pixmaps are its own business.
        assert!(!foreign(0x0060_0001, reader, mask));
        assert!(!foreign(0x0060_1234, reader, mask));
        // The root window (made by the server) and another program's window aren't.
        assert!(foreign(0x0000_03d6, reader, mask));
        assert!(foreign(0x0480_000b, reader, mask));
    }

    #[test]
    fn reads_byte_swapped_clients() {
        let r = sent(GET_IMAGE, 2, 0x1e5, 1920, 1080, true);
        assert_eq!(
            image_reads(&r, true, Majors::default()),
            [Read {
                drawable: 0x1e5,
                width: 1920,
                height: 1080
            }]
        );
    }

    #[test]
    fn one_alert_per_capture_not_per_frame() {
        let t = Instant::now();
        let mut throttle = Throttle::default();
        assert!(throttle.fresh(7, t));
        // A VNC server or screen share reading every frame stays one alert.
        for i in 1..100 {
            assert!(!throttle.fresh(7, t + Duration::from_millis(33 * i)));
        }
        // Another program is its own capture.
        assert!(throttle.fresh(8, t + Duration::from_secs(1)));
        // After a quiet spell, a new screenshot alerts again.
        assert!(throttle.fresh(7, t + Duration::from_secs(20)));
        // A program that quits hands its id to the next one: that's new too.
        throttle.forget(7);
        assert!(throttle.fresh(7, t + Duration::from_secs(21)));
    }

    /// Take screenshots while this runs to check detection on real hardware:
    /// `cargo test --lib live_screenshot_watch -- --ignored --nocapture`
    #[test]
    #[ignore = "watches this machine's X display"]
    fn live_screenshot_watch() {
        let watcher = watch(|event| println!("{event:?}")).unwrap();
        std::thread::sleep(Duration::from_secs(
            std::env::var("BC_WATCH_SECS").map_or(20, |s| s.parse().unwrap()),
        ));
        drop(watcher);
        std::thread::sleep(Duration::from_millis(200));
    }

    #[test]
    fn the_portal_relay_is_not_a_second_screenshot() {
        let shell = Some("org.gnome.Shell.Screenshot");
        let portal = Path::new("/usr/libexec/xdg-desktop-portal-gnome");
        assert!(!reportable_caller(Some(portal), shell));
        // A program that renamed itself is still a different program file.
        assert!(reportable_caller(
            Some(Path::new("/tmp/xdg-desktop-portal-gnome")),
            shell
        ));
        assert!(reportable_caller(
            Some(Path::new("/usr/bin/python3")),
            shell
        ));
        assert!(reportable_caller(None, shell));
        // Only its relay to GNOME Shell is skipped, not portal calls it makes.
        assert!(reportable_caller(
            Some(portal),
            Some("org.freedesktop.portal.Screenshot")
        ));
        for rule in SCREENSHOT_CALLS {
            assert!(zbus::MatchRule::try_from(rule).is_ok(), "{rule}");
        }
    }

    /// Ask GNOME for screenshots while this runs:
    /// `cargo test --lib live_dbus_watch -- --ignored --nocapture`
    #[test]
    #[ignore = "watches this machine's session bus"]
    fn live_dbus_watch() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let secs = std::env::var("BC_WATCH_SECS").map_or(20, |s| s.parse().unwrap());
        runtime.block_on(async {
            let _ = tokio::time::timeout(
                Duration::from_secs(secs),
                watch_dbus(|event| println!("{event:?}")),
            )
            .await;
        });
    }

    /// Take a screenshot with PrintScreen while this runs:
    /// `cargo test --lib live_saved_watch -- --ignored --nocapture`
    #[test]
    #[ignore = "watches this account's Pictures and Videos folders"]
    fn live_saved_watch() {
        let secs: u64 = std::env::var("BC_WATCH_SECS").map_or(30, |s| s.parse().unwrap());
        let home = std::path::PathBuf::from(std::env::var_os("HOME").unwrap());
        let start = Instant::now();
        let watcher = watch_saved(&home, move |event| {
            println!("{:5.2}s {event:?}", start.elapsed().as_secs_f32())
        })
        .unwrap();
        std::thread::sleep(Duration::from_secs(secs));
        drop(watcher);
    }

    #[test]
    fn recognises_gnomes_screenshots_and_recordings() {
        assert_eq!(
            gnome_capture("Screenshot from 2026-11-21 20-10-03.png"),
            Some(false)
        );
        assert_eq!(gnome_capture("Screenshot_20261121_201003.png"), Some(false));
        assert_eq!(
            gnome_capture("Screencast from 2026-11-21 20-10-03.webm"),
            Some(true)
        );
        assert_eq!(gnome_capture("holiday.jpg"), None);
        assert_eq!(gnome_capture(".Screenshot-tmp"), None);
        let home = std::env::temp_dir().join(format!("bc-dirs-{}", std::process::id()));
        fs::create_dir_all(home.join(".config")).unwrap();
        fs::write(
            home.join(".config/user-dirs.dirs"),
            "XDG_PICTURES_DIR=\"$HOME/Bilder\"\n",
        )
        .unwrap();
        let folders = capture_folders(&home);
        assert_eq!(folders[0], home.join("Bilder/Screenshots"));
        assert_eq!(folders[2], home.join("Videos/Screencasts"), "fallback");
        fs::remove_dir_all(&home).unwrap();
        let saved = Saved {
            path: "/h/Pictures/Screenshots/Screenshot from x.png".into(),
            recording: false,
        };
        assert!(saved
            .detail()
            .contains("saved as Screenshot from x.png. That is the PrintScreen key"));
        let recording = Saved {
            path: "/h/Videos/Screencasts/Screencast from x.webm".into(),
            recording: true,
        };
        assert!(recording
            .detail()
            .contains("screen recorder (Ctrl+Shift+Alt+R)"));
    }

    #[test]
    fn describes_the_program() {
        let shot = Shot {
            pid: Some(42),
            uid: Some(1000),
            program: "xwd".into(),
            width: 1920,
            height: 1080,
        };
        assert_eq!(
            shot.detail(),
            "xwd took a picture of your screen (pid 42, uid 1000)"
        );
    }
}
