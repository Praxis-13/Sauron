//! Web browsers whose profile can be encrypted: where each keeps its
//! profile and caches, what it's called in the app menu, and whether it is
//! running right now.
use std::{
    fs,
    os::unix::ffi::OsStrExt,
    path::{Path, PathBuf},
};

#[derive(Debug)]
pub struct Browser {
    /// Short name, also used on the command line (`beaucold --browser chrome`).
    pub id: &'static str,
    pub name: &'static str,
    /// The profile folder, relative to the home folder.
    pub profile: &'static str,
    /// Cache folders outside the profile, relative to the home folder.
    pub caches: &'static [&'static str],
    /// Cache folders inside the profile (any depth): rebuilt by the browser,
    /// so they're left out when encrypting and cleared when locking.
    pub profile_caches: &'static [&'static str],
    /// The browser's app menu entries (`.desktop` files).
    pub launchers: &'static [&'static str],
}

const CHROMIUM_CACHES: &[&str] = &[
    "Cache",
    "Code Cache",
    "GPUCache",
    "GrShaderCache",
    "ShaderCache",
    "GraphiteDawnCache",
    "DawnGraphiteCache",
    "DawnWebGPUCache",
    "component_crx_cache",
    // Not "Service Worker/CacheStorage": web apps keep offline data there.
    "Service Worker/ScriptCache",
];

// Not "OfflineCache": it can hold web apps' offline data.
const FIREFOX_CACHES: &[&str] = &["cache2", "startupCache", "shader-cache"];

pub const BROWSERS: &[Browser] = &[
    Browser {
        id: "firefox",
        name: "Firefox",
        profile: ".mozilla",
        caches: &[".cache/mozilla"],
        profile_caches: FIREFOX_CACHES,
        launchers: &["firefox.desktop"],
    },
    Browser {
        id: "zen",
        name: "Zen Browser",
        profile: ".zen",
        caches: &[".cache/zen"],
        profile_caches: FIREFOX_CACHES,
        launchers: &[
            "zen-browser.desktop",
            "zen.desktop",
            "app.zen_browser.zen.desktop",
        ],
    },
    Browser {
        id: "librewolf",
        name: "LibreWolf",
        profile: ".librewolf",
        caches: &[".cache/librewolf"],
        profile_caches: FIREFOX_CACHES,
        launchers: &["librewolf.desktop", "io.gitlab.librewolf-community.desktop"],
    },
    Browser {
        id: "floorp",
        name: "Floorp",
        profile: ".floorp",
        caches: &[".cache/floorp"],
        profile_caches: FIREFOX_CACHES,
        launchers: &["floorp.desktop", "one.ablaze.floorp.desktop"],
    },
    Browser {
        id: "waterfox",
        name: "Waterfox",
        profile: ".waterfox",
        caches: &[".cache/waterfox"],
        profile_caches: FIREFOX_CACHES,
        launchers: &["waterfox.desktop"],
    },
    Browser {
        id: "chrome",
        name: "Google Chrome",
        profile: ".config/google-chrome",
        caches: &[".cache/google-chrome"],
        profile_caches: CHROMIUM_CACHES,
        launchers: &["google-chrome.desktop", "com.google.Chrome.desktop"],
    },
    Browser {
        id: "chromium",
        name: "Chromium",
        profile: ".config/chromium",
        caches: &[".cache/chromium"],
        profile_caches: CHROMIUM_CACHES,
        launchers: &["chromium.desktop", "chromium-browser.desktop"],
    },
    Browser {
        id: "brave",
        name: "Brave",
        profile: ".config/BraveSoftware/Brave-Browser",
        caches: &[".cache/BraveSoftware"],
        profile_caches: CHROMIUM_CACHES,
        launchers: &["brave-browser.desktop", "com.brave.Browser.desktop"],
    },
    Browser {
        id: "edge",
        name: "Microsoft Edge",
        profile: ".config/microsoft-edge",
        caches: &[".cache/microsoft-edge"],
        profile_caches: CHROMIUM_CACHES,
        launchers: &["microsoft-edge.desktop"],
    },
    Browser {
        id: "opera",
        name: "Opera",
        profile: ".config/opera",
        caches: &[".cache/opera"],
        profile_caches: CHROMIUM_CACHES,
        launchers: &["opera.desktop"],
    },
    Browser {
        id: "vivaldi",
        name: "Vivaldi",
        profile: ".config/vivaldi",
        caches: &[".cache/vivaldi"],
        profile_caches: CHROMIUM_CACHES,
        launchers: &["vivaldi-stable.desktop"],
    },
];

/// The person's own app menu entries.
fn user_apps(home: &Path) -> PathBuf {
    home.join(".local/share/applications")
}

/// Where app menu entries are installed for everyone.
const SYSTEM_APPS: &[&str] = &[
    "/usr/share/applications",
    "/var/lib/snapd/desktop/applications",
];

impl Browser {
    pub fn profile_dir(&self, home: &Path) -> PathBuf {
        home.join(self.profile)
    }

    /// Its app menu entry as installed for everyone, if it's installed.
    pub fn system_launcher(&self) -> Option<PathBuf> {
        self.launchers.iter().find_map(|name| {
            SYSTEM_APPS
                .iter()
                .map(|dir| Path::new(dir).join(name))
                .find(|path| path.is_file())
        })
    }

    /// Its app menu entry: the person's own (a browser installed in the
    /// home folder, like Zen), else the one installed for everyone.
    pub fn launcher(&self, home: &Path) -> Option<PathBuf> {
        let own = self
            .launchers
            .iter()
            .map(|name| user_apps(home).join(name))
            .find(|path| read_entry(path).is_some_and(|text| !has_line(&text, OURS)));
        own.or_else(|| self.system_launcher())
    }

    /// The browser's own icon, from the system's or the person's icon theme.
    pub fn icon_file(&self, home: &Path) -> Option<PathBuf> {
        let entry = read_entry(&self.launcher(home)?)?;
        let name = entry
            .lines()
            .find_map(|l| l.strip_prefix("Icon="))?
            .trim()
            .to_owned();
        if name.starts_with('/') {
            return Path::new(&name).is_file().then(|| PathBuf::from(name));
        }
        let themes = [
            home.join(".local/share/icons/hicolor"),
            PathBuf::from("/usr/share/icons/hicolor"),
        ];
        let file = format!("{name}.png");
        let sizes = ["256x256", "128x128", "96x96", "64x64", "48x48"];
        let mut candidates: Vec<PathBuf> = themes
            .iter()
            .flat_map(|theme| {
                sizes
                    .iter()
                    .map(|size| theme.join(size).join("apps").join(&file))
            })
            .collect();
        candidates.push(Path::new("/usr/share/pixmaps").join(&file));
        candidates.into_iter().find(|path| path.is_file())
    }

    pub fn installed(&self, home: &Path) -> bool {
        self.launcher(home).is_some()
    }

    /// rsync patterns leaving the profile's caches out of a copy.
    pub fn excludes(&self) -> Vec<String> {
        self.profile_caches
            .iter()
            .map(|cache| {
                if cache.contains('/') {
                    format!("**/{cache}/")
                } else {
                    format!("{cache}/")
                }
            })
            .collect()
    }

    /// Delete its caches: outside the profile, and inside `profile` (when
    /// it's open). Returns the bytes freed. Never follows a symbolic link
    /// out of a cache folder.
    pub fn clear_caches(&self, home: &Path) -> u64 {
        let mut freed = 0;
        let mut targets: Vec<PathBuf> = self.caches.iter().map(|c| home.join(c)).collect();
        let profile = self.profile_dir(home);
        collect_named(&profile, self.profile_caches, &mut targets, 0);
        for target in targets {
            // Every folder on the way a real one (not a link to elsewhere).
            let mut on_the_way = target.ancestors().skip(1).take_while(|a| *a != home);
            if on_the_way.any(|a| fs::symlink_metadata(a).map_or(true, |m| !m.is_dir())) {
                continue;
            }
            let Ok(meta) = fs::symlink_metadata(&target) else {
                continue;
            };
            if !meta.is_dir() {
                continue;
            }
            freed += size(&target);
            let _ = fs::remove_dir_all(&target);
        }
        freed
    }
}

/// Folders under `dir` whose path relative to `dir` ends with one of
/// `names`, a few levels deep (profiles sit one or two levels down).
fn collect_named(dir: &Path, names: &[&str], out: &mut Vec<PathBuf>, depth: usize) {
    if depth > 4 {
        return;
    }
    for entry in fs::read_dir(dir).into_iter().flatten().flatten() {
        let path = entry.path();
        if !entry.file_type().is_ok_and(|t| t.is_dir()) {
            continue;
        }
        let hit = names.iter().any(|name| path.ends_with(name));
        if hit {
            out.push(path);
        } else {
            collect_named(&path, names, out, depth + 1);
        }
    }
}

/// Bytes in a folder, not following links.
pub fn size(dir: &Path) -> u64 {
    let mut total = 0;
    let mut pending = vec![dir.to_owned()];
    while let Some(path) = pending.pop() {
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.is_dir() {
            for entry in fs::read_dir(&path).into_iter().flatten().flatten() {
                pending.push(entry.path());
            }
        } else {
            total += meta.len();
        }
    }
    total
}

/// The browser whose profile is `folder`, or holds it (someone encrypted
/// just a part of it by hand), if any.
pub fn for_profile(home: &Path, folder: &Path) -> Option<&'static Browser> {
    BROWSERS
        .iter()
        .find(|b| folder.starts_with(b.profile_dir(home)))
}

/// Marks app menu entries BeauCold wrote, so it only ever removes its own.
const OURS: &str = "X-BeauCold-Launcher=true";

/// An app menu entry's text: a plain file of reasonable size only (never a
/// pipe or device, which could block reading forever).
fn read_entry(path: &Path) -> Option<String> {
    let m = fs::metadata(path).ok()?;
    if !m.is_file() || m.len() > 1 << 20 {
        return None;
    }
    fs::read_to_string(path).ok()
}

/// Whether `entry` has exactly `line` (a key BeauCold added), not merely
/// the text somewhere, in a comment say.
fn has_line(entry: &str, line: &str) -> bool {
    entry.lines().any(|l| l.trim_end() == line)
}

/// Whether `entry` was changed in place by BeauCold (for `id`, if given).
fn wrapped_for(entry: &str, id: Option<&str>) -> bool {
    entry.lines().any(|l| {
        l.strip_prefix(WRAPPED)
            .is_some_and(|got| id.map_or(true, |id| got.trim_end() == id))
    })
}

/// Programs that only start another one (`env VAR=x browser`, `flatpak run
/// …`): too common to say which app an entry belongs to.
const LAUNCHERS: &[&str] = &[
    "env",
    "sh",
    "bash",
    "dash",
    "zsh",
    "flatpak",
    "snap",
    "gtk-launch",
    "xdg-open",
    "exec",
    "nice",
    "sudo",
    "pkexec",
];

/// An argument for an app menu entry's `Exec=` line, quoted.
fn exec_argument(text: &str) -> String {
    let quoted: String = text
        .chars()
        .flat_map(|c| {
            if matches!(c, '\\' | '"' | '$' | '`') {
                vec!['\\', c]
            } else {
                vec![c]
            }
        })
        .collect();
    format!("\"{}\"", quoted.replace('\\', "\\\\").replace('%', "%%"))
}

/// An `Exec=` value split into its program (as written, quotes included)
/// and the rest of its arguments.
fn split_exec(command: &str) -> (&str, &str) {
    let command = command.trim_start();
    let end = if let Some(quoted) = command.strip_prefix('"') {
        let mut escaped = false;
        let mut end = command.len();
        for (i, c) in quoted.char_indices() {
            match c {
                '\\' if !escaped => escaped = true,
                '"' if !escaped => {
                    end = i + 2;
                    break;
                }
                _ => escaped = false,
            }
        }
        end
    } else {
        command.find(' ').unwrap_or(command.len())
    };
    (&command[..end], command[end..].trim_start())
}

/// An `Exec=` value going through BeauCold (`program`): it starts the
/// original program with the original arguments once the profile is open.
fn exec_through(command: &str, program: &Path, id: &str) -> String {
    let (original, rest) = split_exec(command);
    let rest = if rest.is_empty() {
        String::new()
    } else {
        format!(" {rest}")
    };
    format!(
        "{} --browser {id} --program {original}{rest}",
        exec_argument(&program.to_string_lossy())
    )
}

/// The browser's app menu entry, changed so opening it goes through
/// BeauCold (`program`), which unlocks the profile first when it's locked.
/// Every `Exec=` keeps its program and arguments; D-Bus activation, which
/// would skip `Exec=`, is turned off.
pub fn launcher_through(system_entry: &str, program: &Path, id: &str) -> String {
    let mut out = String::new();
    let mut marked = false;
    for line in system_entry.lines() {
        if line.starts_with("DBusActivatable=") {
            continue;
        }
        if let Some(command) = line.strip_prefix("Exec=") {
            out.push_str(&format!("Exec={}\n", exec_through(command, program, id)));
            continue;
        }
        out.push_str(line);
        out.push('\n');
        if line.trim() == "[Desktop Entry]" && !marked {
            out.push_str(OURS);
            out.push('\n');
            marked = true;
        }
    }
    out
}

/// Marks a person's own entry that BeauCold changed, with the browser's id.
const WRAPPED: &str = "X-BeauCold-Wrapped=";
/// The original `Exec=` (or `DBusActivatable=`) value, kept to put back.
const ORIGINAL_EXEC: &str = "X-BeauCold-Original-Exec=";
const ORIGINAL_DBUS: &str = "X-BeauCold-Original-DBusActivatable=";

/// The person's own app menu entry changed in place to go through
/// BeauCold; the original lines are kept beside it, to put back later.
pub fn wrap_entry(entry: &str, program: &Path, id: &str) -> String {
    if wrapped_for(entry, None) {
        return entry.to_owned();
    }
    let mut out = String::new();
    let mut marked = false;
    for line in entry.lines() {
        if let Some(value) = line.strip_prefix("DBusActivatable=") {
            out.push_str(&format!("{ORIGINAL_DBUS}{value}\n"));
            continue;
        }
        if let Some(command) = line.strip_prefix("Exec=") {
            out.push_str(&format!("Exec={}\n", exec_through(command, program, id)));
            out.push_str(&format!("{ORIGINAL_EXEC}{command}\n"));
            continue;
        }
        out.push_str(line);
        out.push('\n');
        if line.trim() == "[Desktop Entry]" && !marked {
            out.push_str(&format!("{WRAPPED}{id}\n"));
            marked = true;
        }
    }
    out
}

/// An entry changed by [`wrap_entry`], exactly as it was before.
pub fn unwrap_entry(entry: &str) -> String {
    let mut out = String::new();
    for group in split_groups(entry) {
        let had_original = group.iter().any(|l| l.starts_with(ORIGINAL_EXEC));
        for line in group {
            if line.starts_with(WRAPPED) || (had_original && line.starts_with("Exec=")) {
                continue;
            }
            if let Some(value) = line.strip_prefix(ORIGINAL_EXEC) {
                out.push_str(&format!("Exec={value}\n"));
            } else if let Some(value) = line.strip_prefix(ORIGINAL_DBUS) {
                out.push_str(&format!("DBusActivatable={value}\n"));
            } else {
                out.push_str(line);
                out.push('\n');
            }
        }
    }
    out
}

/// The lines of an entry, grouped by `[Section]`.
fn split_groups(entry: &str) -> Vec<Vec<&str>> {
    let mut groups: Vec<Vec<&str>> = vec![Vec::new()];
    for line in entry.lines() {
        if line.starts_with('[') && !groups.last().is_some_and(|g| g.is_empty()) {
            groups.push(Vec::new());
        }
        groups.last_mut().expect("one group").push(line);
    }
    groups
}

impl Browser {
    /// The program its app menu entry starts (the first word of `Exec=`,
    /// as it was before BeauCold changed it).
    pub fn program(&self, home: &Path) -> Option<String> {
        let entry = read_entry(&self.launcher(home)?)?;
        let entry = unwrap_entry(&entry);
        let command = entry.lines().find_map(|l| l.strip_prefix("Exec="))?;
        let (program, _) = split_exec(command);
        Some(program.trim_matches('"').to_owned())
    }

    /// Start the browser with `args`, on its own (it outlives BeauCold).
    /// `--program <path>` first names the program an entry started, when it
    /// isn't the browser's usual one (a wrapper script, a web app).
    /// The programs this browser's app menu entries start: the one
    /// installed for everyone, the person's own, and those BeauCold wrapped.
    /// `--program` may only name one of these.
    pub fn programs(&self, home: &Path) -> Vec<String> {
        let first_words = |entry: &str| -> Vec<String> {
            entry
                .lines()
                .filter_map(|l| l.strip_prefix("Exec="))
                .map(|command| split_exec(command).0.trim_matches('"').to_owned())
                .filter(|program| !program.is_empty())
                .collect()
        };
        let mut out = Vec::new();
        out.extend(
            self.system_launcher()
                .and_then(|p| read_entry(&p))
                .map(|e| first_words(&e))
                .unwrap_or_default(),
        );
        out.extend(
            self.launcher(home)
                .and_then(|p| read_entry(&p))
                .map(|e| first_words(&unwrap_entry(&e)))
                .unwrap_or_default(),
        );
        for entry in fs::read_dir(user_apps(home))
            .into_iter()
            .flatten()
            .flatten()
        {
            if let Some(text) = read_entry(&entry.path()) {
                if wrapped_for(&text, Some(self.id)) {
                    out.extend(first_words(&unwrap_entry(&text)));
                }
            }
        }
        out
    }

    pub fn launch(&self, home: &Path, args: &[String]) -> Result<(), String> {
        use std::os::unix::process::CommandExt;
        let (program, args) = match args {
            [flag, program, rest @ ..] if flag == "--program" => {
                // Never any program a request names: only this browser's.
                if !self.programs(home).contains(program) {
                    return Err(format!(
                        "{} wasn't opened: {program} isn't one of its programs.",
                        self.name
                    ));
                }
                (program.clone(), rest)
            }
            _ => (
                self.program(home)
                    .ok_or_else(|| format!("{} isn't installed.", self.name))?,
                args,
            ),
        };
        let mut cmd = std::process::Command::new(program);
        cmd.args(args)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null());
        // SAFETY: setsid is async-signal-safe; the browser gets its own session.
        unsafe {
            cmd.pre_exec(|| {
                libc::setsid();
                Ok(())
            });
        }
        cmd.spawn()
            .map(|_| ())
            .map_err(|e| format!("Couldn't open {}: {e}", self.name))
    }
}

/// Keep this account's app menu entries in step: protected browsers open
/// through BeauCold (`program`), the others as installed.
///
/// - A browser installed for everyone gets BeauCold's own copy of its entry
///   (same name, so it takes the place of the system one).
/// - A browser installed in the home folder (its entry is the person's own,
///   like Zen's) has that entry changed in place, reversibly; so do entries
///   that open a profile inside it (web apps).
///
/// When a browser isn't protected any more, everything is put back.
pub fn sync_launchers(home: &Path, program: &Path, protected: impl Fn(&Browser) -> bool) {
    let apps = user_apps(home);
    // Only a real folder of this account's, and a program path that can go
    // in an entry as it is.
    if fs::symlink_metadata(&apps).is_ok_and(|m| !m.is_dir())
        || program
            .as_os_str()
            .as_bytes()
            .iter()
            .any(|b| b.is_ascii_control())
    {
        return;
    }
    let write = |path: &Path, text: &str| {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let _ = fs::create_dir_all(&apps);
        let name = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        // A new file of our own (never following a link someone left in
        // its place), then renamed over the entry.
        let temporary = apps.join(format!(".{name}.{}.beaucold", std::process::id()));
        let _ = fs::remove_file(&temporary);
        let written = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o644)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&temporary)
            .and_then(|mut f| f.write_all(text.as_bytes()).and_then(|_| f.sync_all()));
        if written.is_ok() {
            if fs::rename(&temporary, path).is_err() {
                let _ = fs::remove_file(&temporary);
            }
        } else {
            let _ = fs::remove_file(&temporary);
        }
    };
    let entries: Vec<PathBuf> = fs::read_dir(&apps)
        .into_iter()
        .flatten()
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|x| x == "desktop"))
        .collect();
    // The person's own entries, as they were before any change by BeauCold.
    let own: Vec<(PathBuf, String, String)> = entries
        .iter()
        .filter_map(|path| {
            let text = read_entry(path)?;
            (!has_line(&text, OURS)).then(|| {
                let original = unwrap_entry(&text);
                (path.clone(), text, original)
            })
        })
        .collect();
    let programs_of = |original: &str| -> Vec<String> {
        original
            .lines()
            .filter_map(|l| l.strip_prefix("Exec="))
            .map(|command| split_exec(command).0.trim_matches('"').to_owned())
            // `env`, `flatpak`…: they don't say which app it is.
            .filter(|program| {
                let name = Path::new(program)
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or(program);
                !LAUNCHERS.contains(&name)
            })
            .collect()
    };
    for browser in BROWSERS {
        let on = protected(browser);
        let profile = browser.profile_dir(home);
        let profile_text = format!("{}/", profile.to_string_lossy());
        // Its entries: by name, or opening a profile inside it (web apps)...
        let named = |path: &Path, original: &str| {
            let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
            browser.launchers.contains(&name)
                || original
                    .lines()
                    .filter_map(|l| l.strip_prefix("Exec="))
                    .any(|command| command.contains(&profile_text))
        };
        // ...or starting the same program as those (hidden "open with"
        // entries, which links from other apps go through).
        let mut programs: Vec<String> = own
            .iter()
            .filter(|(path, _, original)| named(path, original))
            .flat_map(|(_, _, original)| programs_of(original))
            .collect();
        programs.extend(
            browser
                .system_launcher()
                .and_then(|_| browser.program(home)),
        );
        for (path, text, original) in &own {
            let wrapped_here = wrapped_for(text, Some(browser.id));
            let belongs =
                named(path, original) || programs_of(original).iter().any(|p| programs.contains(p));
            // Wrapped again when BeauCold's own path changed (updated or
            // moved); never one wrapped for another browser.
            if on && belongs && (wrapped_here || !wrapped_for(text, None)) {
                let wanted = wrap_entry(original, program, browser.id);
                if wanted != *text {
                    write(path, &wanted);
                }
            } else if !on && wrapped_here {
                write(path, &unwrap_entry(text));
            }
        }
        // BeauCold's copies of entries installed for everyone.
        for name in browser.launchers {
            let mine = apps.join(name);
            let text = read_entry(&mine);
            let ours = text.as_deref().is_some_and(|t| has_line(t, OURS));
            let theirs = text.is_some() && !ours;
            let system = SYSTEM_APPS
                .iter()
                .map(|dir| Path::new(dir).join(name))
                .find(|p| p.is_file());
            match system {
                Some(system) if on && !theirs => {
                    let Some(entry) = read_entry(&system) else {
                        continue;
                    };
                    let copy = launcher_through(&entry, program, browser.id);
                    if text.as_deref() != Some(copy.as_str()) {
                        write(&mine, &copy);
                    }
                }
                _ if ours && !on => {
                    let _ = fs::remove_file(&mine);
                }
                _ => (),
            }
        }
    }
}

/// This account's processes with a file open inside `folder`: the browser
/// using that profile, if it's running.
pub fn users_of(proc: &Path, folder: &Path) -> Vec<u32> {
    let own = unsafe { libc::getuid() };
    let mut pids = Vec::new();
    for entry in fs::read_dir(proc).into_iter().flatten().flatten() {
        let Some(pid) = entry
            .file_name()
            .to_str()
            .and_then(|n| n.parse::<u32>().ok())
        else {
            continue;
        };
        if pid == std::process::id() {
            continue;
        }
        let ours = {
            use std::os::unix::fs::MetadataExt;
            fs::metadata(entry.path()).is_ok_and(|m| m.uid() == own)
        };
        if !ours {
            continue;
        }
        let uses = fs::read_dir(entry.path().join("fd"))
            .into_iter()
            .flatten()
            .flatten()
            .filter_map(|fd| fs::read_link(fd.path()).ok())
            .chain(fs::read_link(entry.path().join("cwd")).ok())
            .any(|target| target.starts_with(folder));
        if uses {
            pids.push(pid);
        }
    }
    pids
}

/// Ask processes to close (SIGTERM), as closing their windows would.
pub fn close(pids: &[u32]) {
    for pid in pids {
        // SAFETY: plain signal to a process of this account.
        unsafe { libc::kill(*pid as libc::pid_t, libc::SIGTERM) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn knows_profiles_and_cache_patterns() {
        let home = Path::new("/home/u");
        let chrome = BROWSERS.iter().find(|b| b.id == "chrome").unwrap();
        assert_eq!(chrome.profile_dir(home), home.join(".config/google-chrome"));
        assert_eq!(
            for_profile(home, &home.join(".mozilla")).unwrap().id,
            "firefox"
        );
        assert!(for_profile(home, &home.join("Documents")).is_none());
        // Zen, and a part of a profile encrypted by hand, are recognised too.
        assert_eq!(for_profile(home, &home.join(".zen")).unwrap().id, "zen");
        assert_eq!(
            for_profile(home, &home.join(".mozilla/firefox"))
                .unwrap()
                .id,
            "firefox"
        );
        // A folder merely holding a profile (all of ~/.config) isn't a browser's.
        assert!(for_profile(home, &home.join(".config")).is_none());
        let patterns = chrome.excludes();
        assert!(patterns.contains(&"Code Cache/".to_string()));
        assert!(patterns.contains(&"**/Service Worker/ScriptCache/".to_string()));
        assert!(!patterns.iter().any(|p| p.contains("CacheStorage")));
    }

    #[test]
    fn launchers_go_through_beaucold_and_keep_their_arguments() {
        let system = "[Desktop Entry]\nName=Firefox\nExec=firefox %u\nDBusActivatable=true\n\n[Desktop Action new-window]\nExec=firefox --new-window %u\n";
        let text = launcher_through(system, Path::new("/home/u/bin/beau cold"), "firefox");
        assert!(
            text.contains(
                "Exec=\"/home/u/bin/beau cold\" --browser firefox --program firefox %u\n"
            ),
            "{text}"
        );
        assert!(text.contains("--browser firefox --program firefox --new-window %u"));
        assert!(!text.contains("DBusActivatable"));
        assert!(text.starts_with("[Desktop Entry]\nX-BeauCold-Launcher=true\n"));
    }

    #[test]
    fn protected_browsers_get_entries_and_lose_them_again() {
        let Some(browser) = BROWSERS.iter().find(|b| b.system_launcher().is_some()) else {
            return; // no browser installed here
        };
        let home = std::env::temp_dir().join(format!("bc-launchers-{}", std::process::id()));
        let _ = fs::remove_dir_all(&home);
        let apps = home.join(".local/share/applications");
        let program = Path::new("/opt/beaucold");
        sync_launchers(&home, program, |b| b.id == browser.id);
        let name = browser
            .launchers
            .iter()
            .find(|n| apps.join(n).exists())
            .expect("an entry for the installed browser");
        let text = fs::read_to_string(apps.join(name)).unwrap();
        assert!(text.contains(&format!("--browser {}", browser.id)) && text.contains(OURS));
        // The person's own entry is never touched.
        fs::write(apps.join("mine.desktop"), "[Desktop Entry]\n").unwrap();
        // No longer protected: BeauCold's entry goes.
        sync_launchers(&home, program, |_| false);
        assert!(!apps.join(name).exists());
        assert!(apps.join("mine.desktop").exists());
        fs::remove_dir_all(&home).unwrap();
    }

    #[test]
    fn programs_are_split_from_their_arguments() {
        assert_eq!(split_exec("firefox %u"), ("firefox", "%u"));
        assert_eq!(split_exec("/home/u/run_zen.sh"), ("/home/u/run_zen.sh", ""));
        assert_eq!(
            split_exec("\"/home/u/zen/zen\" \"-taskbar-tab\" \"1b4b\""),
            ("\"/home/u/zen/zen\"", "\"-taskbar-tab\" \"1b4b\"")
        );
    }

    #[test]
    fn a_browser_installed_at_home_is_wrapped_in_place_and_put_back_exactly() {
        let home = std::env::temp_dir().join(format!("bc-zen-{}", std::process::id()));
        let _ = fs::remove_dir_all(&home);
        let apps = home.join(".local/share/applications");
        fs::create_dir_all(&apps).unwrap();
        // Zen installed in the home folder, with a web app on its profile.
        let main = format!(
            "[Desktop Entry]\nName=Zen Browser\nExec={}/run_zen.sh %u\nIcon=zen-browser\n\n[Desktop Action new-window]\nName=New Window\nExec={}/run_zen.sh --new-window %u\n",
            home.display(),
            home.display()
        );
        let webapp = format!(
            "[Desktop Entry]\nName=Google AI Studio\nExec=\"{}/zen/zen\" \"-new-window\" \"https://aistudio.google.com\" \"-profile\" \"{}/.zen/abc.Default (release)\"\n",
            home.display(),
            home.display()
        );
        let other = "[Desktop Entry]\nName=Notes\nExec=gedit\n";
        // A hidden "open with" entry, which links from other apps use.
        let open_with = format!(
            "[Desktop Entry]\nNoDisplay=true\nExec={}/zen/zen %u\nName=Zen\n",
            home.display()
        );
        fs::write(apps.join("userapp-Zen-X.desktop"), &open_with).unwrap();
        fs::write(apps.join("zen-browser.desktop"), &main).unwrap();
        fs::write(apps.join("zen.webapp-1.desktop"), &webapp).unwrap();
        fs::write(apps.join("notes.desktop"), other).unwrap();
        let zen = BROWSERS.iter().find(|b| b.id == "zen").unwrap();
        assert!(zen.installed(&home), "found from the person's own entry");
        assert_eq!(
            zen.program(&home).unwrap(),
            format!("{}/run_zen.sh", home.display())
        );

        let program = Path::new("/opt/beaucold");
        sync_launchers(&home, program, |b| b.id == "zen");
        let wrapped = fs::read_to_string(apps.join("zen-browser.desktop")).unwrap();
        assert!(
            wrapped.contains(&format!(
                "Exec=\"/opt/beaucold\" --browser zen --program {}/run_zen.sh --new-window %u",
                home.display()
            )),
            "{wrapped}"
        );
        let app = fs::read_to_string(apps.join("zen.webapp-1.desktop")).unwrap();
        assert!(app.contains("--browser zen --program \""), "{app}");
        assert_eq!(
            fs::read_to_string(apps.join("notes.desktop")).unwrap(),
            other
        );
        let link = fs::read_to_string(apps.join("userapp-Zen-X.desktop")).unwrap();
        assert!(link.contains("--browser zen --program"), "{link}");
        // Only the programs its own entries start may be launched for it.
        let programs = zen.programs(&home);
        assert!(programs.contains(&format!("{}/run_zen.sh", home.display())));
        assert!(programs.contains(&format!("{}/zen/zen", home.display())));
        let refused = zen.launch(&home, &["--program".into(), "/bin/sh".into()]);
        assert!(refused.unwrap_err().contains("isn't one of its programs"));
        // Still the browser's own program, not BeauCold.
        assert_eq!(
            zen.program(&home).unwrap(),
            format!("{}/run_zen.sh", home.display())
        );
        // Syncing again changes nothing.
        sync_launchers(&home, program, |b| b.id == "zen");
        assert_eq!(
            fs::read_to_string(apps.join("zen-browser.desktop")).unwrap(),
            wrapped
        );
        // No longer protected: every entry is exactly as it was.
        sync_launchers(&home, program, |_| false);
        assert_eq!(
            fs::read_to_string(apps.join("zen-browser.desktop")).unwrap(),
            main
        );
        assert_eq!(
            fs::read_to_string(apps.join("zen.webapp-1.desktop")).unwrap(),
            webapp
        );
        assert_eq!(
            fs::read_to_string(apps.join("userapp-Zen-X.desktop")).unwrap(),
            open_with
        );
        fs::remove_dir_all(&home).unwrap();
    }

    #[test]
    fn only_the_browsers_entries_are_wrapped_not_others_starting_with_env() {
        let home = std::env::temp_dir().join(format!("bc-env-{}", std::process::id()));
        let _ = fs::remove_dir_all(&home);
        let apps = home.join(".local/share/applications");
        fs::create_dir_all(&apps).unwrap();
        let zen = "[Desktop Entry]\nName=Zen\nExec=env MOZ_X=1 /opt/zen/zen %u\n";
        let tool = "[Desktop Entry]\nName=Tool\nExec=env GTK_THEME=dark tool\n";
        // The marker merely mentioned in a comment doesn't make it BeauCold's.
        let notes = format!("[Desktop Entry]\nName=Notes\n# {OURS}\nExec=gedit\n");
        fs::write(apps.join("zen-browser.desktop"), zen).unwrap();
        fs::write(apps.join("tool.desktop"), tool).unwrap();
        fs::write(apps.join("notes.desktop"), &notes).unwrap();
        sync_launchers(&home, Path::new("/opt/beaucold"), |b| b.id == "zen");
        let wrapped = fs::read_to_string(apps.join("zen-browser.desktop")).unwrap();
        assert!(wrapped.contains("--browser zen"), "{wrapped}");
        assert_eq!(fs::read_to_string(apps.join("tool.desktop")).unwrap(), tool);
        assert_eq!(
            fs::read_to_string(apps.join("notes.desktop")).unwrap(),
            notes
        );
        sync_launchers(&home, Path::new("/opt/beaucold"), |_| false);
        assert_eq!(
            fs::read_to_string(apps.join("zen-browser.desktop")).unwrap(),
            zen
        );
        assert!(apps.join("notes.desktop").exists(), "never deleted");
        fs::remove_dir_all(&home).unwrap();
    }

    #[test]
    fn clears_caches_inside_and_outside_the_profile_only() {
        let home = std::env::temp_dir().join(format!("bc-browsers-{}", std::process::id()));
        let _ = fs::remove_dir_all(&home);
        let chrome = BROWSERS.iter().find(|b| b.id == "chrome").unwrap();
        let profile = chrome.profile_dir(&home);
        fs::create_dir_all(profile.join("Default/Code Cache/js")).unwrap();
        fs::write(profile.join("Default/Code Cache/js/a"), vec![0u8; 1000]).unwrap();
        fs::create_dir_all(profile.join("Default/Service Worker/CacheStorage")).unwrap();
        fs::write(profile.join("Default/History"), b"keep me").unwrap();
        fs::create_dir_all(home.join(".cache/google-chrome/Default")).unwrap();
        fs::write(home.join(".cache/google-chrome/Default/x"), vec![0u8; 500]).unwrap();
        assert_eq!(chrome.clear_caches(&home), 1500);
        assert!(!profile.join("Default/Code Cache").exists());
        // Web apps' offline data stays.
        assert!(profile.join("Default/Service Worker/CacheStorage").exists());
        assert!(!home.join(".cache/google-chrome").exists());
        assert_eq!(
            fs::read(profile.join("Default/History")).unwrap(),
            b"keep me"
        );
        fs::remove_dir_all(&home).unwrap();
    }

    #[test]
    fn finds_who_has_files_open_in_a_folder() {
        let dir = std::env::temp_dir().join(format!("bc-users-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let mut child = std::process::Command::new("/bin/sh")
            .arg("-c")
            .arg("exec sleep 5")
            .current_dir(&dir)
            .spawn()
            .unwrap();
        std::thread::sleep(std::time::Duration::from_millis(200));
        assert!(users_of(Path::new("/proc"), &dir).contains(&child.id()));
        close(&[child.id()]);
        let _ = child.wait();
        assert!(users_of(Path::new("/proc"), &dir).is_empty());
        fs::remove_dir_all(&dir).unwrap();
    }
}
