use crate::{audit::AuditLogger, config::AppPaths};
use sha2::{Digest, Sha256};
use std::{
    ffi::{CString, OsString},
    fs::{self, File, OpenOptions},
    io::{self, Seek, Write},
    os::unix::{
        ffi::OsStrExt,
        fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt},
        io::AsRawFd,
        net::UnixStream,
        process::CommandExt,
    },
    path::{Component, Path, PathBuf},
    process::{Command, Stdio},
    sync::atomic::{AtomicU64, Ordering},
    time::{SystemTime, UNIX_EPOCH},
};
use zeroize::Zeroizing;

mod installer;
pub use installer::{executable as gocryptfs_path, install_gocryptfs};
pub mod face;
mod space;
mod overlay;
pub use overlay::{change_password, managed, remove_encryption, retained_backup, removal_paths};

type Result<T> = std::result::Result<T, String>;

static UNIQUE_SEQ: AtomicU64 = AtomicU64::new(0);

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct VaultOutcome {
    pub encrypted: bool,
    pub decrypted: bool,
    pub warnings: Vec<String>,
}

fn err(e: impl std::fmt::Display) -> String {
    e.to_string()
}

fn validate(p: &AppPaths, path: &Path, exists: bool) -> Result<PathBuf> {
    let rel = path
        .strip_prefix(&p.home_dir)
        .map_err(|_| "Choose a directory inside your home folder.")?;
    let s = path.to_str().ok_or("Vault paths must be valid UTF-8.")?;
    if s.trim() != s || s.chars().any(char::is_control) {
        return Err("The directory name cannot be stored in the manifest.".into());
    }
    if s.split('/').any(|seg| seg == "." || seg == "..")
        || rel.as_os_str().is_empty()
        || rel
            .components()
            .any(|part| !matches!(part, Component::Normal(_)))
    {
        return Err("Choose a subdirectory of your home folder.".into());
    }
    let mut base = p.home_dir.clone();
    for part in rel.components() {
        if [b".screenguard-original-".as_slice(), b".screenguard-restore-"].iter()
            .any(|prefix| part.as_os_str().as_bytes().starts_with(prefix)) {
            return Err("ScreenGuard backup and restore directories are reserved.".into());
        }
        base.push(part);
        match fs::symlink_metadata(&base) {
            Ok(m) if m.is_dir() => (),
            Err(e) if e.kind() == io::ErrorKind::NotFound && !exists && base == path => (),
            _ => {
                return Err(format!(
                    "Choose an existing directory without symbolic links: {}",
                    base.display()
                ))
            }
        }
    }
    for reserved in [&p.config_dir, &p.data_dir] {
        if base.starts_with(reserved) || reserved.starts_with(&base) {
            return Err("ScreenGuard storage and its parent directories are reserved.".into());
        }
    }
    Ok(base)
}

pub fn add_path(p: &AppPaths, input: &str, others: &[PathBuf]) -> Result<PathBuf> {
    if count(p)? > 0 {
        return Err("Unlock the vault before modifying directories.".into());
    }
    let trimmed = input.trim();
    let raw = if let Some(s) = trimmed.strip_prefix("~/") {
        p.home_dir.join(s)
    } else {
        PathBuf::from(trimmed)
    };
    let normalized = validate(p, &raw, true)?;
    if others
        .iter()
        .any(|x| normalized.starts_with(x) || x.starts_with(&normalized))
    {
        return Err("This directory overlaps an existing selection.".into());
    }
    Ok(normalized)
}

fn private_tree(p: &AppPaths) -> Result<()> {
    let mut base = p.home_dir.clone();
    for part in p
        .vault_dir
        .strip_prefix(&p.home_dir)
        .map_err(err)?
        .components()
    {
        base.push(part);
        match fs::DirBuilder::new().mode(0o700).create(&base) {
            Ok(()) => (),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => (),
            Err(e) => return Err(err(e)),
        }
        if !fs::symlink_metadata(&base).map_err(err)?.is_dir() {
            return Err(format!("Unsafe storage path: {}", base.display()));
        }
    }
    let m = fs::metadata(&p.vault_dir).map_err(err)?;
    if m.uid() != unsafe { libc::geteuid() } || m.mode() & 0o077 != 0 {
        return Err("Vault storage must be owned by you with permissions 0700.".into());
    }
    Ok(())
}

fn private_file(path: &Path) -> Result<File> {
    OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map_err(err)
}

fn unique() -> String {
    let seq = UNIQUE_SEQ.fetch_add(1, Ordering::Relaxed);
    format!(
        "{}-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos(),
        seq
    )
}

struct Temp(PathBuf);
impl Temp {
    fn new(parent: &Path) -> Result<Self> {
        let path = parent.join(format!(".screenguard-{}", unique()));
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&path)
            .map_err(err)?;
        Ok(Self(path))
    }
}
impl Drop for Temp {
    fn drop(&mut self) {
        if !self.0.as_os_str().is_empty() {
            let _ = remove_staged_tree(&self.0);
        }
    }
}

// Tar has already recorded the original modes. Change only staged directories;
// anchor traversal and chmod to open directory descriptors, never symlink targets.
fn prepare_cleanup(path: &Path) -> io::Result<()> {
    let dir = OpenOptions::new().read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open(path)?;
    let mode = dir.metadata()?.mode();
    if mode & 0o700 != 0o700 {
        dir.set_permissions(fs::Permissions::from_mode(mode | 0o700))?;
    }
    for entry in fs::read_dir(format!("/proc/self/fd/{}", dir.as_raw_fd()))? {
        let entry = entry?;
        if entry.file_type()?.is_dir() {
            prepare_cleanup(&entry.path())?;
        }
    }
    Ok(())
}

fn remove_staged_tree(path: &Path) -> io::Result<()> {
    prepare_cleanup(path)?;
    fs::remove_dir_all(path)
}

fn scratch(stage: &Path) -> Result<File> {
    let path = stage.join(unique());
    let f = private_file(&path)?;
    fs::remove_file(path).map_err(err)?;
    Ok(f)
}

fn run(cmd: &mut Command) -> Result<()> {
    let result = cmd.output().map_err(err)?;
    if result.status.success() {
        Ok(())
    } else {
        Err(format!(
            "{} failed. {}",
            cmd.get_program().to_string_lossy(),
            String::from_utf8_lossy(&result.stderr).trim()
        ))
    }
}

fn tar() -> Command {
    let mut cmd = Command::new("/bin/tar");
    cmd.env_remove("TAR_OPTIONS");
    cmd
}

fn make_tar(dir: &Path, out: &File) -> Result<()> {
    run(tar()
        .args([
            "--sort=name",
            "--format=posix",
            "--pax-option=delete=atime,delete=ctime,exthdr.name=%d/PaxHeaders/%f",
            "--acls",
            "--xattrs",
            "--sparse",
            "-C",
        ])
        .arg(dir.parent().ok_or("Invalid parent")?)
        .args(["-cpf", "-", "--"])
        .arg(dir.file_name().ok_or("Invalid directory")?)
        .stdout(Stdio::from(out.try_clone().map_err(err)?)))
}

fn digest(file: &mut File) -> Result<String> {
    file.rewind().map_err(err)?;
    let mut h = Sha256::new();
    io::copy(file, &mut h).map_err(err)?;
    file.rewind().map_err(err)?;
    Ok(format!("{:x}", h.finalize()))
}

fn cipher(input: &mut File, output: &mut File, pass: &str) -> Result<()> {
    input.rewind().map_err(err)?;
    output.set_len(0).map_err(err)?;
    output.rewind().map_err(err)?;
    let (reader, mut writer) = UnixStream::pair().map_err(err)?;
    writer
        .write_all(pass.as_bytes())
        .and_then(|_| writer.write_all(b"\n"))
        .map_err(err)?;
    drop(writer);
    let fd = reader.as_raw_fd();
    let mut cmd = Command::new("/usr/bin/openssl");
    cmd.args([
        "enc",
        "-aes-256-cbc",
        "-pbkdf2",
        "-iter",
        "200000",
        "-salt",
        "-md",
        "sha256",
        "-pass",
        &format!("fd:{fd}"),
        "-d",
    ])
    .stdin(Stdio::from(input.try_clone().map_err(err)?))
    .stdout(Stdio::from(output.try_clone().map_err(err)?));
    unsafe {
        cmd.pre_exec(move || {
            if libc::fcntl(fd, libc::F_SETFD, 0) < 0 {
                Err(io::Error::last_os_error())
            } else {
                Ok(())
            }
        });
    }
    run(&mut cmd).map_err(|_| "Legacy recovery failed. Check the archive and passphrase.".to_owned())?;
    output.rewind().map_err(err)?;
    Ok(())
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    pub path: PathBuf,
    pub archive: String,
    pub sha: String,
}

pub fn read_manifest(p: &AppPaths) -> Result<Vec<Entry>> {
    let meta = fs::symlink_metadata(&p.manifest_file).map_err(err)?;
    if !meta.is_file() || meta.len() > 1_048_576 {
        return Err("Invalid vault manifest.".into());
    }
    let data = fs::read_to_string(&p.manifest_file).map_err(err)?;
    let mut lines = data.lines();
    let count: usize = lines
        .next()
        .and_then(|x| x.strip_prefix("count="))
        .and_then(|n| n.parse().ok())
        .ok_or("Invalid vault manifest count.")?;
    if count == 0 || count > 4096 {
        return Err("Invalid vault manifest count.".into());
    }
    let mut entries = Vec::new();
    for i in 0..count {
        if lines.next() != Some(format!("[entry_{i}]").as_str()) {
            return Err("Invalid manifest section.".into());
        }
        let path = PathBuf::from(
            lines
                .next()
                .and_then(|s| s.strip_prefix("original_path="))
                .ok_or("Missing directory.")?,
        );
        let path = validate(p, &path, false)?;
        let archive = lines
            .next()
            .and_then(|s| s.strip_prefix("archive_name="))
            .ok_or("Missing archive name.")?
            .to_owned();
        if archive.starts_with('.')
            || archive.contains("..")
            || !archive.ends_with(".enc")
            || !archive
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"-_.".contains(&c))
        {
            return Err("Invalid archive name.".into());
        }
        let sha = lines
            .next()
            .and_then(|s| s.strip_prefix("sha256="))
            .ok_or("Missing SHA-256 digest.")?
            .to_owned();
        if sha.len() != 64
            || !sha.bytes().all(|c| c.is_ascii_hexdigit())
            || entries.iter().any(|e: &Entry| {
                e.archive == archive || path.starts_with(&e.path) || e.path.starts_with(&path)
            })
        {
            return Err("Invalid vault manifest entry.".into());
        }
        entries.push(Entry { path, archive, sha });
    }
    if lines.any(|s| !s.is_empty()) {
        return Err("Unexpected manifest data.".into());
    }
    Ok(entries)
}

fn legacy_count(p: &AppPaths) -> Result<usize> {
    match fs::symlink_metadata(&p.manifest_file) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(0),
        Err(e) => Err(err(e)),
        Ok(_) => Ok(read_manifest(p)?.len()),
    }
}

pub fn count(p: &AppPaths) -> Result<usize> {
    Ok(legacy_count(p)? + overlay::locked_count(p)?)
}

fn sync_dir(dir: &Path) -> Result<()> {
    File::open(dir).and_then(|f| f.sync_all()).map_err(err)
}

fn move_new(from: &Path, to: &Path) -> Result<()> {
    let a = CString::new(from.as_os_str().as_bytes()).map_err(err)?;
    let b = CString::new(to.as_os_str().as_bytes()).map_err(err)?;
    if unsafe {
        libc::renameat2(
            libc::AT_FDCWD,
            a.as_ptr(),
            libc::AT_FDCWD,
            b.as_ptr(),
            libc::RENAME_NOREPLACE,
        )
    } != 0
    {
        return Err(err(io::Error::last_os_error()));
    }
    Ok(())
}

fn removable_tree(root: &Path) -> Result<()> {
    let mount_root = root.canonicalize().map_err(err)?;
    let mounts = fs::read_to_string("/proc/self/mountinfo").map_err(err)?;
    for mount in mounts
        .lines()
        .filter_map(|line| line.split_whitespace().nth(4))
    {
        let mount = mount
            .replace("\\040", " ")
            .replace("\\011", "\t")
            .replace("\\012", "\n")
            .replace("\\134", "\\");
        if Path::new(&mount).starts_with(&mount_root) {
            return Err("A selected directory contains a mount point.".into());
        }
    }
    let mut dirs = vec![root.to_owned()];
    while let Some(dir) = dirs.pop() {
        for entry in fs::read_dir(dir).map_err(err)? {
            let entry = entry.map_err(err)?;
            let t = entry.file_type().map_err(err)?;
            if t.is_dir() {
                dirs.push(entry.path())
            } else if !t.is_file() && !t.is_symlink() {
                return Err("The selected directory contains a special file.".into());
            }
        }
    }
    Ok(())
}

fn decrypt(p: &AppPaths, pass: &str) -> Result<()> {
    let entries = read_manifest(p)?;
    let work = Temp::new(&p.vault_dir)?;
    let mut staged = Vec::new();
    for e in &entries {
        let mut encrypted = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(p.vault_dir.join(&e.archive))
            .map_err(err)?;
        if !encrypted.metadata().map_err(err)?.is_file()
            || !digest(&mut encrypted)?.eq_ignore_ascii_case(&e.sha)
        {
            return Err("SHA-256 verification failed. Archives retained.".into());
        }
        let mut plain = scratch(&work.0)?;
        cipher(&mut encrypted, &mut plain, pass)?;
        match fs::symlink_metadata(&e.path) {
            Ok(m) if m.is_dir() => {
                let mut existing = scratch(&work.0)?;
                make_tar(&e.path, &existing)?;
                if digest(&mut existing)? == digest(&mut plain)? {
                    continue;
                }
                return Err(format!(
                    "Move the existing directory before restoring {}.",
                    e.path.display()
                ));
            }
            Ok(_) => {
                return Err(format!(
                    "Move the existing path before restoring {}.",
                    e.path.display()
                ));
            }
            Err(meta_err) if meta_err.kind() == io::ErrorKind::NotFound => {}
            Err(meta_err) => return Err(err(meta_err)),
        }
        let stage = Temp::new(e.path.parent().unwrap())?;
        run(tar()
            .args(["--acls", "--xattrs", "--no-same-owner", "-xpf", "-", "-C"])
            .arg(&stage.0)
            .stdin(Stdio::from(plain)))?;
        let expected = stage.0.join(e.path.file_name().unwrap());
        if !fs::symlink_metadata(&expected).map_err(err)?.is_dir()
            || fs::read_dir(&stage.0).map_err(err)?.count() != 1
        {
            return Err("Unexpected archive layout.".into());
        }
        staged.push((stage, expected, e.path.clone()));
    }
    for (_stage, src, dst) in staged {
        move_new(&src, &dst)?;
        sync_dir(dst.parent().unwrap())?;
    }
    // Flush restored file contents before releasing the encrypted recovery copies.
    unsafe { libc::sync() };
    fs::remove_file(&p.manifest_file).map_err(err)?;
    sync_dir(&p.vault_dir)?;
    for e in entries {
        fs::remove_file(p.vault_dir.join(e.archive)).map_err(err)?;
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    Startup,
    Decrypt,
    Encrypt,
    Logout,
}
impl Mode {
    pub fn decrypting(self) -> bool {
        matches!(self, Self::Startup | Self::Decrypt)
    }
}

#[derive(Clone, Debug)]
struct ToolPaths {
    ft_lock: OsString,
    logout_cmd: Option<OsString>,
    gnome_session_quit: OsString,
    loginctl: OsString,
    xdg_session_id: Option<String>,
}

impl ToolPaths {
    fn from_values(
        ft_lock_env: Option<OsString>,
        logout_cmd_env: Option<OsString>,
        xdg_session_env: Option<String>,
    ) -> Self {
        let ft_lock = ft_lock_env
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| OsString::from("/usr/local/bin/ft_lock"));
        let logout_cmd = logout_cmd_env.filter(|v| !v.is_empty());
        let xdg_session_id = xdg_session_env
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty());
        Self {
            ft_lock,
            logout_cmd,
            gnome_session_quit: OsString::from("/usr/bin/gnome-session-quit"),
            loginctl: OsString::from("/usr/bin/loginctl"),
            xdg_session_id,
        }
    }

    fn from_env() -> Self {
        Self::from_values(
            std::env::var_os("SCREENGUARD_FT_LOCK_BIN"),
            std::env::var_os("SCREENGUARD_LOGOUT_CMD"),
            std::env::var("XDG_SESSION_ID").ok(),
        )
    }
}

fn parse_session_id(raw: &str) -> Option<String> {
    for line in raw.lines() {
        let trimmed = line.trim();
        if let Some(val) = trimmed.strip_prefix("Id=") {
            let sid = val.trim();
            if !sid.is_empty() {
                return Some(sid.to_owned());
            }
        }
    }
    for line in raw.lines() {
        let trimmed = line.trim();
        if !trimmed.is_empty() && !trimmed.contains('=') {
            return Some(trimmed.to_owned());
        }
    }
    None
}

fn execute_logout(tools: &ToolPaths) -> Result<()> {
    if let Some(cmd) = &tools.logout_cmd {
        return run(&mut Command::new(cmd));
    }
    if run(Command::new(&tools.gnome_session_quit).args(["--logout", "--no-prompt"])).is_ok() {
        return Ok(());
    }
    let sid = match &tools.xdg_session_id {
        Some(id) => id.clone(),
        None => {
            let output = Command::new(&tools.loginctl)
                .args(["show-session", "auto", "-p", "Id", "--value"])
                .output()
                .map_err(err)?;
            if !output.status.success() {
                return Err(format!(
                    "{} failed. {}",
                    tools.loginctl.to_string_lossy(),
                    String::from_utf8_lossy(&output.stderr).trim()
                ));
            }
            parse_session_id(&String::from_utf8_lossy(&output.stdout))
                .ok_or_else(|| "Unable to determine active session ID for loginctl.".to_owned())?
        }
    };
    run(Command::new(&tools.loginctl).args(["terminate-session", &sid]))
}

fn audit_best_effort(
    audit: Option<&AuditLogger>,
    outcome: &mut VaultOutcome,
    event: &str,
    detail: &str,
) {
    if let Some(logger) = audit {
        if let Err(e) = logger.log_event(event, detail) {
            outcome
                .warnings
                .push(format!("Audit log warning ({event}): {e}"));
        }
    }
}

pub fn execute(
    p: &AppPaths,
    mode: Mode,
    dirs: &[PathBuf],
    encrypt_on_logout: bool,
    pass: Zeroizing<String>,
    audit: Option<&AuditLogger>,
) -> Result<VaultOutcome> {
    execute_with_tools(
        p,
        mode,
        dirs,
        encrypt_on_logout,
        pass,
        audit,
        &ToolPaths::from_env(),
    )
}

fn operation_lock(p: &AppPaths) -> Result<File> {
    private_tree(p)?;
    let lock = File::open(&p.vault_dir).map_err(err)?;
    if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        return Err("Another vault operation is running.".into());
    }
    overlay::finish_password_change(p)?;
    Ok(lock)
}

fn execute_with_tools(
    p: &AppPaths,
    mode: Mode,
    dirs: &[PathBuf],
    encrypt_on_logout: bool,
    pass: Zeroizing<String>,
    audit: Option<&AuditLogger>,
    tools: &ToolPaths,
) -> Result<VaultOutcome> {
    let _lock = operation_lock(p)?;
    let legacy = legacy_count(p)? > 0;
    let planned = if mode == Mode::Encrypt || (mode == Mode::Logout && encrypt_on_logout) { dirs } else { &[] };
    let mut validated = Vec::<PathBuf>::new();
    for dir in planned {
        let path = validate(p, dir, true)?;
        if validated.iter().any(|d| path.starts_with(d) || d.starts_with(&path)) {
            return Err("Overlapping directory selections.".into());
        }
        validated.push(path);
    }
    if mode.decrypting() || planned.iter().any(|dir| !managed(p, dir)) {
        if pass.is_empty() || pass.len() > 1023 || pass.bytes().any(|b| matches!(b, 0 | 10 | 13)) {
            return Err("Enter a single-line passphrase of up to 1023 bytes.".into());
        }
    }
    let mut outcome = VaultOutcome::default();
    if legacy {
        if !mode.decrypting() {return Err("Unlock the legacy vault before continuing.".into())}
        decrypt(p, &pass)?;
        outcome.warnings.push("Legacy folders restored. Select Protect and lock to import them into gocryptfs.".into());
        outcome.decrypted = true;
        audit_best_effort(audit, &mut outcome, "LEGACY_RECOVERED", "Legacy folders restored");
        return Ok(outcome);
    }
    if mode.decrypting() {
        overlay::unlock(p, &pass)?;
        outcome.decrypted = true;
        audit_best_effort(audit, &mut outcome, "VAULT_UNLOCKED", "Vault mounts opened");
    } else {
        if mode == Mode::Logout {
            run(&mut Command::new(&tools.ft_lock))?;
        }
        outcome.warnings = overlay::lock(p, planned, &pass, mode == Mode::Logout)?;
        outcome.encrypted = true;
        audit_best_effort(audit, &mut outcome, "VAULT_LOCKED", "Vault mounts closed");
        if mode == Mode::Logout {execute_logout(tools)?;}
    }
    Ok(outcome)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write_script(dir: &Path, name: &str, body: &str) -> OsString {
        let path = dir.join(name);
        fs::write(&path, body).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
        path.into_os_string()
    }

    #[test]
    fn unit_parse_session_id_variants() {
        assert_eq!(parse_session_id("c99\n"), Some("c99".into()));
        assert_eq!(parse_session_id("Id=c42\n"), Some("c42".into()));
        assert_eq!(parse_session_id("User=1000\nId=c30\n"), Some("c30".into()));
        assert_eq!(parse_session_id(""), None);
        assert_eq!(parse_session_id("Id=\n"), None);
    }

    #[test]
    fn unit_execute_logout_gnome_and_loginctl_fallback_chain() {
        let tmp = Temp::new(&std::env::temp_dir()).unwrap();
        let marker = tmp.0.join("calls.log");

        // 1. gnome-session-quit succeeds -> loginctl not called
        let gsq_ok = write_script(
            &tmp.0,
            "gsq_ok.sh",
            &format!("#!/bin/sh\necho \"gsq:$*\" >> \"{}\"\n", marker.display()),
        );
        let loginctl_script = write_script(
            &tmp.0,
            "loginctl.sh",
            &format!(
                "#!/bin/sh\necho \"loginctl:$*\" >> \"{}\"\nif [ \"$1\" = \"show-session\" ]; then echo 'c99'; exit 0; fi\n",
                marker.display()
            ),
        );
        let tools_ok = ToolPaths {
            ft_lock: OsString::from("/bin/true"),
            logout_cmd: None,
            gnome_session_quit: gsq_ok,
            loginctl: loginctl_script.clone(),
            xdg_session_id: None,
        };
        execute_logout(&tools_ok).unwrap();
        assert_eq!(
            fs::read_to_string(&marker).unwrap(),
            "gsq:--logout --no-prompt\n"
        );

        // 2. gnome-session-quit fails + XDG_SESSION_ID set -> terminate-session directly
        fs::write(&marker, "").unwrap();
        let gsq_fail = write_script(&tmp.0, "gsq_fail.sh", "#!/bin/sh\nexit 1\n");
        let tools_xdg = ToolPaths {
            ft_lock: OsString::from("/bin/true"),
            logout_cmd: None,
            gnome_session_quit: gsq_fail.clone(),
            loginctl: loginctl_script.clone(),
            xdg_session_id: Some("sess77".into()),
        };
        execute_logout(&tools_xdg).unwrap();
        assert_eq!(
            fs::read_to_string(&marker).unwrap(),
            "loginctl:terminate-session sess77\n"
        );

        // 3. gnome-session-quit fails + no XDG_SESSION_ID -> show-session bare "c99"
        fs::write(&marker, "").unwrap();
        let tools_show = ToolPaths {
            ft_lock: OsString::from("/bin/true"),
            logout_cmd: None,
            gnome_session_quit: gsq_fail.clone(),
            loginctl: loginctl_script,
            xdg_session_id: None,
        };
        execute_logout(&tools_show).unwrap();
        assert_eq!(
            fs::read_to_string(&marker).unwrap(),
            "loginctl:show-session auto -p Id --value\nloginctl:terminate-session c99\n"
        );

        // 4. gnome-session-quit fails + show-session returns Id=c42
        fs::write(&marker, "").unwrap();
        let loginctl_kv = write_script(
            &tmp.0,
            "loginctl_kv.sh",
            &format!(
                "#!/bin/sh\necho \"loginctl:$*\" >> \"{}\"\nif [ \"$1\" = \"show-session\" ]; then echo 'Id=c42'; exit 0; fi\n",
                marker.display()
            ),
        );
        let tools_kv = ToolPaths {
            ft_lock: OsString::from("/bin/true"),
            logout_cmd: None,
            gnome_session_quit: gsq_fail.clone(),
            loginctl: loginctl_kv,
            xdg_session_id: None,
        };
        execute_logout(&tools_kv).unwrap();
        assert_eq!(
            fs::read_to_string(&marker).unwrap(),
            "loginctl:show-session auto -p Id --value\nloginctl:terminate-session c42\n"
        );

        // 5. Double failure -> Err
        let tools_fail = ToolPaths {
            ft_lock: OsString::from("/bin/true"),
            logout_cmd: None,
            gnome_session_quit: gsq_fail.clone(),
            loginctl: gsq_fail,
            xdg_session_id: None,
        };
        assert!(execute_logout(&tools_fail).is_err());
    }

    #[test]
    fn unit_tool_paths_empty_env_falls_back_to_explicit_system_paths() {
        let tools = ToolPaths::from_values(
            Some(OsString::from("")),
            Some(OsString::from("")),
            Some("   ".into()),
        );
        assert_eq!(tools.ft_lock, OsString::from("/usr/local/bin/ft_lock"));
        assert_eq!(tools.logout_cmd, None);
        assert_eq!(
            tools.gnome_session_quit,
            OsString::from("/usr/bin/gnome-session-quit")
        );
        assert_eq!(tools.loginctl, OsString::from("/usr/bin/loginctl"));
        assert_eq!(tools.xdg_session_id, None);
    }
}
