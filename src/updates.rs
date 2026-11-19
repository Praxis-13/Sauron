use sha2::{Digest, Sha256};
use std::{fs::{self, File, OpenOptions}, io::Read, os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt}, path::{Path, PathBuf}, process::{Command, Stdio}};
const BASE: &str = "https://pub-1f3576770af447e9a331ae414103bab0.r2.dev";
const ARCHIVE: &str = "screenguard-linux-x86_64.tar.gz";
type Result<T> = std::result::Result<T, String>;
#[derive(Clone, Debug)]
pub struct Release { pub build: u64, pub commit: String, pub version: String }
pub fn installed() -> String {
    format!("{} · build {}", env!("CARGO_PKG_VERSION"), option_env!("SCREENGUARD_BUILD").unwrap_or("local"))
}
fn parse(text: &str) -> Result<Release> {
    let fields: Vec<_> = text.split_whitespace().collect();
    if fields.len() != 3 || fields[1].len() != 40 || !fields[1].bytes().all(|b| b.is_ascii_hexdigit())
        || fields[2].len() > 64 || !fields[2].bytes().all(|b| b.is_ascii_alphanumeric() || b".+-".contains(&b)) {
        return Err("Invalid release metadata".into());
    }
    Ok(Release { build: fields[0].parse().map_err(|_| "Invalid build number")?, commit: fields[1].into(), version: fields[2].into() })
}
fn fetch(url: &str, output: File, limit: u64) -> Result<()> {
    let result = Command::new("/usr/bin/curl").args(["--disable", "--fail", "--silent", "--show-error",
        "--proto", "=https", "--connect-timeout", "15", "--max-time", "180", "--max-filesize"])
        .arg(limit.to_string()).arg(url).stdin(Stdio::null()).stdout(output).output()
        .map_err(|e| format!("Download requires curl: {e}"))?;
    if !result.status.success() { return Err(format!("Download failed: {}", String::from_utf8_lossy(&result.stderr).trim())); }
    Ok(())
}
struct Work(PathBuf);
impl Drop for Work { fn drop(&mut self) { let _ = fs::remove_dir_all(&self.0); } }
fn work(parent: &Path) -> Result<Work> {
    let path = parent.join(format!(".sg-update-{}-{}", std::process::id(), chrono::Utc::now().timestamp_nanos_opt().unwrap_or_default()));
    fs::DirBuilder::new().mode(0o700).create(&path).map_err(|e| e.to_string())?;
    Ok(Work(path))
}
fn file(path: &Path) -> Result<File> {
    OpenOptions::new().write(true).create_new(true).mode(0o600).open(path).map_err(|e| e.to_string())
}
pub fn check() -> Result<Option<Release>> {
    if std::env::consts::ARCH != "x86_64" { return Err("Updates currently support Linux x86_64.".into()); }
    let temp = work(&std::env::temp_dir())?;
    let path = temp.0.join("latest");
    fetch(&format!("{BASE}/latest.txt"), file(&path)?, 4096)?;
    let release = parse(&fs::read_to_string(path).map_err(|e| e.to_string())?)?;
    let current = option_env!("SCREENGUARD_BUILD").and_then(|s| s.parse::<u64>().ok()).unwrap_or(0);
    Ok((release.build > current).then_some(release))
}
fn verify(path: &Path, sums: &str) -> Result<()> {
    let fields: Vec<_> = sums.split_whitespace().collect();
    if fields.len() != 2 || fields[1] != ARCHIVE || fields[0].len() != 64
        || !fields[0].bytes().all(|b| b.is_ascii_hexdigit()) { return Err("Invalid release checksum".into()); }
    let mut source = File::open(path).map_err(|e| e.to_string())?;
    let mut hash = Sha256::new();
    let mut buffer = [0; 65536];
    loop {
        let size = source.read(&mut buffer).map_err(|e| e.to_string())?;
        if size == 0 { break; }
        hash.update(&buffer[..size]);
    }
    if format!("{:x}", hash.finalize()) != fields[0].to_ascii_lowercase() { return Err("Checksum mismatch. Download discarded.".into()); }
    Ok(())
}
fn verified_archive(release: &Release, temp: &Work) -> Result<PathBuf> {
    let base = format!("{BASE}/builds/{}", release.commit);
    let sums = temp.0.join("SHA256SUMS");
    fetch(&format!("{base}/SHA256SUMS"), file(&sums)?, 4096)?;
    let archive = temp.0.join(ARCHIVE);
    fetch(&format!("{base}/{ARCHIVE}"), file(&archive)?, 268435456)?;
    verify(&archive, &fs::read_to_string(sums).map_err(|e| e.to_string())?)?;
    Ok(archive)
}

fn unpack(archive: &Path, destination: &Path) -> Result<()> {
    // Extract only the named member's bytes. Archive paths and permissions
    // never control filesystem writes.
    let mut output = file(destination)?;
    let mut tar = Command::new("/bin/tar")
        .env_remove("TAR_OPTIONS")
        .arg("-xzOf").arg(archive).args(["--", "screenguard"])
        .stdout(Stdio::piped()).spawn().map_err(|e| e.to_string())?;
    const LIMIT: u64 = 256 * 1024 * 1024;
    let bytes = std::io::copy(&mut tar.stdout.take().unwrap().take(LIMIT + 1), &mut output);
    if !matches!(bytes, Ok(1..=LIMIT)) { let _ = tar.kill(); }
    let status = tar.wait().map_err(|e| e.to_string())?;
    if !status.success() || !matches!(bytes, Ok(1..=LIMIT)) {
        return Err("Could not unpack the ScreenGuard executable.".into());
    }
    output.set_permissions(fs::Permissions::from_mode(0o700)).map_err(|e| e.to_string())?;
    output.sync_all().map_err(|e| e.to_string())
}

fn replace_and_start(target: &Path, staged: &Path, running: &fs::Metadata) -> Result<()> {
    use std::os::unix::io::AsRawFd;
    let parent = target.parent().ok_or("Missing installation directory")?;
    let lock = File::open(parent).map_err(|e| e.to_string())?;
    if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        return Err("Another update is installing. Try again shortly.".into());
    }
    let existing = fs::symlink_metadata(target).map_err(|e| e.to_string())?;
    if !existing.is_file() || existing.dev() != running.dev() || existing.ino() != running.ino()
        || existing.uid() != unsafe { libc::geteuid() } {
        return Err("The installation has changed or belongs to another user.".into());
    }
    let probe = Command::new(staged).arg("--version").output().map_err(|e| format!("Update cannot run: {e}"))?;
    if !probe.status.success() || !probe.stdout.starts_with(b"screenguard ") {
        return Err("The downloaded ScreenGuard executable failed its startup check.".into());
    }
    let backup = staged.with_file_name("previous");
    fs::hard_link(target, &backup).map_err(|e| e.to_string())?;
    fs::rename(staged, target).map_err(|e| e.to_string())?;
    if let Err(error) = Command::new(target).arg("--settings").env_remove("SCREENGUARD_LOGIN").spawn() {
        fs::rename(&backup, target).map_err(|e| format!("Restart failed ({error}); restore failed ({e})"))?;
        return Err(format!("Restart failed. Previous executable restored: {error}"));
    }
    Ok(())
}

pub fn install_and_restart(release: &Release) -> Result<()> {
    let target = std::env::current_exe().map_err(|e| e.to_string())?;
    let running = fs::metadata("/proc/self/exe").map_err(|e| e.to_string())?;
    let parent = target.parent().ok_or("Missing installation directory")?;
    let dir = fs::metadata(parent).map_err(|e| e.to_string())?;
    if dir.uid() != unsafe { libc::geteuid() } || dir.mode() & 0o022 != 0 {
        return Err("Updating requires a user-owned installation directory protected against other writers.".into());
    }
    let temp = work(parent)?;
    let archive = verified_archive(release, &temp)?;
    let staged = temp.0.join("next");
    unpack(&archive, &staged)?;
    replace_and_start(&target, &staged, &running)
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    #[ignore = "downloads the current public release"]
    fn live_release_download() {
        let release = check().unwrap().expect("A published release for this local build");
        let home = work(&std::env::temp_dir()).unwrap();
        let saved = verified_archive(&release, &home).unwrap();
        assert!(saved.metadata().unwrap().len() > 0);
    }
    #[test]
    fn replacement_launches_new_copy_and_failed_probe_preserves_old_copy() {
        let temp = work(&std::env::temp_dir()).unwrap();
        let target = temp.0.join("screenguard");
        fs::copy("/bin/true", &target).unwrap();
        let original = fs::metadata(&target).unwrap();
        let next = temp.0.join("next");
        fs::copy("/bin/false", &next).unwrap();
        assert!(replace_and_start(&target, &next, &original).is_err());
        assert_eq!(fs::metadata(&target).unwrap().ino(), original.ino());
        fs::write(&next, b"#!/bin/sh\ncase $1 in --version) echo screenguard test;; --settings) touch \"$0.started\";; esac\n").unwrap();
        replace_and_start(&target, &next, &original).unwrap();
        let marker = target.with_extension("started");
        for _ in 0..100 {
            if marker.exists() { break; }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        assert!(marker.exists());
        assert_ne!(fs::metadata(&target).unwrap().ino(), original.ino());
    }

    #[test]
    fn rejects_bad_metadata_and_corrupt_archive() {
        assert!(parse("1 ../../bad 0.1").is_err());
        let temp = work(&std::env::temp_dir()).unwrap();
        let path = temp.0.join("archive");
        fs::write(&path, b"abc").unwrap();
        let sums = format!("{:x}  {ARCHIVE}", Sha256::digest(b"abc"));
        verify(&path, &sums).unwrap();
        fs::write(&path, b"modified").unwrap();
        assert!(verify(&path, &sums).is_err());
    }
}
