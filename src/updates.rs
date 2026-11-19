use sha2::{Digest, Sha256};
use std::{fs::{self, File, OpenOptions}, io::Read, os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt}, path::{Path, PathBuf}, process::{Command, Stdio}};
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
pub fn download(release: &Release, home: &Path) -> Result<PathBuf> {
    let downloads = home.join("Downloads");
    fs::create_dir_all(&downloads).map_err(|e| e.to_string())?;
    let dir = fs::symlink_metadata(&downloads).map_err(|e| e.to_string())?;
    if !dir.is_dir() || dir.uid() != unsafe { libc::geteuid() } || dir.mode() & 0o022 != 0 {
        return Err("Downloads must be a directory owned by you and protected from other users writing.".into());
    }
    let temp = work(&downloads)?;
    let base = format!("{BASE}/builds/{}", release.commit);
    let sums = temp.0.join("SHA256SUMS");
    fetch(&format!("{base}/SHA256SUMS"), file(&sums)?, 4096)?;
    let archive = temp.0.join(ARCHIVE);
    fetch(&format!("{base}/{ARCHIVE}"), file(&archive)?, 268435456)?;
    verify(&archive, &fs::read_to_string(sums).map_err(|e| e.to_string())?)?;
    let destination = downloads.join(format!("screenguard-build-{}-{}.tar.gz", release.build, release.commit));
    // A hard link publishes the verified file atomically without overwriting an existing download.
    fs::hard_link(&archive, &destination).map_err(|e| format!("Save verified update: {e}"))?;
    Ok(destination)
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    #[ignore = "downloads the current public release"]
    fn live_release_download() {
        let release = check().unwrap().expect("A published release for this local build");
        let home = work(&std::env::temp_dir()).unwrap();
        let saved = download(&release, &home.0).unwrap();
        assert!(saved.metadata().unwrap().len() > 0);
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
