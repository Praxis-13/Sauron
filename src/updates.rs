use sha2::{Digest, Sha256};
use std::{
    fs::{self, File, OpenOptions},
    io::Read,
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    process::{Command, Stdio},
};
/// BeauCold's public download host (Cloudflare R2): releases, and mirrored face models.
pub const HOST: &str = "https://pub-1f3576770af447e9a331ae414103bab0.r2.dev";
const BASE: &str = HOST;
/// The release download and the program inside it. CI still publishes the
/// pre-rename files (`screenguard-linux-x86_64.tar.gz`, `SHA256SUMS`, `RELEASE`
/// format 1) so copies installed before the rename keep updating.
const ARCHIVE: &str = "beaucold-linux-x86_64.tar.gz";
const MEMBER: &str = "beaucold";
type Result<T> = std::result::Result<T, String>;
#[derive(Clone, Debug)]
pub struct Release {
    pub build: u64,
    pub commit: String,
    pub version: String,
    /// What changed in this release, one entry per line. Empty until the
    /// release channel publishes notes.
    pub notes: Vec<String>,
}
/// The version people see. The build number stays internal: it only orders releases.
pub fn installed() -> &'static str {
    env!("CARGO_PKG_VERSION")
}
fn parse(text: &str) -> Result<Release> {
    let fields: Vec<_> = text.split_whitespace().collect();
    if fields.len() != 3
        || fields[1].len() != 40
        || !fields[1].bytes().all(|b| b.is_ascii_hexdigit())
        || fields[2].len() > 64
        || !fields[2]
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b".+-".contains(&b))
    {
        return Err("Invalid release metadata".into());
    }
    Ok(Release {
        build: fields[0].parse().map_err(|_| "Invalid build number")?,
        commit: fields[1].into(),
        version: fields[2].into(),
        notes: Vec::new(),
    })
}
fn fetch(url: &str, output: File, limit: u64) -> Result<()> {
    let result = Command::new(crate::tools::path("curl"))
        .args([
            "--disable",
            "--fail",
            "--silent",
            "--show-error",
            "--proto",
            "=https",
            "--connect-timeout",
            "15",
            "--max-time",
            "180",
            "--max-filesize",
        ])
        .arg(limit.to_string())
        .arg(url)
        .stdin(Stdio::null())
        .stdout(output)
        .output()
        .map_err(|e| format!("Download requires curl: {e}"))?;
    if !result.status.success() {
        return Err(format!(
            "Download failed: {}",
            String::from_utf8_lossy(&result.stderr).trim()
        ));
    }
    Ok(())
}
struct Work(PathBuf);
impl Drop for Work {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
fn work(parent: &Path) -> Result<Work> {
    let path = parent.join(format!(
        ".sg-update-{}-{}",
        std::process::id(),
        chrono::Utc::now().timestamp_nanos_opt().unwrap_or_default()
    ));
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&path)
        .map_err(|e| e.to_string())?;
    Ok(Work(path))
}
fn file(path: &Path) -> Result<File> {
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map_err(|e| e.to_string())
}
/// Build number stamped by CI. Local builds have none and never self-update.
fn released_build() -> Result<u64> {
    option_env!("SCREENGUARD_BUILD")
        .and_then(|s| s.parse::<u64>().ok())
        .ok_or_else(|| {
            "This is a local build. Updates are available for released builds only.".into()
        })
}
/// Hex Ed25519 public key that release signatures must verify against. CI bakes
/// it into every release build; local builds have none and never self-update.
const UPDATE_KEY: Option<&str> = option_env!("BEAUCOLD_UPDATE_KEY");
const RECORD: &str = "RELEASE.v2";
const SIGNATURE: &str = "RELEASE.v2.sig";

/// The signed description of one build. Signing the build number as well as the
/// archive hash stops an attacker from offering an older signed build as new.
#[derive(Debug, PartialEq, Eq)]
struct Signed {
    build: u64,
    commit: String,
    version: String,
    sha256: String,
}

fn unhex<const N: usize>(text: &str) -> Option<[u8; N]> {
    let text = text.trim();
    if text.len() != N * 2 || !text.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let mut out = [0; N];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&text[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(out)
}

fn verify_signature(key: &str, message: &[u8], signature: &str) -> Result<()> {
    use ed25519_dalek::{Signature, VerifyingKey};
    let key = unhex::<32>(key)
        .and_then(|k| VerifyingKey::from_bytes(&k).ok())
        .ok_or("This build's update signing key is invalid.")?;
    let signature = unhex::<64>(signature)
        .map(|s| Signature::from_bytes(&s))
        .ok_or("The release signature is malformed. Update refused.")?;
    key.verify_strict(message, &signature)
        .map_err(|_| "The release signature does not match. Update refused.".into())
}

fn parse_signed(text: &str) -> Result<Signed> {
    let invalid = || "Invalid signed release record".to_string();
    let lines: Vec<_> = text.lines().collect();
    let [format, build, commit, version, hash] = lines[..] else {
        return Err(invalid());
    };
    let field = |line: &'_ str, key: &str| {
        line.strip_prefix(key)
            .and_then(|v| v.strip_prefix(' '))
            .map(str::to_owned)
    };
    let (build, commit, version) = (
        field(build, "build"),
        field(commit, "commit"),
        field(version, "version"),
    );
    let (Some(build), Some(commit), Some(version)) = (build, commit, version) else {
        return Err(invalid());
    };
    let release = parse(&format!("{build} {commit} {version}"))?;
    let mut digest = hash.split(' ');
    let (Some("sha256"), Some(sha256), Some(name), None) =
        (digest.next(), digest.next(), digest.next(), digest.next())
    else {
        return Err(invalid());
    };
    if format != "beaucold-release 2" || name != ARCHIVE || unhex::<32>(sha256).is_none() {
        return Err(invalid());
    }
    Ok(Signed {
        build: release.build,
        commit: release.commit,
        version: release.version,
        sha256: sha256.to_ascii_lowercase(),
    })
}

/// Fetch and verify the signed record for the release the channel points at.
fn signed_release(key: &str, release: &Release, temp: &Work) -> Result<Signed> {
    let base = format!("{BASE}/builds/{}", release.commit);
    let (record, signature) = (temp.0.join(RECORD), temp.0.join(SIGNATURE));
    fetch(&format!("{base}/{RECORD}"), file(&record)?, 4096)
        .map_err(|e| format!("This release is not signed, so it cannot be installed. {e}"))?;
    fetch(&format!("{base}/{SIGNATURE}"), file(&signature)?, 4096)
        .map_err(|e| format!("This release is not signed, so it cannot be installed. {e}"))?;
    let message = fs::read(&record).map_err(|e| e.to_string())?;
    verify_signature(
        key,
        &message,
        &fs::read_to_string(&signature).map_err(|e| e.to_string())?,
    )?;
    let signed =
        parse_signed(std::str::from_utf8(&message).map_err(|_| "Invalid signed release record")?)?;
    matches_channel(&signed, release)?;
    Ok(signed)
}

fn matches_channel(signed: &Signed, release: &Release) -> Result<()> {
    if signed.build != release.build
        || signed.commit != release.commit
        || signed.version != release.version
    {
        return Err("The signed release does not match the update channel. Update refused.".into());
    }
    Ok(())
}

fn update_key() -> Result<&'static str> {
    UPDATE_KEY.ok_or_else(|| {
        "This build has no update signing key. Download new releases manually.".into()
    })
}

pub fn check() -> Result<Option<Release>> {
    if std::env::consts::ARCH != "x86_64" {
        return Err("Updates currently support Linux x86_64.".into());
    }
    let current = released_build()?;
    let key = update_key()?;
    let temp = work(&std::env::temp_dir())?;
    let path = temp.0.join("latest");
    fetch(&format!("{BASE}/latest.txt"), file(&path)?, 4096)?;
    let release = parse(&fs::read_to_string(path).map_err(|e| e.to_string())?)?;
    if release.build <= current {
        return Ok(None);
    }
    // Only offer releases whose signature checks out.
    signed_release(key, &release, &temp)?;
    Ok(Some(release))
}

fn sha256_file(path: &Path) -> Result<String> {
    let mut source = File::open(path).map_err(|e| e.to_string())?;
    let mut hash = Sha256::new();
    let mut buffer = [0; 65536];
    loop {
        let size = source.read(&mut buffer).map_err(|e| e.to_string())?;
        if size == 0 {
            break;
        }
        hash.update(&buffer[..size]);
    }
    Ok(format!("{:x}", hash.finalize()))
}

fn verified_archive(release: &Release, temp: &Work) -> Result<PathBuf> {
    let signed = signed_release(update_key()?, release, temp)?;
    let archive = temp.0.join(ARCHIVE);
    fetch(
        &format!("{BASE}/builds/{}/{ARCHIVE}", release.commit),
        file(&archive)?,
        268435456,
    )?;
    if sha256_file(&archive)? != signed.sha256 {
        return Err("Checksum mismatch. Download discarded.".into());
    }
    Ok(archive)
}

fn unpack(archive: &Path, destination: &Path) -> Result<()> {
    // Extract only the named member's bytes. Archive paths and permissions
    // never control filesystem writes.
    let mut output = file(destination)?;
    let mut tar = Command::new(crate::tools::path("tar"))
        .env_remove("TAR_OPTIONS")
        .arg("-xzOf")
        .arg(archive)
        .args(["--", MEMBER])
        .stdout(Stdio::piped())
        .spawn()
        .map_err(|e| e.to_string())?;
    const LIMIT: u64 = 256 * 1024 * 1024;
    let bytes = std::io::copy(&mut tar.stdout.take().unwrap().take(LIMIT + 1), &mut output);
    if !matches!(bytes, Ok(1..=LIMIT)) {
        let _ = tar.kill();
    }
    let status = tar.wait().map_err(|e| e.to_string())?;
    if !status.success() || !matches!(bytes, Ok(1..=LIMIT)) {
        return Err("Could not unpack the BeauCold executable.".into());
    }
    output
        .set_permissions(fs::Permissions::from_mode(0o700))
        .map_err(|e| e.to_string())?;
    output.sync_all().map_err(|e| e.to_string())
}

fn replace_and_start(target: &Path, staged: &Path, running: &fs::Metadata) -> Result<()> {
    use std::os::unix::io::AsRawFd;
    let parent = target.parent().ok_or("Missing installation directory")?;
    let lock = File::open(parent).map_err(|e| e.to_string())?;
    // A child process forked by another thread briefly shares this lock until
    // it starts its program, so retry for a moment before declaring it busy.
    let mut tries = 0;
    while unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        tries += 1;
        if tries == 40 {
            return Err("Another update is installing. Try again shortly.".into());
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    let existing = fs::symlink_metadata(target).map_err(|e| e.to_string())?;
    if !existing.is_file()
        || existing.dev() != running.dev()
        || existing.ino() != running.ino()
        || existing.uid() != unsafe { libc::geteuid() }
    {
        return Err("The installation has changed or belongs to another user.".into());
    }
    let probe = while_busy(|| Command::new(staged).arg("--version").output())
        .map_err(|e| format!("Update cannot run: {e}"))?;
    // The test copy is named `next`, so a current build answers "screenguard"
    // (see `cli::program_name`); either name is accepted.
    let named = |prefix: &[u8]| probe.stdout.starts_with(prefix);
    if !probe.status.success() || !(named(b"beaucold ") || named(b"screenguard ")) {
        return Err("The downloaded BeauCold executable failed its startup check.".into());
    }
    let backup = staged.with_file_name("previous");
    fs::hard_link(target, &backup).map_err(|e| e.to_string())?;
    fs::rename(staged, target).map_err(|e| e.to_string())?;
    if let Err(error) = while_busy(|| {
        Command::new(target)
            .arg("--settings")
            .env_remove("SCREENGUARD_LOGIN")
            .spawn()
    }) {
        fs::rename(&backup, target)
            .map_err(|e| format!("Restart failed ({error}); restore failed ({e})"))?;
        return Err(format!(
            "Restart failed. Previous executable restored: {error}"
        ));
    }
    Ok(())
}

/// Retry "Text file busy": a child forked by another thread can briefly hold a
/// freshly written executable open until it starts its own program.
fn while_busy<T>(mut run: impl FnMut() -> std::io::Result<T>) -> std::io::Result<T> {
    let mut tries = 0;
    loop {
        match run() {
            Err(e) if e.raw_os_error() == Some(libc::ETXTBSY) && tries < 40 => {
                tries += 1;
                std::thread::sleep(std::time::Duration::from_millis(50));
            }
            result => return result,
        }
    }
}

pub fn install_and_restart(release: &Release) -> Result<()> {
    released_build()?;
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
        let release = check()
            .unwrap()
            .expect("A published release for this local build");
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
            if marker.exists() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        assert!(marker.exists());
        assert_ne!(fs::metadata(&target).unwrap().ino(), original.ino());
    }

    /// Checks real publish-workflow output with the updater's own code:
    /// BEAUCOLD_DIST=<dist folder> BEAUCOLD_TEST_KEY=<public key hex>.
    #[test]
    #[ignore = "needs output from the publish workflow's Package and Sign steps"]
    fn accepts_publish_workflow_output() {
        let dist = PathBuf::from(std::env::var_os("BEAUCOLD_DIST").expect("BEAUCOLD_DIST"));
        let key = std::env::var("BEAUCOLD_TEST_KEY").expect("BEAUCOLD_TEST_KEY");
        let message = fs::read(dist.join(RECORD)).unwrap();
        verify_signature(
            &key,
            &message,
            &fs::read_to_string(dist.join(SIGNATURE)).unwrap(),
        )
        .unwrap();
        let signed = parse_signed(std::str::from_utf8(&message).unwrap()).unwrap();
        assert_eq!(sha256_file(&dist.join(ARCHIVE)).unwrap(), signed.sha256);
        let temp = work(&std::env::temp_dir()).unwrap();
        let staged = temp.0.join("next");
        unpack(&dist.join(ARCHIVE), &staged).unwrap();
        let probe = Command::new(&staged).arg("--version").output().unwrap();
        let out = String::from_utf8_lossy(&probe.stdout);
        assert!(
            out.starts_with("screenguard ") || out.starts_with("beaucold "),
            "{out}"
        );
        println!(
            "new updater accepts build {} ({}): {}",
            signed.build,
            signed.version,
            out.trim()
        );
    }

    #[test]
    fn rejects_bad_metadata_and_hashes_files() {
        assert!(parse("1 ../../bad 0.1").is_err());
        let temp = work(&std::env::temp_dir()).unwrap();
        let path = temp.0.join("archive");
        fs::write(&path, b"abc").unwrap();
        assert_eq!(
            sha256_file(&path).unwrap(),
            format!("{:x}", Sha256::digest(b"abc"))
        );
    }

    fn record(build: u64) -> String {
        format!(
            "beaucold-release 2\nbuild {build}\ncommit {}\nversion 0.1.0\nsha256 {} {ARCHIVE}\n",
            "a".repeat(40),
            "b".repeat(64)
        )
    }

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    #[test]
    fn signature_must_match_key_and_record() {
        use ed25519_dalek::{Signer, SigningKey};
        let signing = SigningKey::from_bytes(&[7; 32]);
        let key = hex(signing.verifying_key().as_bytes());
        let message = record(5);
        let signature = hex(&signing.sign(message.as_bytes()).to_bytes());
        verify_signature(&key, message.as_bytes(), &signature).unwrap();
        // A changed record, another key, or a damaged signature is refused.
        assert!(verify_signature(&key, record(6).as_bytes(), &signature).is_err());
        let other = hex(SigningKey::from_bytes(&[8; 32]).verifying_key().as_bytes());
        assert!(verify_signature(&other, message.as_bytes(), &signature).is_err());
        assert!(verify_signature(&key, message.as_bytes(), &signature[2..]).is_err());
    }

    /// Signs exactly the way the publish workflow does and checks the app accepts it.
    #[test]
    fn accepts_signatures_made_like_the_publish_workflow() {
        let openssl = crate::tools::path("openssl");
        if !openssl.is_file() {
            return;
        }
        let temp = work(&std::env::temp_dir()).unwrap();
        let (key, record_path, sig) = (
            temp.0.join("key.pem"),
            temp.0.join(RECORD),
            temp.0.join("sig.bin"),
        );
        let run = |args: &[&std::ffi::OsStr]| {
            let out = Command::new(&openssl).args(args).output().unwrap();
            assert!(
                out.status.success(),
                "{}",
                String::from_utf8_lossy(&out.stderr)
            );
            out.stdout
        };
        run(&[
            "genpkey".as_ref(),
            "-algorithm".as_ref(),
            "ed25519".as_ref(),
            "-out".as_ref(),
            key.as_os_str(),
        ]);
        let der = run(&[
            "pkey".as_ref(),
            "-in".as_ref(),
            key.as_os_str(),
            "-pubout".as_ref(),
            "-outform".as_ref(),
            "DER".as_ref(),
        ]);
        let public = hex(&der[der.len() - 32..]);
        fs::write(&record_path, record(5)).unwrap();
        run(&[
            "pkeyutl".as_ref(),
            "-sign".as_ref(),
            "-inkey".as_ref(),
            key.as_os_str(),
            "-rawin".as_ref(),
            "-in".as_ref(),
            record_path.as_os_str(),
            "-out".as_ref(),
            sig.as_os_str(),
        ]);
        let signature = hex(&fs::read(&sig).unwrap());
        verify_signature(&public, record(5).as_bytes(), &signature).unwrap();
        assert!(verify_signature(&public, record(6).as_bytes(), &signature).is_err());
    }

    #[test]
    fn signed_record_parses_and_must_match_the_channel() {
        let signed = parse_signed(&record(5)).unwrap();
        assert_eq!(
            (signed.build, signed.sha256.as_str()),
            (5, "b".repeat(64).as_str())
        );
        let channel = Release {
            build: 5,
            commit: "a".repeat(40),
            version: "0.1.0".into(),
            notes: Vec::new(),
        };
        matches_channel(&signed, &channel).unwrap();
        // An old signed build cannot be passed off under a newer build number.
        assert!(matches_channel(
            &signed,
            &Release {
                build: 9,
                ..channel.clone()
            }
        )
        .is_err());
        assert!(
            parse_signed(&record(5).replace("beaucold-release 2", "beaucold-release 1")).is_err()
        );
        assert!(parse_signed(&record(5).replace(ARCHIVE, "other.tar.gz")).is_err());
        assert!(parse_signed(&format!("{}extra\n", record(5))).is_err());
    }
}
