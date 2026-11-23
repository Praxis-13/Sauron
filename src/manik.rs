//! The detailed log (`index.dat`): every event BeauCold records, in full,
//! encrypted, with any removed or changed entry detectable.
//!
//! Each line is one record. Its text is public bookkeeping (a number, the
//! fingerprint of the line before it) plus the entry itself encrypted with
//! AES-256 in counter mode, and an HMAC-SHA-256 tag over all of it
//! (encrypt-then-MAC). The key is 32 random bytes kept in BeauCold's own
//! keyring, never on disk, so a copy of the file (a server backup of the
//! home folder, say) is unreadable and can't be edited without it showing.
//!
//! - Each line carries the SHA-256 of the line before it, and its number.
//!   Removing, reordering or editing a line breaks the chain or its tag.
//! - Each run starts with a header line with a fresh random salt; that run's
//!   keys come from the key and the salt, so no keystream is ever reused.
//! - `index.state` holds the number and fingerprint of the last line, with a
//!   tag, so cutting lines off the end shows too.
//!
//! What it can't do: someone who can read your keyring while you're signed
//! in (root, or a program running as you) has the key and could rewrite the
//! whole log; and deleting every file loses it. BeauCold says so when the
//! log it created is missing.
use aes::cipher::{BlockEncrypt, KeyInit};
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File, OpenOptions},
    io::{self, Read, Seek, SeekFrom, Write},
    os::unix::fs::OpenOptionsExt,
    path::{Path, PathBuf},
};
use zeroize::Zeroizing;

// Plain names, so a listing of the folder doesn't say what they are.
pub const FILE: &str = "index.dat";
const OLD: &str = "index.old.dat";
const HEAD: &str = "index.state";
/// Earlier names, renamed on first use.
const LEGACY: [(&str, &str); 3] = [
    ("manik.txt", FILE),
    ("manik.old.txt", OLD),
    ("manik.head", HEAD),
];

/// Give files written under the earlier names their current names. A
/// current file is never replaced.
pub fn rename_legacy(dir: &Path) {
    for (old, new) in LEGACY {
        let (from, to) = (dir.join(old), dir.join(new));
        if from.exists() && !to.exists() {
            let _ = fs::rename(&from, &to);
        }
    }
}
/// Past this size the log moves to `index.old.dat` (replacing the one
/// before) and a new file continues the same chain.
const ROTATE_AT: u64 = 4 << 20;
/// Longest entry kept, so one huge message can't fill the home folder.
const MAX_ENTRY: usize = 16 * 1024;

pub type Key = Zeroizing<[u8; 32]>;
type HmacSha256 = Hmac<Sha256>;

pub fn path(dir: &Path) -> PathBuf {
    dir.join(FILE)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn unhex(text: &str) -> Option<Vec<u8>> {
    if text.len() % 2 != 0 {
        return None;
    }
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(text.get(i..i + 2)?, 16).ok())
        .collect()
}

fn unhex32(text: &str) -> Option<[u8; 32]> {
    unhex(text)?.try_into().ok()
}

fn fingerprint(line: &str) -> [u8; 32] {
    Sha256::digest(line.as_bytes()).into()
}

/// A key for one purpose, from the log key and a salt.
fn derive(key: &[u8; 32], salt: &[u8], purpose: &str) -> Key {
    let mut out = Zeroizing::new([0u8; 32]);
    hkdf::Hkdf::<Sha256>::new(Some(salt), key)
        .expand(purpose.as_bytes(), out.as_mut())
        .expect("32 bytes is a valid HKDF-SHA256 length");
    out
}

fn tag(key: &[u8; 32], parts: &[&[u8]]) -> [u8; 32] {
    let mut mac = <HmacSha256 as Mac>::new_from_slice(key).expect("any key length");
    for part in parts {
        mac.update(&(part.len() as u64).to_be_bytes());
        mac.update(part);
    }
    mac.finalize().into_bytes().into()
}

fn tag_ok(key: &[u8; 32], parts: &[&[u8]], expected: &[u8; 32]) -> bool {
    let mut mac = <HmacSha256 as Mac>::new_from_slice(key).expect("any key length");
    for part in parts {
        mac.update(&(part.len() as u64).to_be_bytes());
        mac.update(part);
    }
    mac.verify_slice(expected).is_ok()
}

/// AES-256 in counter mode: the line number fills the top half of the
/// counter block, the block index the bottom half. Encrypting and
/// decrypting are the same.
fn ctr(key: &[u8; 32], seq: u64, data: &mut [u8]) {
    let cipher = aes::Aes256::new(key.into());
    for (i, chunk) in data.chunks_mut(16).enumerate() {
        let mut block = [0u8; 16];
        block[..8].copy_from_slice(&seq.to_be_bytes());
        block[8..].copy_from_slice(&(i as u64).to_be_bytes());
        let mut block = aes::Block::from(block);
        cipher.encrypt_block(&mut block);
        for (byte, k) in chunk.iter_mut().zip(block.iter()) {
            *byte ^= k;
        }
    }
}

fn random32() -> io::Result<[u8; 32]> {
    let mut bytes = [0u8; 32];
    File::open("/dev/urandom")?.read_exact(&mut bytes)?;
    Ok(bytes)
}

/// A new log key.
pub fn new_key() -> io::Result<Key> {
    Ok(Zeroizing::new(random32()?))
}

fn private_append(path: &Path) -> io::Result<File> {
    OpenOptions::new()
        .append(true)
        .create(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
}

fn read_private(path: &Path) -> io::Result<String> {
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    if !file.metadata()?.is_file() {
        return Err(io::Error::other("not a regular file"));
    }
    let mut text = String::new();
    Read::by_ref(&mut file)
        .take(ROTATE_AT * 2)
        .read_to_string(&mut text)?;
    Ok(text)
}

/// The number and fingerprint of the last line of `text`.
fn last_line(text: &str) -> Option<(u64, [u8; 32])> {
    let line = text.lines().rev().find(|l| !l.is_empty())?;
    let seq = line.split(' ').nth(1)?.parse().ok()?;
    Some((seq, fingerprint(line)))
}

/// Writes entries for one run of BeauCold.
pub struct Writer {
    dir: PathBuf,
    /// The log key, to start again after the log is cleared.
    key: Key,
    head_key: Key,
    enc: Key,
    mac: Key,
    /// The next line's number, and the fingerprint of the line before it.
    seq: u64,
    prev: [u8; 32],
    /// The first entry that should still be in the log (older ones were
    /// rotated out), and the first one in the current file.
    start: u64,
    file_start: u64,
    /// A write failed part way: its line number may already be on disk, so
    /// the next entry starts a new run (fresh keys) before anything else,
    /// never reusing a keystream.
    broken: bool,
}

/// The note of the log's end, `index.state`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Head {
    /// The last line written, and its fingerprint.
    seq: u64,
    fp: [u8; 32],
    /// The first entry that should still be there (`None` in notes written
    /// before this was kept).
    start: Option<u64>,
}

/// `index.state`: `Some(Ok)` if its tag is right, `Some(Err)` if it's
/// there but changed, `None` if missing.
fn read_head(dir: &Path, head_key: &[u8; 32]) -> Option<Result<Head, ()>> {
    let text = match read_private(&dir.join(HEAD)) {
        Ok(text) => text,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return None,
        Err(_) => return Some(Err(())),
    };
    let parts: Vec<&str> = text.split_whitespace().collect();
    let parsed = (|| {
        if parts.first() == Some(&"2") {
            let seq: u64 = parts.get(1)?.parse().ok()?;
            let fp = unhex32(parts.get(2)?)?;
            let start: u64 = parts.get(3)?.parse().ok()?;
            let t = unhex32(parts.get(4)?)?;
            let ok = tag_ok(
                head_key,
                &[b"2", &seq.to_be_bytes(), &fp, &start.to_be_bytes()],
                &t,
            );
            ok.then_some(Head {
                seq,
                fp,
                start: Some(start),
            })
        } else {
            let seq: u64 = parts.first()?.parse().ok()?;
            let fp = unhex32(parts.get(1)?)?;
            let t = unhex32(parts.get(2)?)?;
            tag_ok(head_key, &[&seq.to_be_bytes(), &fp], &t).then_some(Head {
                seq,
                fp,
                start: None,
            })
        }
    })();
    Some(parsed.ok_or(()))
}

/// The number of the first line of `text`.
fn first_seq(text: &str) -> Option<u64> {
    text.lines()
        .find(|l| !l.is_empty())?
        .split(' ')
        .nth(1)?
        .parse()
        .ok()
}

impl Writer {
    /// Continue the log in `dir` (a private folder) with `key`, starting a
    /// new run.
    pub fn open(dir: &Path, key: &[u8; 32]) -> io::Result<Self> {
        rename_legacy(dir);
        let current = read_private(&dir.join(FILE)).unwrap_or_default();
        let old = read_private(&dir.join(OLD)).unwrap_or_default();
        let (mut seq, mut prev) = last_line(&current)
            .or_else(|| last_line(&old))
            .map_or((0, [0; 32]), |(seq, fp)| (seq + 1, fp));
        let head_key = derive(key, b"", "beaucold manik head v1");
        let head = read_head(dir, &head_key).and_then(Result::ok);
        // Lines cut off the end while BeauCold was stopped: carry on after
        // the last line written, so the gap shows instead of being covered
        // over by a new note of the end.
        if let Some(head) = head {
            if head.seq + 1 > seq {
                seq = head.seq + 1;
                prev = head.fp;
            }
        }
        // Where the log should begin: as noted, so lines removed from the
        // start while BeauCold was stopped keep showing too.
        let found = first_seq(&old).or_else(|| first_seq(&current));
        let start = head.and_then(|h| h.start).or(found).unwrap_or(seq).min(seq);
        let file_start = first_seq(&current).unwrap_or(seq);
        let mut writer = Self {
            dir: dir.to_owned(),
            key: Zeroizing::new(*key),
            head_key,
            enc: Zeroizing::new([0; 32]),
            mac: Zeroizing::new([0; 32]),
            seq,
            prev,
            start,
            file_start,
            broken: false,
        };
        writer.start_run()?;
        Ok(writer)
    }

    /// Begin a run: a header line with a fresh salt, and that run's keys.
    fn start_run(&mut self) -> io::Result<()> {
        let salt = random32()?;
        self.enc = derive(&self.key, &salt, "beaucold manik encrypt v1");
        self.mac = derive(&self.key, &salt, "beaucold manik tag v1");
        let header_key = derive(&self.key, b"", "beaucold manik run v1");
        let seq_bytes = self.seq.to_be_bytes();
        let t = tag(&header_key, &[b"S", &seq_bytes, &self.prev, &salt]);
        let line = format!(
            "S {} {} {} {}",
            self.seq,
            hex(&self.prev),
            hex(&salt),
            hex(&t)
        );
        self.append(line)
    }

    fn append(&mut self, line: String) -> io::Result<()> {
        let written = self.append_line(line);
        if written.is_err() {
            self.broken = true;
        }
        written
    }

    fn append_line(&mut self, line: String) -> io::Result<()> {
        let path = self.dir.join(FILE);
        let mut file = private_append(&path)?;
        file.write_all(format!("{line}\n").as_bytes())?;
        file.sync_data()?;
        // The line is there: its number is used, whatever happens next.
        let fp = fingerprint(&line);
        let written = self.seq;
        self.seq += 1;
        self.prev = fp;
        // The last line's number and fingerprint, and the first that should
        // still be there, tagged: for spotting lines cut off either end.
        let start = self.start;
        let t = tag(
            &self.head_key,
            &[b"2", &written.to_be_bytes(), &fp, &start.to_be_bytes()],
        );
        let temporary = self.dir.join(format!(".{HEAD}.{}", std::process::id()));
        let _ = fs::remove_file(&temporary);
        let mut head = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&temporary)?;
        head.write_all(format!("2 {written} {} {start} {}\n", hex(&fp), hex(&t)).as_bytes())?;
        head.sync_data()?;
        fs::rename(&temporary, self.dir.join(HEAD))?;
        Ok(())
    }

    /// Delete every entry, then start the log again from #0, so it reads as
    /// a new log rather than a damaged one.
    pub fn clear(&mut self) -> io::Result<()> {
        for entry in fs::read_dir(&self.dir)?.flatten() {
            let name = entry.file_name();
            let name = name.to_string_lossy();
            let ours = [FILE, OLD, HEAD].contains(&name.as_ref())
                || LEGACY.iter().any(|(old, _)| *old == name)
                || name.starts_with("index.unreadable-")
                || name.starts_with("manik.unreadable-");
            if ours {
                fs::remove_file(entry.path())?;
            }
        }
        let key = Zeroizing::new(*self.key);
        *self = Self::open(&self.dir.clone(), &key)?;
        Ok(())
    }

    /// Add one entry: what happened (`kind`) and all its details, now.
    pub fn write(&mut self, kind: &str, detail: &str) -> io::Result<()> {
        self.write_at(kind, detail, chrono::Local::now())
    }

    /// Add one entry that happened at `when` (kept while the log was locked).
    pub fn write_at(
        &mut self,
        kind: &str,
        detail: &str,
        when: chrono::DateTime<chrono::Local>,
    ) -> io::Result<()> {
        if self.broken {
            self.broken = false;
            self.start_run()?;
        }
        // A full file moves aside, and the new one starts with its own run
        // header, so each file can be read without the one before it.
        let path = self.dir.join(FILE);
        if fs::symlink_metadata(&path).is_ok_and(|m| m.len() > ROTATE_AT) {
            fs::rename(&path, self.dir.join(OLD))?;
            // The file before is gone now: the log begins where the one
            // just moved aside does.
            self.start = self.file_start;
            self.file_start = self.seq;
            self.start_run()?;
        }
        let time = when.format("%Y-%m-%d %H:%M:%S%.3f %z");
        let mut text = format!("{time}\t{kind}\t{detail}");
        if text.len() > MAX_ENTRY {
            let mut end = MAX_ENTRY;
            while !text.is_char_boundary(end) {
                end -= 1;
            }
            text.truncate(end);
        }
        let mut data = text.into_bytes();
        ctr(&self.enc, self.seq, &mut data);
        let seq = self.seq.to_be_bytes();
        let t = tag(&self.mac, &[b"E", &seq, &self.prev, &data]);
        let line = format!(
            "E {} {} {} {}",
            self.seq,
            hex(&self.prev),
            hex(&data),
            hex(&t)
        );
        data.iter_mut().for_each(|b| *b = 0);
        self.append(line)
    }
}

/// One entry, decrypted.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    pub seq: u64,
    pub time: String,
    pub kind: String,
    pub detail: String,
}

/// The whole log, read back and checked.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Report {
    pub entries: Vec<Entry>,
    /// Signs of tampering or damage, in words. Empty: the log is intact.
    pub problems: Vec<String>,
    /// Entries before this number were rotated out (normal, not tampering).
    pub starts_at: u64,
}

/// Read and check the log in `dir` with `key`.
pub fn read(dir: &Path, key: &[u8; 32]) -> Report {
    rename_legacy(dir);
    let mut report = Report::default();
    let mut lines: Vec<String> = Vec::new();
    for name in [OLD, FILE] {
        match read_private(&dir.join(name)) {
            Ok(text) => lines.extend(text.lines().filter(|l| !l.is_empty()).map(str::to_owned)),
            Err(e) if e.kind() == io::ErrorKind::NotFound => (),
            Err(e) => report.problems.push(format!("{name} can't be read: {e}")),
        }
    }
    let header_key = derive(key, b"", "beaucold manik run v1");
    let head_key = derive(key, b"", "beaucold manik head v1");
    let mut run: Option<(Key, Key)> = None;
    let mut expected: Option<(u64, [u8; 32])> = None;
    let mut first: Option<u64> = None;
    for (index, line) in lines.iter().enumerate() {
        let parts: Vec<&str> = line.split(' ').collect();
        let parsed = (|| {
            let seq: u64 = parts.get(1)?.parse().ok()?;
            let prev = unhex32(parts.get(2)?)?;
            Some((seq, prev))
        })();
        let Some((seq, prev)) = parsed else {
            report.problems.push(format!(
                "Line {} isn't a log entry: something was added or damaged there.",
                index + 1
            ));
            expected = None;
            continue;
        };
        match expected {
            None if index == 0 => {
                report.starts_at = seq;
                first = Some(seq);
                if seq != 0 && prev == [0; 32] {
                    report.problems.push(format!(
                        "Entry #{seq} claims to be the first, but isn't #0."
                    ));
                }
            }
            Some((want_seq, want_prev)) if seq != want_seq || prev != want_prev => {
                report.problems.push(if seq > want_seq {
                    format!("Entries #{want_seq} to #{} were removed.", seq - 1)
                } else {
                    format!("The log was reordered or rewritten at entry #{seq}.")
                });
            }
            _ => (),
        }
        expected = Some((seq + 1, fingerprint(line)));
        let seq_bytes = seq.to_be_bytes();
        match (parts[0], parts.len()) {
            ("S", 5) => {
                let (Some(salt), Some(t)) = (unhex(parts[3]), unhex32(parts[4])) else {
                    report.problems.push(format!("Entry #{seq} is damaged."));
                    run = None;
                    continue;
                };
                if !tag_ok(&header_key, &[b"S", &seq_bytes, &prev, &salt], &t) {
                    report.problems.push(format!(
                        "Entry #{seq} (a start of BeauCold) was changed or forged."
                    ));
                    run = None;
                    continue;
                }
                run = Some((
                    derive(key, &salt, "beaucold manik encrypt v1"),
                    derive(key, &salt, "beaucold manik tag v1"),
                ));
            }
            ("E", 5) => {
                let (Some(mut data), Some(t)) = (unhex(parts[3]), unhex32(parts[4])) else {
                    report.problems.push(format!("Entry #{seq} is damaged."));
                    continue;
                };
                let Some((enc, mac)) = &run else {
                    report.problems.push(format!(
                        "Entry #{seq} can't be checked: its start was removed or changed."
                    ));
                    continue;
                };
                if !tag_ok(mac, &[b"E", &seq_bytes, &prev, &data], &t) {
                    report
                        .problems
                        .push(format!("Entry #{seq} was changed or forged."));
                    continue;
                }
                ctr(enc, seq, &mut data);
                let text = String::from_utf8_lossy(&data).into_owned();
                data.iter_mut().for_each(|b| *b = 0);
                let mut fields = text.splitn(3, '\t');
                report.entries.push(Entry {
                    seq,
                    time: fields.next().unwrap_or_default().to_owned(),
                    kind: fields.next().unwrap_or_default().to_owned(),
                    detail: fields.next().unwrap_or_default().to_owned(),
                });
            }
            _ => report.problems.push(format!("Entry #{seq} is damaged.")),
        }
    }
    // The ends: compare with the tagged note of the last line written and
    // the first that should still be there.
    match read_head(dir, &head_key) {
        Some(Ok(head)) => {
            match expected {
                None => report.problems.push(format!(
                    "The log is empty, but {} entries were written.",
                    head.seq + 1
                )),
                Some((next, last_fp)) => {
                    if head.seq + 1 > next {
                        report.problems.push(format!(
                            "The end of the log was cut off: entries #{next} to #{} are missing.",
                            head.seq
                        ));
                    } else if head.seq + 1 == next && head.fp != last_fp {
                        report
                            .problems
                            .push(format!("The last entry (#{}) was replaced.", head.seq));
                    }
                }
            }
            if let (Some(start), Some(first)) = (head.start, first) {
                if first > start {
                    report.problems.push(format!(
                        "The start of the log was removed: entries #{start} to #{} are missing.",
                        first - 1
                    ));
                }
            }
        }
        Some(Err(())) => report
            .problems
            .push("The note of the last entry was changed or forged.".into()),
        None if lines.is_empty() => (),
        None => report.problems.push(
            "The note of the last entry is missing: the end of the log may have been cut off."
                .into(),
        ),
    }
    report
}

/// The whole log as plain text, oldest entry first, with every detail, for
/// reading in a text editor.
pub fn render_text(report: &Report) -> String {
    let mut out = String::from("BeauCold detailed log\n");
    out.push_str(&format!(
        "Opened {}. {} entries.\n\n",
        chrono::Local::now().format("%Y-%m-%d %H:%M:%S %z"),
        report.entries.len()
    ));
    if report.problems.is_empty() {
        out.push_str("No entries were removed or changed.\n");
    } else {
        out.push_str("WARNING: this log was changed:\n");
        for problem in &report.problems {
            out.push_str(&format!("  - {problem}\n"));
        }
    }
    if report.starts_at > 0 {
        out.push_str(&format!(
            "Older entries (before #{}) were cleared to save space.\n",
            report.starts_at
        ));
    }
    for e in &report.entries {
        out.push_str(&format!("\n#{}  {}  {}\n", e.seq, e.time, e.kind));
        for line in e.detail.lines() {
            out.push_str(&format!("    {line}\n"));
        }
    }
    out
}

/// Whether there's a log here at all.
pub fn exists(dir: &Path) -> bool {
    rename_legacy(dir);
    [FILE, OLD, HEAD].iter().any(|name| dir.join(name).exists())
}

/// Move a log whose key is lost aside, so a new one can start. Returns the
/// name it was given.
pub fn set_aside(dir: &Path) -> io::Result<String> {
    let stamp = chrono::Local::now().format("%Y%m%d-%H%M%S");
    let name = format!("index.unreadable-{stamp}.dat");
    let mut target = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(dir.join(&name))?;
    for part in [OLD, FILE] {
        if let Ok(mut file) = File::open(dir.join(part)) {
            file.seek(SeekFrom::Start(0))?;
            io::copy(&mut file, &mut target)?;
        }
    }
    target.sync_all()?;
    for part in [OLD, FILE, HEAD] {
        let _ = fs::remove_file(dir.join(part));
    }
    Ok(name)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dir(label: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("bc-manik-{label}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    fn sample(d: &Path, key: &[u8; 32]) {
        let mut w = Writer::open(d, key).unwrap();
        w.write("screenshot", "xwd took a picture (pid 1, uid 2)")
            .unwrap();
        w.write("remote_login", "bocal signed in from 10.23.1.3")
            .unwrap();
        let mut w = Writer::open(d, key).unwrap(); // a second run continues
        w.write("camera", "cheese is using your camera").unwrap();
    }

    fn file_lines(d: &Path) -> Vec<String> {
        fs::read_to_string(d.join(FILE))
            .unwrap()
            .lines()
            .map(str::to_owned)
            .collect()
    }

    fn save(d: &Path, lines: &[String]) {
        fs::write(
            d.join(FILE),
            lines.iter().map(|l| format!("{l}\n")).collect::<String>(),
        )
        .unwrap();
    }

    #[test]
    fn entries_read_back_and_are_unreadable_on_disk() {
        let d = dir("roundtrip");
        let key = [7u8; 32];
        sample(&d, &key);
        let report = read(&d, &key);
        assert!(report.problems.is_empty(), "{:?}", report.problems);
        let kinds: Vec<&str> = report.entries.iter().map(|e| e.kind.as_str()).collect();
        assert_eq!(kinds, ["screenshot", "remote_login", "camera"]);
        assert_eq!(report.entries[1].detail, "bocal signed in from 10.23.1.3");
        let raw = fs::read_to_string(d.join(FILE)).unwrap();
        assert!(!raw.contains("bocal") && !raw.contains("xwd"));
        // Another key reads nothing and says so.
        let other = read(&d, &[8u8; 32]);
        assert!(other.entries.is_empty() && !other.problems.is_empty());
        fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn removed_changed_or_cut_entries_show() {
        let key = [9u8; 32];
        // A line removed from the middle.
        let d = dir("removed");
        sample(&d, &key);
        let mut lines = file_lines(&d);
        lines.remove(2);
        save(&d, &lines);
        let r = read(&d, &key);
        assert!(
            r.problems.iter().any(|p| p.contains("were removed")),
            "{:?}",
            r.problems
        );
        // A changed entry.
        sample(&d, &key);
        let d = dir("changed");
        sample(&d, &key);
        let mut lines = file_lines(&d);
        let mut parts: Vec<String> = lines[1].split(' ').map(str::to_owned).collect();
        let flipped = if &parts[3][0..2] == "00" { "01" } else { "00" };
        parts[3].replace_range(0..2, flipped);
        lines[1] = parts.join(" ");
        save(&d, &lines);
        let r = read(&d, &key);
        assert!(
            r.problems.iter().any(|p| p.contains("changed")),
            "{:?}",
            r.problems
        );
        // The end cut off.
        let d = dir("cut");
        sample(&d, &key);
        let mut lines = file_lines(&d);
        lines.pop();
        save(&d, &lines);
        let r = read(&d, &key);
        assert!(
            r.problems.iter().any(|p| p.contains("cut off")),
            "{:?}",
            r.problems
        );
        // A forged line added.
        let d = dir("added");
        sample(&d, &key);
        let mut lines = file_lines(&d);
        lines.insert(1, "E 1 00 00 00".into());
        save(&d, &lines);
        assert!(!read(&d, &key).problems.is_empty());
        for label in ["removed", "changed", "cut", "added"] {
            fs::remove_dir_all(dir(label)).unwrap();
        }
    }

    #[test]
    fn the_text_version_has_every_entry_in_full() {
        let d = dir("text");
        let key = [4u8; 32];
        let mut w = Writer::open(&d, &key).unwrap();
        let long = "a long detail line ".repeat(200);
        w.write("remote_login", &format!("first line\n{long}"))
            .unwrap();
        w.write("camera", "cheese (pid 9)").unwrap();
        let text = render_text(&read(&d, &key));
        assert!(text.contains("No entries were removed or changed."));
        assert!(text.contains("remote_login") && text.contains("    first line"));
        assert!(text.contains(long.trim_end()), "nothing is shortened");
        assert!(text.find("remote_login").unwrap() < text.find("camera").unwrap());
        fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn clearing_starts_a_clean_log_that_reads_intact() {
        let d = dir("clear");
        let key = [2u8; 32];
        sample(&d, &key);
        let mut w = Writer::open(&d, &key).unwrap();
        w.write("before", "to be cleared").unwrap();
        w.clear().unwrap();
        w.write("log_cleared", "You cleared the detailed log.")
            .unwrap();
        let r = read(&d, &key);
        assert!(r.problems.is_empty(), "{:?}", r.problems);
        let kinds: Vec<&str> = r.entries.iter().map(|e| e.kind.as_str()).collect();
        assert_eq!(kinds, ["log_cleared"]);
        assert_eq!(r.starts_at, 0);
        fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn logs_under_the_earlier_names_carry_on() {
        let d = dir("legacy");
        let key = [6u8; 32];
        let mut w = Writer::open(&d, &key).unwrap();
        w.write("test", "before the rename").unwrap();
        drop(w);
        for (old, new) in LEGACY {
            if d.join(new).exists() {
                fs::rename(d.join(new), d.join(old)).unwrap();
            }
        }
        let mut w = Writer::open(&d, &key).unwrap();
        w.write("test", "after the rename").unwrap();
        assert!(!d.join("manik.txt").exists() && d.join(FILE).exists());
        let r = read(&d, &key);
        assert!(r.problems.is_empty(), "{:?}", r.problems);
        assert_eq!(r.entries.len(), 2);
        fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn a_full_log_rotates_and_the_chain_continues() {
        let d = dir("rotate");
        let key = [3u8; 32];
        let mut w = Writer::open(&d, &key).unwrap();
        let big = "x".repeat(MAX_ENTRY);
        while !d.join(OLD).exists() {
            w.write("filler", &big).unwrap();
        }
        w.write("after", "rotation").unwrap();
        let r = read(&d, &key);
        assert!(r.problems.is_empty(), "{:?}", r.problems);
        assert_eq!(r.entries.last().unwrap().detail, "rotation");
        // A long entry is cut to the limit, not refused.
        assert!(r.entries[0].detail.len() < MAX_ENTRY);
        fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn a_run_longer_than_two_files_stays_readable() {
        let d = dir("rotate-twice");
        let key = [5u8; 32];
        let mut w = Writer::open(&d, &key).unwrap();
        let big = "y".repeat(MAX_ENTRY);
        while !d.join(OLD).exists() {
            w.write("filler", &big).unwrap();
        }
        let first = fs::read_to_string(d.join(OLD)).unwrap();
        let first = first.lines().next().unwrap().to_owned();
        while fs::read_to_string(d.join(OLD)).unwrap().lines().next() == Some(first.as_str()) {
            w.write("filler", &big).unwrap();
        }
        w.write("after", "two rotations").unwrap();
        let r = read(&d, &key);
        assert!(r.problems.is_empty(), "{:?}", r.problems);
        assert!(r.entries.len() > 100, "every kept entry can be read");
        assert_eq!(r.entries.last().unwrap().detail, "two rotations");
        fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn lines_cut_off_while_stopped_still_show_after_a_restart() {
        let d = dir("cut-restart");
        let key = [6u8; 32];
        sample(&d, &key);
        let mut lines = file_lines(&d);
        lines.pop();
        save(&d, &lines);
        let mut w = Writer::open(&d, &key).unwrap();
        w.write("later", "after the restart").unwrap();
        let r = read(&d, &key);
        assert!(
            r.problems.iter().any(|p| p.contains("were removed")),
            "{:?}",
            r.problems
        );
        assert_eq!(r.entries.last().unwrap().detail, "after the restart");
        fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn lines_removed_from_the_start_show_but_rotation_does_not() {
        let key = [8u8; 32];
        // Rotated twice: what's gone was cleared to save space.
        let d = dir("start-rotated");
        let mut w = Writer::open(&d, &key).unwrap();
        let big = "z".repeat(MAX_ENTRY);
        while !d.join(OLD).exists() {
            w.write("filler", &big).unwrap();
        }
        w.write("after", "rotation").unwrap();
        drop(w);
        let r = read(&d, &key);
        assert!(r.problems.is_empty(), "{:?}", r.problems);
        // The older file deleted while BeauCold is stopped: that shows.
        fs::remove_file(d.join(OLD)).unwrap();
        let r = read(&d, &key);
        assert!(
            r.problems.iter().any(|p| p.contains("start of the log")),
            "{:?}",
            r.problems
        );
        // ...and still shows after BeauCold starts again.
        Writer::open(&d, &key).unwrap().write("later", "x").unwrap();
        let r = read(&d, &key);
        assert!(
            r.problems.iter().any(|p| p.contains("start of the log")),
            "{:?}",
            r.problems
        );
        // Every file deleted, the note kept: the next start shows the gap.
        let d = dir("all-gone");
        sample(&d, &key);
        fs::remove_file(d.join(FILE)).unwrap();
        Writer::open(&d, &key).unwrap().write("later", "x").unwrap();
        assert!(!read(&d, &key).problems.is_empty());
        for label in ["start-rotated", "all-gone"] {
            fs::remove_dir_all(dir(label)).unwrap();
        }
    }

    #[test]
    fn after_a_failed_write_the_next_entry_uses_new_keys() {
        let d = dir("broken");
        let key = [2u8; 32];
        let mut w = Writer::open(&d, &key).unwrap();
        w.write("one", "first").unwrap();
        let enc = *w.enc;
        w.broken = true;
        w.write("two", "second").unwrap();
        assert_ne!(*w.enc, enc, "a fresh run, never the same keystream");
        let r = read(&d, &key);
        assert!(r.problems.is_empty(), "{:?}", r.problems);
        assert_eq!(r.entries.len(), 2);
        fs::remove_dir_all(d).unwrap();
    }
}
