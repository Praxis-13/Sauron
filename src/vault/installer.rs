//! Install the distribution package's executable without changing the package database.
use super::*;

/// Minimum gocryptfs version BeauCold recommends (`-passfile /dev/stdin`,
/// `-fsname`, `-passwd`, and modern crypto defaults). Ubuntu 22.04 ships 1.8.0.
pub const MIN_VERSION: (u32, u32, u32) = (1, 8, 0);

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct GocryptfsVersion {
    pub major: u32,
    pub minor: u32,
    pub patch: u32,
}

impl GocryptfsVersion {
    pub fn is_supported(self) -> bool {
        (self.major, self.minor, self.patch) >= MIN_VERSION
    }
}

impl std::fmt::Display for GocryptfsVersion {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}.{}.{}", self.major, self.minor, self.patch)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum GocryptfsStatus {
    /// Installed and meets `MIN_VERSION` (with an optional newer version in APT).
    Ready {
        path: PathBuf,
        version: Option<GocryptfsVersion>,
        update_available: Option<GocryptfsVersion>,
    },
    /// Installed, but older than `MIN_VERSION`.
    Outdated {
        path: PathBuf,
        version: GocryptfsVersion,
        update_available: Option<GocryptfsVersion>,
    },
    /// Installed, but `gocryptfs -version` couldn't be run or understood,
    /// so whether it is current is unknown.
    Unreadable {
        path: PathBuf,
        error: String,
        update_available: Option<GocryptfsVersion>,
    },
    /// A local copy exists but was refused: its owner, permissions or folder
    /// are unsafe (it receives your folder password), possibly tampered with.
    Refused { reason: String, can_install: bool },
    /// Not installed.
    Missing { reason: String, can_install: bool },
}

fn bin_dir(p: &AppPaths) -> PathBuf {
    p.data_dir.join("bin")
}

// This executable receives vault passphrases. Every directory below HOME
// leading to it must be owned by this account and protected against writers.
fn checked_dir(path: &Path) -> Result<()> {
    let m = fs::symlink_metadata(path).map_err(err)?;
    if !m.is_dir() || m.uid() != unsafe { libc::geteuid() } || m.mode() & 0o022 != 0 {
        return Err(format!("Unsafe vault helper directory: {}", path.display()));
    }
    Ok(())
}

fn check_tree(p: &AppPaths, create: bool) -> Result<()> {
    let mut dir = p.home_dir.clone();
    for component in bin_dir(p)
        .strip_prefix(&p.home_dir)
        .map_err(err)?
        .components()
    {
        dir.push(component);
        if create {
            match fs::DirBuilder::new().mode(0o700).create(&dir) {
                Ok(()) => (),
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => (),
                Err(e) => return Err(err(e)),
            }
        }
        checked_dir(&dir)?;
    }
    Ok(())
}

pub fn executable(p: &AppPaths) -> Result<PathBuf> {
    let local = bin_dir(p).join("gocryptfs");
    match fs::symlink_metadata(&local) {
        Ok(m) => {
            check_tree(p, false)?;
            if !m.is_file()
                || m.uid() != unsafe { libc::geteuid() }
                || m.mode() & 0o022 != 0
                || m.mode() & 0o100 == 0
            {
                return Err(format!("Unsafe vault executable: {}", local.display()));
            }
            Ok(local)
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            let system = crate::tools::path("gocryptfs");
            if system.is_file() {
                Ok(system)
            } else {
                Err("Install gocryptfs from Settings, or with your distribution's package manager, to use encrypted directories.".into())
            }
        }
        Err(e) => Err(err(e)),
    }
}

fn checked(cmd: &mut Command, action: &str) -> Result<()> {
    let output = cmd
        .stdin(Stdio::null())
        .output()
        .map_err(|e| format!("{action}: {e}"))?;
    if output.status.success() {
        return Ok(());
    }
    Err(format!(
        "{action} ({}): {}",
        output.status,
        String::from_utf8_lossy(&output.stderr).trim()
    ))
}

pub fn install_gocryptfs(p: &AppPaths) -> Result<String> {
    let apt = crate::tools::path("apt-get");
    if !apt.is_file() {
        return Err("Automatic installation needs APT (Ubuntu or Debian). Install gocryptfs with your distribution's package manager instead.".into());
    }
    check_tree(p, true)?;
    let bin = bin_dir(p);
    let work = Temp::new(&bin)?;
    checked(
        crate::tools::hardened(&apt).current_dir(&work.0).args([
            "-o",
            "APT::Get::AllowUnauthenticated=false",
            "download",
            "gocryptfs",
        ]),
        "Download gocryptfs from configured APT repositories",
    )?;
    let package = fs::read_dir(&work.0)
        .map_err(err)?
        .collect::<io::Result<Vec<_>>>()
        .map_err(err)?
        .into_iter()
        .map(|entry| entry.path())
        .find(|path| path.extension() == Some("deb".as_ref()))
        .ok_or("APT did not produce a gocryptfs package")?;
    let unpacked = work.0.join("unpacked");
    checked(
        crate::tools::command("dpkg-deb")
            .arg("--extract")
            .arg(package)
            .arg(&unpacked),
        "Unpack gocryptfs",
    )?;
    let staged = unpacked.join("usr/bin/gocryptfs");
    if !fs::symlink_metadata(&staged).map_err(err)?.is_file() {
        return Err("The package has no regular gocryptfs executable".into());
    }
    fs::set_permissions(&staged, fs::Permissions::from_mode(0o700)).map_err(err)?;
    let probe = crate::tools::hardened(&staged)
        .arg("-version")
        .stdin(Stdio::null())
        .output()
        .map_err(|e| format!("Run the downloaded gocryptfs: {e}"))?;
    if !probe.status.success() {
        return Err(format!(
            "Run the downloaded gocryptfs ({}): {}",
            probe.status,
            String::from_utf8_lossy(&probe.stderr).trim()
        ));
    }
    // Only a copy that says which version it is, and a supported one, may
    // receive folder passwords.
    let version = parse_gocryptfs_version(&String::from_utf8_lossy(&probe.stdout))
        .ok_or("The downloaded gocryptfs didn't report its version. Nothing was installed.")?;
    if !version.is_supported() {
        let (a, b, c) = MIN_VERSION;
        return Err(format!(
            "Your package sources offer gocryptfs {version}, older than the {a}.{b}.{c} BeauCold needs. Nothing was installed."
        ));
    }
    let dest = bin.join("gocryptfs");
    fs::rename(staged, &dest).map_err(err)?;
    Ok(format!(
        "Installed gocryptfs {version} at {}",
        dest.display()
    ))
}

fn parse_semver(raw: &str) -> Option<GocryptfsVersion> {
    let token = raw.trim().trim_start_matches('v');
    let mut parts = token.split('.');
    let digits = |s: &str| -> Option<u32> {
        let len = s.bytes().take_while(|b| b.is_ascii_digit()).count();
        if len == 0 {
            return None;
        }
        s[..len].parse().ok()
    };
    let major = digits(parts.next()?)?;
    let minor = digits(parts.next()?)?;
    let patch = parts.next().and_then(digits).unwrap_or(0);
    Some(GocryptfsVersion {
        major,
        minor,
        patch,
    })
}

/// Parse `gocryptfs -version` output, e.g.
/// `gocryptfs 1.8.0; go-fuse 2.0.3; ...` or `gocryptfs v2.4.0; ...`.
pub fn parse_gocryptfs_version(output: &str) -> Option<GocryptfsVersion> {
    let first = output.lines().next()?.trim();
    let rest = first.strip_prefix("gocryptfs ")?;
    let token = rest
        .split(|c: char| c == ';' || c.is_ascii_whitespace())
        .next()?;
    parse_semver(token)
}

/// Parse the upstream candidate version from `apt-cache policy gocryptfs`.
pub fn parse_apt_candidate(policy: &str) -> Option<GocryptfsVersion> {
    let value = policy
        .lines()
        .find_map(|line| line.trim().strip_prefix("Candidate:"))?
        .trim();
    if value.is_empty() || value == "(none)" {
        return None;
    }
    let without_epoch = value.split_once(':').map_or(value, |(_, rest)| rest);
    let upstream = without_epoch
        .split(['-', '~', '+'])
        .next()
        .unwrap_or(without_epoch);
    parse_semver(upstream)
}

/// Run `gocryptfs -version`. A program another process is still writing
/// can't be run for a moment ("Text file busy"), so that is retried briefly.
fn probe_version(program: &Path) -> Result<GocryptfsVersion> {
    let mut tries = 0;
    let out = loop {
        match crate::tools::hardened(program)
            .arg("-version")
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .output()
        {
            Err(e) if e.raw_os_error() == Some(libc::ETXTBSY) && tries < 50 => {
                tries += 1;
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
            Err(e) => return Err(format!("couldn't run it: {e}")),
            Ok(out) => break out,
        }
    };
    if !out.status.success() {
        return Err(format!("it exited with {}", out.status));
    }
    parse_gocryptfs_version(&String::from_utf8_lossy(&out.stdout))
        .ok_or_else(|| "its version output wasn't recognised".to_string())
}

fn apt_available() -> bool {
    crate::tools::path("apt-get").is_file()
}

fn apt_candidate() -> Option<GocryptfsVersion> {
    let cache = crate::tools::path("apt-cache");
    if !cache.is_file() {
        return None;
    }
    let out = crate::tools::hardened(cache)
        .args(["policy", "gocryptfs"])
        .env("LC_ALL", "C")
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    parse_apt_candidate(&String::from_utf8_lossy(&out.stdout))
}

/// Check whether `gocryptfs` is installed, what version it is, and whether it
/// is outdated or has a newer APT package available.
pub fn check_gocryptfs(p: &AppPaths) -> GocryptfsStatus {
    let path = match executable(p) {
        Ok(path) => path,
        // A local copy that is there but unsafe is a warning, not "missing".
        Err(reason) if reason.starts_with("Unsafe vault") => {
            return GocryptfsStatus::Refused {
                reason,
                can_install: apt_available(),
            };
        }
        Err(reason) => {
            return GocryptfsStatus::Missing {
                reason,
                can_install: apt_available(),
            };
        }
    };
    let version = probe_version(&path);
    let candidate = apt_available().then(apt_candidate).flatten();
    match version {
        Ok(v) if !v.is_supported() => GocryptfsStatus::Outdated {
            path,
            version: v,
            update_available: candidate.filter(|c| *c > v && c.is_supported()),
        },
        Ok(v) => GocryptfsStatus::Ready {
            path,
            version: Some(v),
            update_available: candidate.filter(|c| *c > v),
        },
        // Unknown version: still offer what APT has.
        Err(error) => GocryptfsStatus::Unreadable {
            path,
            error,
            update_available: candidate.filter(|c| c.is_supported()),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_gocryptfs_version_outputs() {
        assert_eq!(
            parse_gocryptfs_version(
                "gocryptfs 1.8.0; go-fuse 2.0.3; 2024-11-18 go1.18.1 linux/amd64\n"
            ),
            Some(GocryptfsVersion {
                major: 1,
                minor: 8,
                patch: 0,
            })
        );
        assert_eq!(
            parse_gocryptfs_version("gocryptfs v2.4.0; go-fuse v2.4.2; 2023-07-07\n"),
            Some(GocryptfsVersion {
                major: 2,
                minor: 4,
                patch: 0,
            })
        );
        assert_eq!(
            parse_gocryptfs_version("gocryptfs v2.5.4-1-gabcdef; go-fuse v2.5.1\n"),
            Some(GocryptfsVersion {
                major: 2,
                minor: 5,
                patch: 4,
            })
        );
        assert_eq!(parse_gocryptfs_version(""), None);
        assert_eq!(parse_gocryptfs_version("something else 1.8.0"), None);
    }

    #[test]
    fn parses_apt_policy_candidates() {
        let jammy = "gocryptfs:\n  Installed: (none)\n  Candidate: 1.8.0-1ubuntu0.1\n";
        assert_eq!(
            parse_apt_candidate(jammy),
            Some(GocryptfsVersion {
                major: 1,
                minor: 8,
                patch: 0,
            })
        );
        let epoch = "gocryptfs:\n  Installed: 1.7.1-1\n  Candidate: 1:2.4.0~bpo12+1\n";
        assert_eq!(
            parse_apt_candidate(epoch),
            Some(GocryptfsVersion {
                major: 2,
                minor: 4,
                patch: 0,
            })
        );
        assert_eq!(
            parse_apt_candidate("gocryptfs:\n  Candidate: (none)\n"),
            None
        );
    }

    #[test]
    fn checks_minimum_supported_version() {
        let old = GocryptfsVersion {
            major: 1,
            minor: 7,
            patch: 9,
        };
        let min = GocryptfsVersion {
            major: 1,
            minor: 8,
            patch: 0,
        };
        let newer = GocryptfsVersion {
            major: 2,
            minor: 4,
            patch: 0,
        };
        assert!(!old.is_supported());
        assert!(min.is_supported());
        assert!(newer.is_supported());
    }

    #[test]
    fn check_gocryptfs_flags_old_versions_and_accepts_current_ones() {
        let home = std::env::temp_dir().join(format!(
            "bc-gocryptfs-check-{}-{}",
            std::process::id(),
            unique()
        ));
        fs::create_dir_all(&home).unwrap();
        let p = AppPaths::from_home(home.clone());
        let bin = bin_dir(&p);
        check_tree(&p, true).unwrap();
        let exe = bin.join("gocryptfs");
        fs::write(
            &exe,
            "#!/bin/sh\necho 'gocryptfs v1.7.1; go-fuse v1.0.0; 2019-09-09'\n",
        )
        .unwrap();
        fs::set_permissions(&exe, fs::Permissions::from_mode(0o700)).unwrap();
        match check_gocryptfs(&p) {
            GocryptfsStatus::Outdated { version, .. } => {
                assert_eq!(version.to_string(), "1.7.1");
            }
            other => panic!("expected Outdated, got {other:?}"),
        }
        fs::write(
            &exe,
            "#!/bin/sh\necho 'gocryptfs v99.0.0; go-fuse v2.5.0; 2026-01-01'\n",
        )
        .unwrap();
        match check_gocryptfs(&p) {
            GocryptfsStatus::Ready {
                version,
                update_available,
                ..
            } => {
                assert_eq!(version.map(|v| v.to_string()).as_deref(), Some("99.0.0"));
                assert_eq!(update_available, None);
            }
            other => panic!("expected Ready, got {other:?}"),
        }
        // A copy that runs but says something else: version unknown, not fine.
        fs::write(&exe, "#!/bin/sh\necho 'not gocryptfs'\n").unwrap();
        assert!(matches!(
            check_gocryptfs(&p),
            GocryptfsStatus::Unreadable { ref error, .. } if error.contains("recognised")
        ));
        // A copy others could have written to is refused, not called missing.
        fs::set_permissions(&exe, fs::Permissions::from_mode(0o722)).unwrap();
        assert!(matches!(
            check_gocryptfs(&p),
            GocryptfsStatus::Refused { ref reason, .. } if reason.contains("Unsafe")
        ));
        fs::remove_dir_all(&home).unwrap();
    }
}
