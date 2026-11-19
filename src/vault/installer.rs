//! Install the distribution package's executable without changing the package database.
use super::*;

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
        Command::new(&apt).current_dir(&work.0).args([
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
        Command::new(crate::tools::path("dpkg-deb"))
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
    checked(
        Command::new(&staged).arg("-version"),
        "Run the downloaded gocryptfs",
    )?;
    fs::rename(staged, bin.join("gocryptfs")).map_err(err)?;
    Ok(format!("Installed {}", bin.join("gocryptfs").display()))
}
