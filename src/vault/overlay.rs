// One persistent cipher directory per original path. A successful import commits
// by atomically exchanging the original with a known empty mount-point inode.
use super::*;

fn id(path: &Path) -> String {
    format!("sg-{:x}", Sha256::digest(path.as_os_str().as_bytes()))
}
pub(super) fn store(p: &AppPaths, path: &Path) -> PathBuf {
    p.vault_dir.join(id(path))
}
pub fn managed(p: &AppPaths, path: &Path) -> bool {
    store(p, path).exists()
}
fn backup(path: &Path) -> PathBuf {
    path.parent()
        .unwrap()
        .join(format!(".screenguard-original-{}", id(path)))
}
pub fn retained_backup(p: &AppPaths, path: &Path) -> Option<PathBuf> {
    let root = store(p, path);
    let source_id = fs::read_to_string(root.join("source-id")).ok()?;
    let saved = backup(path).join("original");
    (identity(&saved).ok()? == source_id).then_some(saved)
}
/// Delete the unencrypted copy of a folder kept from setup. Needs the folder
/// password, so someone at your unlocked desk can't throw it away, and only
/// ever removes that exact recorded copy.
pub fn delete_backup(p: &AppPaths, selected: &Path, pass: &str) -> Result<String> {
    if pass.is_empty() || pass.len() > 1023 || pass.bytes().any(|b| matches!(b, 0 | 10 | 13)) {
        return Err("Enter your current folder password.".into());
    }
    let _lock = operation_lock(p)?;
    let path = validate(p, selected, false)?;
    let root = store(p, &path);
    if fs::read(root.join("path")).map_err(err)? != path.as_os_str().as_bytes() {
        return Err("Vault registration does not match the selected folder.".into());
    }
    let missing = || "The original backup is no longer at the recorded path.".to_string();
    let saved = retained_backup(p, &path).ok_or_else(missing)?;
    {
        let work = Temp::new(&p.vault_dir)?;
        rewrap_copy(p, &path, &gocryptfs_path(p)?, &work.0, pass, pass)?;
    }
    let holder = backup(&path);
    let m = fs::symlink_metadata(&holder).map_err(err)?;
    if !m.is_dir() || m.uid() != unsafe { libc::geteuid() } {
        return Err(format!("Unsafe backup directory: {}", holder.display()));
    }
    // The copy must still be the one recorded at setup, with nothing mounted inside.
    if retained_backup(p, &path).as_deref() != Some(saved.as_path()) {
        return Err(missing());
    }
    removable_tree(&holder)?;
    remove_staged_tree(&holder).map_err(|e| {
        format!(
            "Part of the original backup could not be deleted ({e}). Retry, or delete {} yourself.",
            holder.display()
        )
    })?;
    sync_dir(path.parent().ok_or("Invalid folder")?)?;
    Ok(format!(
        "Original backup of {} deleted. Copies made before encryption may still exist in your school's server backups.",
        path.display()
    ))
}
fn mkdir(path: &Path) -> Result<()> {
    fs::DirBuilder::new().mode(0o700).create(path).map_err(err)
}
fn put(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut f = private_file(path)?;
    f.write_all(bytes).and_then(|_| f.sync_all()).map_err(err)
}
fn identity(path: &Path) -> Result<String> {
    let m = fs::symlink_metadata(path).map_err(err)?;
    if !m.is_dir() {
        return Err(format!("Expected directory: {}", path.display()));
    }
    Ok(format!("{}:{}", m.dev(), m.ino()))
}
pub(super) fn registered(p: &AppPaths) -> Result<Vec<PathBuf>> {
    let mut out = Vec::new();
    for entry in fs::read_dir(&p.vault_dir).map_err(err)? {
        let e = entry.map_err(err)?;
        if !e.file_name().to_string_lossy().starts_with("sg-") {
            continue;
        }
        if !e.file_type().map_err(err)?.is_dir() {
            return Err("Invalid vault registry".into());
        }
        // The folder itself may have been deleted; its encrypted data is still here.
        let path = validate(
            p,
            Path::new(&fs::read_to_string(e.path().join("path")).map_err(err)?),
            false,
        )?;
        if store(p, &path) != e.path() {
            return Err("Vault path mismatch".into());
        }
        out.push(path);
    }
    Ok(out)
}
/// Recreate an enrolled folder that was deleted, so its encrypted data can be
/// opened or restored there again. The folder is only ever an empty mount
/// point, so a fresh empty directory replaces it; its identity record follows.
fn ensure_mount_point(p: &AppPaths, path: &Path) -> Result<()> {
    match fs::symlink_metadata(path) {
        Ok(_) => return Ok(()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => (),
        Err(e) => return Err(err(e)),
    }
    let root = store(p, path);
    if root.join("restore-record").try_exists().map_err(err)? {
        return Err(format!(
            "{} was deleted while its encryption was being removed. Look for its restored files in the hidden .screenguard-restore- folder next to it.",
            path.display()
        ));
    }
    let parent = path.parent().ok_or("Invalid folder")?;
    // Parents such as ~/Documents may have been deleted along with it.
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o755)
        .create(parent)
        .map_err(err)?;
    mkdir(path)?;
    let temporary = root.join(format!(".mount-id-{}", unique()));
    put(&temporary, identity(path)?.as_bytes())?;
    fs::rename(&temporary, root.join("mount-id")).map_err(err)?;
    sync_dir(&root)?;
    sync_dir(parent)
}

/// Put back every enrolled folder that was deleted while locked, so its
/// encrypted files keep a place to open. Returns the folders it recreated.
pub fn heal_missing(p: &AppPaths) -> Result<Vec<PathBuf>> {
    if !p.vault_dir.try_exists().map_err(err)? {
        return Ok(Vec::new());
    }
    let gone = |path: &PathBuf| {
        matches!(fs::symlink_metadata(path), Err(e) if e.kind() == io::ErrorKind::NotFound)
            && !store(p, path).join("restore-record").exists()
    };
    let missing: Vec<PathBuf> = registered(p)?.into_iter().filter(gone).collect();
    if missing.is_empty() {
        return Ok(missing);
    }
    // Only take the vault lock when there is something to repair.
    let _lock = operation_lock(p)?;
    let mut healed = Vec::new();
    for path in missing {
        if gone(&path) {
            ensure_mount_point(p, &path)?;
            healed.push(path);
        }
    }
    Ok(healed)
}

fn mounted(path: &Path, tag: &str) -> Result<bool> {
    let table = fs::read_to_string("/proc/self/mountinfo").map_err(err)?;
    let actual = match path.canonicalize() {
        // A deleted folder cannot be mounted.
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
        other => other.map_err(err)?,
    };
    let encoded = actual
        .to_str()
        .ok_or("Invalid path")?
        .replace('\\', "\\134")
        .replace(' ', "\\040");
    for line in table.lines().rev() {
        if line.split_whitespace().nth(4) != Some(&encoded) {
            continue;
        }
        let mut tail = line
            .split_once(" - ")
            .ok_or("Invalid mount record")?
            .1
            .split_whitespace();
        if tail.next() == Some("fuse.gocryptfs") && tail.next() == Some(tag) {
            return Ok(true);
        }
        return Err(format!("Another filesystem occupies {}", path.display()));
    }
    Ok(false)
}
fn crypt(p: &AppPaths, cipher: &Path, target: Option<&Path>, tag: &str, pass: &str) -> Result<()> {
    let mut cmd = crate::tools::hardened(gocryptfs_path(p)?);
    cmd.args(["-q", "-passfile", "/dev/stdin"]);
    if let Some(view) = target {
        if fs::read_dir(view).map_err(err)?.next().is_some() {
            return Err(format!("Mount point is occupied: {}", view.display()));
        }
        cmd.args(["-fsname", tag]).arg(cipher).arg(view);
    } else {
        cmd.arg("-init").arg(cipher);
    }
    let mut child = cmd
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| format!("Cannot start gocryptfs: {e}"))?;
    let mut pipe = child.stdin.take().unwrap();
    let write = pipe
        .write_all(pass.as_bytes())
        .and_then(|_| pipe.write_all(b"\n"));
    drop(pipe);
    let status = child.wait().map_err(err)?;
    if !status.success() {
        return Err(format!(
            "gocryptfs exited with {status}. Check the passphrase, FUSE access and mount point."
        ));
    }
    write.map_err(err)?;
    if let Some(view) = target {
        if !mounted(view, tag)? {
            return Err("Mount could not be verified".into());
        }
    }
    Ok(())
}
pub(super) fn unmount(path: &Path, tag: &str) -> Result<()> {
    if mounted(path, tag)? {
        run(
            crate::tools::hardened(crate::tools::first(&["fusermount3", "fusermount"]))
                .args(["-u", "--"])
                .arg(path),
        )?;
        if mounted(path, tag)? {
            return Err("Vault is still mounted".into());
        }
    }
    Ok(())
}
fn sync_contents(from: &Path, to: &Path, verify: bool) -> Result<()> {
    let mut cmd = crate::tools::command("rsync");
    cmd.arg("-aHAXS").arg("--numeric-ids");
    if verify {
        cmd.args(["--dry-run", "--checksum", "--delete", "--itemize-changes"]);
    }
    let out = cmd
        .arg("--")
        .arg(from.join(""))
        .arg(to.join(""))
        .output()
        .map_err(err)?;
    if !out.status.success() {
        return Err(format!(
            "rsync failed: {}",
            String::from_utf8_lossy(&out.stderr)
        ));
    }
    if verify && !out.stdout.is_empty() {
        return Err("Imported files differ from the originals. Close writers and retry.".into());
    }
    Ok(())
}
fn exchange(a: &Path, b: &Path) -> Result<()> {
    let a = CString::new(a.as_os_str().as_bytes()).map_err(err)?;
    let b = CString::new(b.as_os_str().as_bytes()).map_err(err)?;
    if unsafe {
        libc::renameat2(
            libc::AT_FDCWD,
            a.as_ptr(),
            libc::AT_FDCWD,
            b.as_ptr(),
            libc::RENAME_EXCHANGE,
        )
    } != 0
    {
        return Err(err(io::Error::last_os_error()));
    }
    Ok(())
}
fn enroll(p: &AppPaths, path: &Path, pass: &str) -> Result<()> {
    removable_tree(path)?;
    space::check_copy(std::iter::once(path), &p.vault_dir)?;
    gocryptfs_path(p)?;
    OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/fuse")
        .map_err(|e| format!("FUSE access is required: {e}"))?;
    let tag = id(path);
    let root = store(p, path);
    let original = backup(path);
    let saved = original.join("original");
    let stage = p.vault_dir.join(format!(".import-{}", unique()));
    mkdir(&stage)?;
    // Until the registry is published, a failure removes the private staging
    // copy so it does not keep a full encrypted duplicate on disk.
    let staged = (|| -> Result<()> {
        put(&stage.join("tag"), tag.as_bytes())?;
        let cipher = stage.join("cipher");
        let view = stage.join("view");
        mkdir(&cipher)?;
        mkdir(&view)?;
        crypt(p, &cipher, None, &tag, pass)?;
        crypt(p, &cipher, Some(&view), &tag, pass)?;
        let copied = sync_contents(path, &view, false).and_then(|_| flush_filesystem(&view));
        unmount(&view, &tag)?;
        copied?;
        crypt(p, &cipher, Some(&view), &tag, pass)?;
        let verified = sync_contents(path, &view, true);
        unmount(&view, &tag)?;
        verified?;
        // Flush the backing filesystem too, before publishing the registry.
        let backing = File::open(&cipher).map_err(err)?;
        if unsafe { libc::syncfs(backing.as_raw_fd()) } != 0 {
            return Err(err(io::Error::last_os_error()));
        }
        let source_id = identity(path)?;
        // Recover an empty, private placeholder from a pre-commit interruption.
        if original.try_exists().map_err(err)? {
            let m = fs::symlink_metadata(&original).map_err(err)?;
            if !m.is_dir() || m.uid() != unsafe { libc::geteuid() } || m.mode() & 0o077 != 0 {
                return Err(format!("Unsafe backup directory: {}", original.display()));
            }
        } else {
            mkdir(&original)?;
        }
        if saved.try_exists().map_err(err)? {
            identity(&saved)?;
            if fs::read_dir(&saved).map_err(err)?.next().is_some() {
                return Err(format!("Backup already contains data: {}", saved.display()));
            }
        } else {
            mkdir(&saved)?;
        }
        put(&stage.join("mount-id"), identity(&saved)?.as_bytes())?;
        put(&stage.join("source-id"), source_id.as_bytes())?;
        put(&stage.join("path"), path.as_os_str().as_bytes())?;
        sync_dir(&original)?;
        sync_dir(&stage)?;
        Ok(())
    })();
    if let Err(error) = staged {
        let _ = unmount(&stage.join("view"), &tag);
        if removable_tree(&stage).is_ok() {
            let _ = remove_staged_tree(&stage);
        }
        return Err(error);
    }
    move_new(&stage, &root)?;
    sync_dir(&p.vault_dir)?;
    finish_import(p, path, pass)
}
// A crash after publishing the registry but before exchange can be resumed.
// Never rotate a plaintext directory that has changed since verification.
fn finish_import(p: &AppPaths, path: &Path, pass: &str) -> Result<()> {
    let root = store(p, path);
    let tag = id(path);
    if root.join("restore-record").try_exists().map_err(err)? {
        return Err(format!(
            "Finish removing encryption from {} in Encrypted Directories.",
            path.display()
        ));
    }
    let expected = fs::read_to_string(root.join("mount-id")).map_err(err)?;
    if mounted(path, &tag)? || identity(path)? == expected {
        return Ok(());
    }
    let backup_dir = backup(path);
    let saved = backup_dir.join("original");
    if identity(&saved)? != expected
        || identity(path)? != fs::read_to_string(root.join("source-id")).map_err(err)?
    {
        return Err("Mount point identity changed. Original and encrypted data retained.".into());
    }
    let view = root.join("view");
    if !mounted(&view, &tag)? {
        crypt(p, &root.join("cipher"), Some(&view), &tag, pass)?;
    }
    let verified = sync_contents(path, &view, true);
    unmount(&view, &tag)?;
    verified?;
    if fs::read_dir(&saved).map_err(err)?.next().is_some() {
        return Err("Import placeholder is occupied.".into());
    }
    exchange(path, &saved)?;
    sync_dir(&backup_dir)?;
    sync_dir(path.parent().unwrap())
}
/// Enrolled folders whose plaintext view is mounted right now.
pub fn unlocked_dirs(p: &AppPaths) -> Result<std::collections::BTreeSet<PathBuf>> {
    let mut open = std::collections::BTreeSet::new();
    if !p.vault_dir.try_exists().map_err(err)? {
        return Ok(open);
    }
    for path in registered(p)? {
        if mounted(&path, &id(&path))? {
            open.insert(path);
        }
    }
    Ok(open)
}

pub(super) fn locked_count(p: &AppPaths) -> Result<usize> {
    if !p.vault_dir.try_exists().map_err(err)? {
        return Ok(0);
    }
    private_tree(p)?;
    let mut n = 0;
    for path in registered(p)? {
        if !mounted(&path, &id(&path))? {
            n += 1
        }
    }
    Ok(n)
}
pub(super) fn unlock(p: &AppPaths, pass: &str) -> Result<()> {
    let mut opened = Vec::<PathBuf>::new();
    for path in registered(p)? {
        let tag = id(&path);
        let result = ensure_mount_point(p, &path)
            .and_then(|_| finish_import(p, &path, pass))
            .and_then(|_| {
                if !mounted(&path, &tag)? {
                    crypt(p, &store(p, &path).join("cipher"), Some(&path), &tag, pass)?;
                    opened.push(path.clone());
                }
                Ok(())
            });
        if let Err(mut reason) = result {
            for mounted_path in opened.iter().rev() {
                if let Err(e) = unmount(mounted_path, &id(mounted_path)) {
                    reason.push_str(&format!("; {} remains open: {e}", mounted_path.display()));
                }
            }
            return Err(reason);
        }
    }
    Ok(())
}
pub(super) fn lock(p: &AppPaths, dirs: &[PathBuf], pass: &str) -> Result<Vec<String>> {
    // Do not declare the vault locked while an interrupted import has a
    // decrypted staging mount. Only unmount our specifically tagged views.
    for e in fs::read_dir(&p.vault_dir).map_err(err)? {
        let e = e.map_err(err)?;
        if e.file_name().to_string_lossy().starts_with(".import-") {
            let view = e.path().join("view");
            if view.try_exists().map_err(err)? {
                let tag = fs::read_to_string(e.path().join("tag")).map_err(err)?;
                unmount(&view, &tag)?;
            }
        }
    }
    let mut all = registered(p)?;
    let new_dirs: Vec<_> = dirs.iter().filter(|dir| !all.contains(dir)).collect();
    if !new_dirs.is_empty() {
        for path in &new_dirs {
            removable_tree(path)?;
        }
        space::check_copy(new_dirs.iter().map(|p| p.as_path()), &p.vault_dir)?;
        // A single unlock prompt covers every folder. Authenticate the existing
        // volumes before accepting a passphrase for an additional one.
        for path in &all {
            let root = store(p, path);
            let view = root.join("view");
            let tag = id(path);
            unmount(&view, &tag)?;
            crypt(p, &root.join("cipher"), Some(&view), &tag, pass)?;
            unmount(&view, &tag)?;
        }
    }
    for dir in dirs {
        let path = validate(p, dir, true)?;
        if !all.contains(&path) {
            if all
                .iter()
                .any(|v| v.starts_with(&path) || path.starts_with(v))
            {
                return Err("Overlapping vaults".into());
            }
            enroll(p, &path, pass)?;
            all.push(path);
        }
    }
    let mut warnings = Vec::new();
    for path in &all {
        ensure_mount_point(p, path)?;
        finish_import(p, path, pass)?;
        unmount(&store(p, path).join("view"), &id(path))?;
        unmount(path, &id(path))?;
        if fs::read_dir(path).map_err(err)?.next().is_some() {
            return Err(format!("Plaintext files remain at {}", path.display()));
        }
        let saved = backup(path).join("original");
        if saved.try_exists().map_err(err)? {
            warnings.push(format!(
                "Plaintext backup retained at {}. Review before deleting it yourself.",
                saved.display()
            ));
        }
    }
    Ok(warnings)
}

// Include interrupted removals in the manager even if settings were saved just
// before a crash. The registry remains authoritative until retirement.
pub fn removal_paths(p: &AppPaths) -> Result<Vec<PathBuf>> {
    if !p.vault_dir.try_exists().map_err(err)? {
        return Ok(Vec::new());
    }
    Ok(registered(p)?
        .into_iter()
        .filter(|path| store(p, path).join("restore-record").is_file())
        .collect())
}

fn flush_filesystem(path: &Path) -> Result<()> {
    let file = File::open(path).map_err(err)?;
    if unsafe { libc::syncfs(file.as_raw_fd()) } != 0 {
        return Err(err(io::Error::last_os_error()));
    }
    Ok(())
}

pub fn remove_encryption(p: &AppPaths, selected: &Path, pass: &str) -> Result<String> {
    if pass.is_empty() || pass.len() > 1023 || pass.bytes().any(|b| matches!(b, 0 | 10 | 13)) {
        return Err("Enter your current directory password.".into());
    }
    let _lock = operation_lock(p)?;
    let path = validate(p, selected, false)?;
    let root = store(p, &path);
    if fs::read(root.join("path")).map_err(err)? != path.as_os_str().as_bytes() {
        return Err("Vault registration does not match the selected folder.".into());
    }
    let tag = id(&path);
    let parent = path.parent().unwrap();
    let view = root.join("view");
    let record = root.join("restore-record");
    let resuming = record.try_exists().map_err(err)?;
    if !resuming {
        ensure_mount_point(p, &path)?;
    }
    let mount_id = fs::read_to_string(root.join("mount-id")).map_err(err)?;
    if !resuming {
        finish_import(p, &path, pass)?;
    }

    // Require a real password check even if the normal view was already open.
    unmount(&path, &tag)?;
    unmount(&view, &tag)?;
    crypt(p, &root.join("cipher"), Some(&view), &tag, pass)?;
    let stage = parent.join(format!(".screenguard-restore-{tag}"));
    let files = stage.join("files");
    let prepared = (|| {
        let current = identity(&path)?;
        if resuming {
            let restored = fs::read_to_string(&record).map_err(err)?;
            if current == restored {
                return Ok(restored);
            }
            if current != mount_id || identity(&files)? != restored {
                return Err(
                    "Restore directory identity changed. The encrypted data has been kept.".into(),
                );
            }
            sync_contents(&view, &files, true)?;
            return Ok(restored);
        }
        if current != mount_id || fs::read_dir(&path).map_err(err)?.next().is_some() {
            return Err(format!(
                "The original mount point must be empty and unchanged: {}",
                path.display()
            ));
        }
        space::check_copy(std::iter::once(view.as_path()), parent)?;
        mkdir(&stage).map_err(|e| format!("Cannot create private restore folder {}: {e}. If it is left over from an interrupted copy, move it somewhere private and retry", stage.display()))?;
        let copy = (|| {
            mkdir(&files)?;
            sync_contents(&view, &files, false)?;
            sync_contents(&view, &files, true)?;
            flush_filesystem(&files)?;
            let restored = identity(&files)?;
            let temporary = root.join(format!(".restore-record-{}", unique()));
            put(&temporary, restored.as_bytes())?;
            move_new(&temporary, &record)?;
            sync_dir(&root)?;
            Ok(restored)
        })();
        if copy.is_err() && !record.try_exists().map_err(err)? {
            removable_tree(&stage)?;
            remove_staged_tree(&stage).map_err(err)?;
        }
        copy
    })();
    unmount(&view, &tag)?;
    let restored = prepared?;
    if identity(&path)? != restored {
        if identity(&path)? != mount_id
            || identity(&files)? != restored
            || fs::read_dir(&path).map_err(err)?.next().is_some()
        {
            return Err(
                "The mount point changed during restoration. Both copies have been kept.".into(),
            );
        }
        exchange(&path, &files)?;
    }
    sync_dir(parent)?;
    if stage.try_exists().map_err(err)? {
        sync_dir(&stage)?;
        if files.try_exists().map_err(err)? {
            if identity(&files)? != mount_id {
                return Err("Unexpected restore placeholder.".into());
            }
            fs::remove_dir(&files).map_err(err)?;
        }
        fs::remove_dir(&stage).map_err(err)?;
        sync_dir(parent)?;
    }
    // Settings must reach disk before detaching the registry. A restart between
    // these operations exposes the pending record through removal_paths().
    let mut config = crate::config::Config::load(p).map_err(err)?;
    config.encrypt_dirs.retain(|dir| dir != &path);
    config.save_atomic(p).map_err(err)?;
    let backup = retained_backup(p, &path);
    removable_tree(&root)?;
    let retired = p.vault_dir.join(format!(".removed-{tag}-{}", unique()));
    move_new(&root, &retired)?;
    let mut message = format!(
        "Encryption removed. Your current files are in {}.",
        path.display()
    );
    if let Err(error) =
        sync_dir(&p.vault_dir).and_then(|_| remove_staged_tree(&retired).map_err(err))
    {
        message.push_str(&format!(
            " Encrypted storage cleanup at {} needs attention: {error}.",
            retired.display()
        ));
    }
    if let Some(backup) = backup {
        message.push_str(&format!(
            " The separate, unencrypted setup backup is still at {}.",
            backup.display()
        ));
    }
    Ok(message)
}

// Once the staged set is published, finish it before any further vault operation.
pub(super) fn finish_password_change(p: &AppPaths) -> Result<()> {
    let pending = p.vault_dir.join(".password-change");
    if !pending.try_exists().map_err(err)? {
        return Ok(());
    }
    for entry in fs::read_dir(&pending).map_err(err)? {
        let entry = entry.map_err(err)?;
        let name = entry.file_name();
        let id = name.to_str().ok_or("Invalid password change record")?;
        if !id
            .strip_prefix("sg-")
            .is_some_and(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()))
            || !entry.file_type().map_err(err)?.is_file()
        {
            return Err("Invalid password change record".into());
        }
        let cipher = p.vault_dir.join(id).join("cipher");
        fs::rename(entry.path(), cipher.join("gocryptfs.conf")).map_err(err)?;
        sync_dir(&cipher)?;
        sync_dir(&pending)?;
    }
    fs::remove_dir(pending).map_err(err)?;
    sync_dir(&p.vault_dir)
}

pub(super) fn rewrap_copy(
    p: &AppPaths,
    path: &Path,
    program: &Path,
    work: &Path,
    old: &str,
    new: &str,
) -> Result<PathBuf> {
    let config = work.join("gocryptfs.conf");
    fs::copy(store(p, path).join("cipher/gocryptfs.conf"), &config).map_err(err)?;
    let mut child = crate::tools::hardened(program)
        .args(["-q", "-passwd"])
        .arg(work)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(err)?;
    let write = {
        let mut pipe = child.stdin.take().unwrap();
        writeln!(pipe, "{old}").and_then(|_| writeln!(pipe, "{new}"))
    };
    if !child.wait().map_err(err)?.success() {
        return Err(format!(
            "Could not verify the password for {}. Check the current password.",
            path.display()
        ));
    }
    write.map_err(err)?;
    Ok(config)
}

pub fn change_password(p: &AppPaths, old: &str, new: &str) -> Result<()> {
    for password in [old, new] {
        if password.is_empty()
            || password.len() > 1023
            || password.bytes().any(|b| matches!(b, 0 | 10 | 13))
        {
            return Err("Enter single-line passwords of up to 1023 bytes.".into());
        }
    }
    let _lock = operation_lock(p)?;
    let paths = registered(p)?;
    if paths.is_empty() || legacy_count(p)? > 0 {
        return Err("Complete directory encryption setup and any legacy recovery first.".into());
    }
    let program = gocryptfs_path(p)?;
    let stage = Temp::new(&p.vault_dir)?;
    let prepared = stage.0.join("prepared");
    mkdir(&prepared)?;
    for path in paths {
        let work = Temp::new(&stage.0)?;
        let config = rewrap_copy(p, &path, &program, &work.0, old, new)?;
        File::open(&config)
            .and_then(|f| f.sync_all())
            .map_err(err)?;
        fs::rename(config, prepared.join(id(&path))).map_err(err)?;
    }
    sync_dir(&prepared)?;
    move_new(&prepared, &p.vault_dir.join(".password-change"))?;
    sync_dir(&p.vault_dir)?;
    finish_password_change(p)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn enrolled_but_deleted(label: &str) -> (AppPaths, PathBuf) {
        let home = std::env::temp_dir().join(format!("bc-missing-{label}-{}", unique()));
        fs::create_dir_all(&home).unwrap();
        let p = AppPaths::from_home(home.clone());
        private_tree(&p).unwrap();
        let folder = home.join("Documents").join("very_secret_files_pls");
        fs::create_dir_all(folder.parent().unwrap()).unwrap();
        let root = store(&p, &folder);
        fs::create_dir_all(root.join("cipher")).unwrap();
        fs::write(root.join("path"), folder.as_os_str().as_bytes()).unwrap();
        fs::write(root.join("mount-id"), b"1:1").unwrap();
        (p, folder)
    }

    #[test]
    fn a_deleted_folder_stays_registered_and_is_recreated_for_its_data() {
        let (p, folder) = enrolled_but_deleted("recreate");
        assert_eq!(registered(&p).unwrap(), vec![folder.clone()]);
        assert!(!mounted(&folder, &id(&folder)).unwrap());
        assert_eq!(locked_count(&p).unwrap(), 1);

        ensure_mount_point(&p, &folder).unwrap();
        assert!(folder.is_dir());
        assert_eq!(fs::metadata(&folder).unwrap().mode() & 0o777, 0o700);
        let recorded = fs::read_to_string(store(&p, &folder).join("mount-id")).unwrap();
        assert_eq!(recorded, identity(&folder).unwrap());
        // An existing folder is left exactly as it is.
        ensure_mount_point(&p, &folder).unwrap();
        assert_eq!(
            fs::read_to_string(store(&p, &folder).join("mount-id")).unwrap(),
            recorded
        );
        fs::remove_dir_all(&p.home_dir).unwrap();
    }

    #[test]
    fn heal_restores_a_folder_and_its_deleted_parents_once() {
        let (p, folder) = enrolled_but_deleted("heal");
        fs::remove_dir(folder.parent().unwrap()).unwrap();
        assert_eq!(heal_missing(&p).unwrap(), vec![folder.clone()]);
        assert!(folder.is_dir());
        assert_eq!(locked_count(&p).unwrap(), 1, "it stays locked");
        assert!(
            heal_missing(&p).unwrap().is_empty(),
            "nothing left to repair"
        );
        fs::remove_dir_all(&p.home_dir).unwrap();
    }

    #[test]
    fn a_folder_deleted_mid_removal_is_not_recreated() {
        let (p, folder) = enrolled_but_deleted("midway");
        fs::write(store(&p, &folder).join("restore-record"), b"2:2").unwrap();
        let e = ensure_mount_point(&p, &folder).unwrap_err();
        assert!(e.contains(".screenguard-restore-"), "{e}");
        assert!(!folder.exists());
        fs::remove_dir_all(&p.home_dir).unwrap();
    }

    #[test]
    fn path_errors_name_the_real_problem() {
        let (p, folder) = enrolled_but_deleted("messages");
        let e = validate(&p, &folder, true).unwrap_err();
        assert!(e.contains("doesn't exist"), "{e}");
        let link = p.home_dir.join("Link");
        std::os::unix::fs::symlink(folder.parent().unwrap(), &link).unwrap();
        let e = validate(&p, &link.join("x"), false).unwrap_err();
        assert!(e.contains("symbolic links"), "{e}");
        fs::remove_dir_all(&p.home_dir).unwrap();
    }
    #[test]
    fn import_verifier_reads_file_contents_and_extra_entries() {
        let work = Temp::new(&std::env::temp_dir()).unwrap();
        let src = work.0.join("source");
        let dst = work.0.join("mounted-view");
        mkdir(&src).unwrap();
        mkdir(&dst).unwrap();
        fs::write(src.join("note"), b"first").unwrap();
        std::os::unix::fs::symlink("note", src.join("link")).unwrap();
        sync_contents(&src, &dst, false).unwrap();
        sync_contents(&src, &dst, true).unwrap();
        fs::write(dst.join("note"), b"other").unwrap();
        assert!(sync_contents(&src, &dst, true).is_err());
        fs::write(dst.join("extra"), b"keep").unwrap();
        assert!(sync_contents(&src, &dst, true).is_err());
        assert!(dst.join("extra").exists());
        assert_eq!(fs::read(src.join("note")).unwrap(), b"first");
    }
    #[test]
    fn exchange_keeps_original_inode_and_bytes() {
        let work = Temp::new(&std::env::temp_dir()).unwrap();
        let original = work.0.join("Private");
        let saved = work.0.join("saved");
        mkdir(&original).unwrap();
        mkdir(&saved).unwrap();
        fs::write(original.join("note"), b"original").unwrap();
        let before = identity(&original).unwrap();
        exchange(&original, &saved).unwrap();
        assert_eq!(identity(&saved).unwrap(), before);
        assert_eq!(fs::read(saved.join("note")).unwrap(), b"original");
        assert!(fs::read_dir(&original).unwrap().next().is_none());
    }
}
