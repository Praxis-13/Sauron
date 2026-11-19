// Face matching gates this app's use of the desktop keyring. Other processes
// with access to the user's unlocked keyring are outside that boundary.
use super::*;

const RECOGNIZER: &str = include_str!("../../face_unlock.py");
const KEYRING: &str = include_str!("face_keyring.py");

fn recognize(p: &AppPaths, action: &str) -> Result<()> {
    let python = p.face_dir.join("venv/bin/python");
    let output = Command::new(python)
        .env("HOME", &p.home_dir)
        .env("BEAUCOLD_FACE_DIR", &p.face_dir)
        .args(["-I", "-c", RECOGNIZER, action])
        .stdin(Stdio::null())
        .output()
        .map_err(|e| format!("Cannot start the face recognition environment: {e}"))?;
    if output.status.success() {
        return Ok(());
    }
    let error = String::from_utf8_lossy(&output.stderr);
    Err(error
        .lines()
        .last()
        .unwrap_or("The camera check failed.")
        .to_owned())
}

fn profile(p: &AppPaths) -> PathBuf {
    p.face_dir.join("face.npy")
}

pub fn enrolled(p: &AppPaths) -> bool {
    profile(p).is_file()
}

pub fn enroll(p: &AppPaths) -> Result<()> {
    let _lock = operation_lock(p)?;
    if profile(p).try_exists().map_err(err)? {
        return Err(
            "A face is already enrolled. Choose Forget face before enrolling again.".into(),
        );
    }
    recognize(p, "enroll")?;
    if !enrolled(p) {
        return Err("The camera finished without saving a face profile.".into());
    }
    Ok(())
}

pub fn forget_face(p: &AppPaths) -> Result<()> {
    let _lock = operation_lock(p)?;
    match fs::remove_file(profile(p)) {
        Ok(()) => (),
        Err(e) if e.kind() == io::ErrorKind::NotFound => (),
        Err(e) => return Err(format!("Could not remove the face profile: {e}")),
    }
    keyring(p, "forget", None).map_err(|e| {
        format!("Face profile removed. Use Forget saved password to retry keyring cleanup. {e}")
    })?;
    Ok(())
}

fn binding(p: &AppPaths, dirs: &[PathBuf]) -> Result<String> {
    let mut hash = Sha256::new();
    hash.update(Sha256::digest(
        fs::read(profile(p)).map_err(|_| "Set up your face profile in Settings first.")?,
    ));
    for path in dirs {
        let config = overlay::store(p, path).join("cipher/gocryptfs.conf");
        hash.update(Sha256::digest(fs::read(config).map_err(err)?));
    }
    Ok(format!("{:x}", hash.finalize()))
}

fn directories(p: &AppPaths) -> Result<Vec<PathBuf>> {
    let mut dirs = overlay::registered(p)?;
    if dirs.is_empty() || legacy_count(p)? != 0 {
        return Err("Set up gocryptfs directory encryption first.".into());
    }
    dirs.sort();
    Ok(dirs)
}

fn keyring(p: &AppPaths, action: &str, input: Option<&str>) -> Result<Zeroizing<String>> {
    let mut child = Command::new(crate::tools::path("python3"))
        .args(["-I", "-c", KEYRING, action])
        .arg(&p.vault_dir)
        .stdin(if input.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(err)?;
    let sent = if let Some(value) = input {
        child.stdin.take().unwrap().write_all(value.as_bytes())
    } else {
        Ok(())
    };
    let output = child.wait_with_output().map_err(err)?;
    if !output.status.success() {
        return Err(String::from_utf8_lossy(&output.stderr).trim().to_owned());
    }
    sent.map_err(err)?;
    String::from_utf8(output.stdout)
        .map(Zeroizing::new)
        .map_err(|_| "Invalid keyring entry.".into())
}

pub fn enable(p: &AppPaths, pass: &str) -> Result<()> {
    let _lock = operation_lock(p)?;
    let dirs = directories(p)?;
    if pass.is_empty() || pass.len() > 1023 || pass.bytes().any(|c| matches!(c, 0 | 10 | 13)) {
        return Err("Enter your current directory password.".into());
    }
    let program = gocryptfs_path(p)?;
    for path in &dirs {
        let work = Temp::new(&p.vault_dir)?;
        // Rewrap only a disposable copy. This authenticates even mounted folders.
        overlay::rewrap_copy(p, path, &program, &work.0, pass, pass)?;
    }
    let bound = binding(p, &dirs)?;
    recognize(p, "verify")?;
    if binding(p, &dirs)? != bound {
        return Err("The face profile or directories changed. Retry setup.".into());
    }
    let mut value = Zeroizing::new(bound);
    value.push('\n');
    value.push_str(pass);
    keyring(p, "store", Some(&value))?;
    Ok(())
}

pub fn forget(p: &AppPaths) -> Result<()> {
    let _lock = operation_lock(p)?;
    keyring(p, "forget", None)?;
    Ok(())
}

pub fn unlock(p: &AppPaths, audit: Option<&AuditLogger>) -> Result<VaultOutcome> {
    let _lock = operation_lock(p)?;
    let dirs = directories(p)?;
    let bound = binding(p, &dirs)?;
    recognize(p, "verify")?;
    let value = keyring(p, "read", None)?;
    let (saved, pass) = value
        .split_once('\n')
        .ok_or("Set up face unlock again in Settings.")?;
    if saved != bound || binding(p, &dirs)? != bound {
        return Err("The face profile, directory set or password changed. Set up face unlock again in Settings.".into());
    }
    overlay::unlock(p, pass)?;
    let mut outcome = VaultOutcome {
        decrypted: true,
        ..Default::default()
    };
    audit_best_effort(
        audit,
        &mut outcome,
        "VAULT_UNLOCKED",
        "Vault mounts opened using face unlock",
    );
    Ok(outcome)
}
