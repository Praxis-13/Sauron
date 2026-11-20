// Face matching gates this app's use of the desktop keyring. Other processes
// with access to the user's unlocked keyring are outside that boundary.
//
// Everything runs in-process in Rust: IR camera capture, YuNet detection,
// SFace fingerprints (crate::face) and the Secret Service keyring.
use super::*;
use crate::face::{keyring, models, npy, session, valid_profile};

/// What the camera does during setup and unlock. The app always uses
/// [`CAMERA`]; tests substitute their own to exercise the vault logic.
pub struct Eyes {
    /// Look at the person and return a new, normalised profile.
    pub enroll: fn(&AppPaths) -> Result<Vec<f32>>,
    /// Look at the person and succeed only for the given profile.
    pub verify: fn(&AppPaths, &[f32]) -> Result<()>,
}

/// The infrared camera.
pub const CAMERA: Eyes = Eyes {
    enroll: camera_enroll,
    verify: camera_verify,
};

fn models_dir(p: &AppPaths) -> PathBuf {
    p.face_dir.join("models")
}

fn camera_enroll(p: &AppPaths) -> Result<Vec<f32>> {
    session::enroll(&models::load(&models_dir(p))?)
}

fn camera_verify(p: &AppPaths, reference: &[f32]) -> Result<()> {
    session::verify(&models::load(&models_dir(p))?, reference)
}

/// Whether the infrared camera is there and switched on.
pub fn camera_on() -> bool {
    session::camera_present()
}

/// What to tell someone whose camera is switched off.
pub const CAMERA_OFF: &str = session::CAMERA_OFF;

/// Whether the running face check is waiting for a hidden camera.
pub fn camera_hidden() -> bool {
    session::camera_hidden()
}

/// What to tell someone whose camera is hidden.
pub const CAMERA_HIDDEN: &str = session::CAMERA_HIDDEN;

/// Bytes of the face models downloaded so far, and in all.
pub fn download_progress(p: &AppPaths) -> (u64, u64) {
    models::progress(&models_dir(p))
}

/// Download and check the face models now, so later steps start at once.
pub fn prepare_models(p: &AppPaths) -> Result<()> {
    models::load(&models_dir(p)).map(|_| ())
}

/// Megabytes of face models still to download (0 when ready).
pub fn download_mb(p: &AppPaths) -> u64 {
    models::missing_mb(&models_dir(p))
}

fn profile(p: &AppPaths) -> PathBuf {
    p.face_dir.join("face.npy")
}

pub fn enrolled(p: &AppPaths) -> bool {
    profile(p).is_file()
}

/// The saved profile, checked the way the Python version checked it.
fn reference(p: &AppPaths) -> Result<Vec<f32>> {
    let v = npy::read_profile(&profile(p))?;
    if !valid_profile(&v) {
        return Err("Invalid face profile. Run forget and enroll again.".into());
    }
    Ok(v)
}

/// Write a new profile without ever replacing an existing one: a private
/// temporary file is hard-linked into place.
fn save_profile(p: &AppPaths, vector: &[f32]) -> Result<()> {
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&p.face_dir)
        .map_err(err)?;
    let temporary = p.face_dir.join(format!(".face-{}.npy", unique()));
    let written = private_file(&temporary).and_then(|mut f| {
        f.write_all(&npy::encode_vector(vector))
            .and_then(|_| f.sync_all())
            .map_err(err)
    });
    let linked = written.and_then(|_| {
        fs::hard_link(&temporary, profile(p)).map_err(|e| {
            if e.kind() == io::ErrorKind::AlreadyExists {
                "A profile already exists. Run forget before enrolling again.".to_string()
            } else {
                err(e)
            }
        })
    });
    let _ = fs::remove_file(&temporary);
    linked
}

pub fn enroll(p: &AppPaths) -> Result<()> {
    enroll_with(p, &CAMERA)
}

pub fn enroll_with(p: &AppPaths, eyes: &Eyes) -> Result<()> {
    let _lock = operation_lock(p)?;
    if profile(p).try_exists().map_err(err)? {
        return Err(
            "A face is already enrolled. Choose Forget face before enrolling again.".into(),
        );
    }
    let template = (eyes.enroll)(p)?;
    save_profile(p, &template)
}

pub fn forget_face(p: &AppPaths) -> Result<()> {
    let _lock = operation_lock(p)?;
    match fs::remove_file(profile(p)) {
        Ok(()) => (),
        Err(e) if e.kind() == io::ErrorKind::NotFound => (),
        Err(e) => return Err(format!("Could not remove the face profile: {e}")),
    }
    keyring_forget(p).map_err(|e| {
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

/// Keyring items are looked up by the vault folder, as before.
fn vault_key(p: &AppPaths) -> Result<&str> {
    p.vault_dir
        .to_str()
        .ok_or_else(|| "The vault folder name is not valid text.".to_string())
}

fn keyring_read(p: &AppPaths) -> Result<Zeroizing<String>> {
    let mut bytes = keyring::read(vault_key(p)?)?;
    String::from_utf8(std::mem::take(&mut *bytes))
        .map(Zeroizing::new)
        .map_err(|e| {
            Zeroizing::new(e.into_bytes());
            "Invalid keyring entry.".to_string()
        })
}

fn keyring_forget(p: &AppPaths) -> Result<()> {
    keyring::forget(vault_key(p)?)
}

pub fn enable(p: &AppPaths, pass: &str) -> Result<()> {
    enable_with(p, pass, &CAMERA)
}

pub fn enable_with(p: &AppPaths, pass: &str, eyes: &Eyes) -> Result<()> {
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
    (eyes.verify)(p, &reference(p)?)?;
    if binding(p, &dirs)? != bound {
        return Err("The face profile or directories changed. Retry setup.".into());
    }
    let mut value = Zeroizing::new(bound);
    value.push('\n');
    value.push_str(pass);
    keyring::store(vault_key(p)?, value.as_bytes())
}

pub fn forget(p: &AppPaths) -> Result<()> {
    let _lock = operation_lock(p)?;
    keyring_forget(p)
}

pub fn unlock(p: &AppPaths, audit: Option<&AuditLogger>) -> Result<VaultOutcome> {
    unlock_with(p, audit, &CAMERA)
}

pub fn unlock_with(p: &AppPaths, audit: Option<&AuditLogger>, eyes: &Eyes) -> Result<VaultOutcome> {
    let _lock = operation_lock(p)?;
    let dirs = directories(p)?;
    let bound = binding(p, &dirs)?;
    (eyes.verify)(p, &reference(p)?)?;
    let value = keyring_read(p)?;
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

#[cfg(test)]
mod tests {
    use super::*;

    fn paths(label: &str) -> AppPaths {
        let home = std::env::temp_dir().join(format!("bc-face-{label}-{}", unique()));
        fs::create_dir_all(&home).unwrap();
        AppPaths::from_home(home)
    }

    #[test]
    fn profiles_are_saved_privately_as_numpy_and_never_replaced() {
        let p = paths("save");
        let mut v = vec![0f32; 128];
        v[3] = 1.;
        save_profile(&p, &v).unwrap();
        assert!(enrolled(&p));
        assert_eq!(reference(&p).unwrap(), v);
        assert_eq!(fs::metadata(profile(&p)).unwrap().mode() & 0o777, 0o600);
        assert_eq!(fs::metadata(&p.face_dir).unwrap().mode() & 0o777, 0o700);
        let e = save_profile(&p, &v).unwrap_err();
        assert!(e.contains("already exists"), "{e}");
        let leftovers = fs::read_dir(&p.face_dir).unwrap().count();
        assert_eq!(leftovers, 1, "no temporary files left behind");
        fs::remove_dir_all(&p.home_dir).unwrap();
    }

    #[test]
    fn invalid_profiles_are_refused() {
        let p = paths("invalid");
        fs::create_dir_all(&p.face_dir).unwrap();
        fs::write(profile(&p), npy::encode_vector(&[0.5; 128])).unwrap();
        let e = reference(&p).unwrap_err();
        assert!(e.contains("Invalid face profile"), "{e}");
        fs::remove_dir_all(&p.home_dir).unwrap();
    }

    #[test]
    fn enrolling_uses_the_eyes_and_refuses_a_second_face() {
        fn fixed(_: &AppPaths) -> Result<Vec<f32>> {
            let mut v = vec![0f32; 128];
            v[0] = 1.;
            Ok(v)
        }
        fn never(_: &AppPaths, _: &[f32]) -> Result<()> {
            Err("unused".into())
        }
        let eyes = Eyes {
            enroll: fixed,
            verify: never,
        };
        let p = paths("enroll");
        enroll_with(&p, &eyes).unwrap();
        assert_eq!(reference(&p).unwrap()[0], 1.);
        assert!(enroll_with(&p, &eyes)
            .unwrap_err()
            .contains("already enrolled"));
        fs::remove_dir_all(&p.home_dir).unwrap();
    }
}
