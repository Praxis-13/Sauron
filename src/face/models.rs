//! The YuNet and SFace models: downloaded once from OpenCV's model zoo at a
//! fixed commit, and accepted only if they match the SHA-256 built into
//! BeauCold. The hashes are part of the signed release, so a changed or
//! tampered download is refused just like a tampered update.
use super::session::Models;
use sha2::{Digest, Sha256};
use std::{
    fs::{self, OpenOptions},
    io::Write,
    os::unix::fs::{DirBuilderExt, OpenOptionsExt},
    path::Path,
    process::{Command, Stdio},
};

const ZOO: &str = "https://media.githubusercontent.com/media/opencv/opencv_zoo/48b10fa505aeb51fbd127fc60a5c660040e823b7/models";

pub struct Spec {
    pub file: &'static str,
    url_path: &'static str,
    sha256: &'static str,
    pub size: u64,
}

pub const DETECTOR: Spec = Spec {
    file: "face_detection_yunet_2023mar.onnx",
    url_path: "face_detection_yunet/face_detection_yunet_2023mar.onnx",
    sha256: "8f2383e4dd3cfbb4553ea8718107fc0423210dc964f9f4280604804ed2552fa4",
    size: 232_589,
};

pub const RECOGNIZER: Spec = Spec {
    file: "face_recognition_sface_2021dec.onnx",
    url_path: "face_recognition_sface/face_recognition_sface_2021dec.onnx",
    sha256: "0ba9fbfa01b5270c96627c4ef784da859931e02f04419c829e83484087c34e79",
    size: 38_696_353,
};

/// Megabytes still to download (0 when both models are in place).
pub fn missing_mb(dir: &Path) -> u64 {
    [DETECTOR, RECOGNIZER]
        .iter()
        .filter(|s| fs::metadata(dir.join(s.file)).map_or(true, |m| m.len() != s.size))
        .map(|s| s.size.div_ceil(1 << 20))
        .sum()
}

fn verified(spec: &Spec, bytes: &[u8]) -> bool {
    bytes.len() as u64 == spec.size && format!("{:x}", Sha256::digest(bytes)) == spec.sha256
}

/// Read a model, downloading it if it is missing or does not match.
fn obtain(dir: &Path, spec: &Spec) -> Result<Vec<u8>, String> {
    let path = dir.join(spec.file);
    if let Ok(bytes) = fs::read(&path) {
        if verified(spec, &bytes) {
            return Ok(bytes);
        }
    }
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)
        .map_err(|e| format!("Cannot create {}: {e}", dir.display()))?;
    let temporary = dir.join(format!(".download-{}-{}", spec.file, std::process::id()));
    let _ = fs::remove_file(&temporary);
    let file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&temporary)
        .map_err(|e| e.to_string())?;
    let result = Command::new(crate::tools::path("curl"))
        .args([
            "--disable",
            "--fail",
            "--silent",
            "--show-error",
            "--location",
            "--proto",
            "=https",
            "--proto-redir",
            "=https",
            "--connect-timeout",
            "15",
            "--max-time",
            "600",
            "--max-filesize",
        ])
        .arg(spec.size.to_string())
        .arg(format!("{ZOO}/{}", spec.url_path))
        .stdin(Stdio::null())
        .stdout(file)
        .output();
    let fail = |message: String| {
        let _ = fs::remove_file(&temporary);
        Err(message)
    };
    match result {
        Err(e) => return fail(format!("Downloading the face models needs curl: {e}")),
        Ok(out) if !out.status.success() => {
            return fail(format!(
                "Could not download the face models: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            ))
        }
        Ok(_) => (),
    }
    let bytes = fs::read(&temporary).map_err(|e| e.to_string())?;
    if !verified(spec, &bytes) {
        return fail(
            "The downloaded face model did not match its checksum and was discarded.".into(),
        );
    }
    fs::OpenOptions::new()
        .write(true)
        .open(&temporary)
        .and_then(|mut f| f.flush().and_then(|_| f.sync_all()))
        .map_err(|e| e.to_string())?;
    fs::rename(&temporary, &path).map_err(|e| e.to_string())?;
    Ok(bytes)
}

/// Both models, verified, from `dir` (usually `<face folder>/models`).
pub fn load(dir: &Path) -> Result<Models, String> {
    Ok(Models {
        detector: obtain(dir, &DETECTOR)?,
        recognizer: obtain(dir, &RECOGNIZER)?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_model_must_match_both_size_and_hash() {
        let spec = Spec {
            file: "x",
            url_path: "x",
            sha256: "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824",
            size: 5,
        };
        assert!(verified(&spec, b"hello"));
        assert!(!verified(&spec, b"hellO"));
        assert!(!verified(&spec, b"hello!"));
    }

    #[test]
    fn a_correct_local_copy_is_used_without_downloading() {
        let dir = std::env::temp_dir().join(format!("bc-models-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let spec = Spec {
            file: "m.onnx",
            url_path: "unreachable",
            sha256: "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824",
            size: 5,
        };
        fs::write(dir.join("m.onnx"), b"hello").unwrap();
        assert_eq!(obtain(&dir, &spec).unwrap(), b"hello");
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn reports_what_is_left_to_download() {
        let dir = std::env::temp_dir().join(format!("bc-models-mb-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        assert_eq!(missing_mb(&dir), 1 + 37);
        fs::remove_dir_all(&dir).unwrap();
    }
}
