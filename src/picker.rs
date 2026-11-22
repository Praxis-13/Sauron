//! The desktop's own folder chooser, for picking a folder to protect.
//!
//! GNOME's chooser comes from `zenity`; KDE's from `kdialog`. Both are run from
//! the fixed system directories only (see `beaucold::tools`).
use std::{path::Path, process::Stdio};

/// Ask the person to choose a folder, starting in `start`. `Ok(None)` when
/// they cancel.
pub fn choose_folder(start: &Path) -> Result<Option<String>, String> {
    let zenity = beaucold::tools::path("zenity");
    let kdialog = beaucold::tools::path("kdialog");
    let mut start = start.as_os_str().to_owned();
    start.push("/");
    let mut command = if zenity.is_file() {
        let mut c = beaucold::tools::hardened(zenity);
        c.args([
            "--file-selection",
            "--directory",
            "--title=Choose a folder to protect",
        ])
        .arg({
            let mut a = std::ffi::OsString::from("--filename=");
            a.push(&start);
            a
        });
        c
    } else if kdialog.is_file() {
        let mut c = beaucold::tools::hardened(kdialog);
        c.arg("--getexistingdirectory")
            .arg(&start)
            .arg("--title")
            .arg("Choose a folder to protect");
        c
    } else {
        return Err(
            "No folder chooser is installed (zenity for GNOME, kdialog for KDE). Type the folder's path instead."
                .into(),
        );
    };
    let output = command
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .map_err(|e| format!("Could not open the folder chooser: {e}"))?;
    parse(output.status.code(), &output.stdout)
}

/// Read the chooser's answer: exit status 0 with the path on stdout, or 1
/// when cancelled.
fn parse(status: Option<i32>, stdout: &[u8]) -> Result<Option<String>, String> {
    match status {
        Some(0) => {
            let path = String::from_utf8(stdout.to_vec())
                .map_err(|_| "The chosen folder's name isn't valid text.".to_string())?;
            let path = path.strip_suffix('\n').unwrap_or(&path);
            if path.is_empty() || path.contains('\n') {
                return Err("The folder chooser returned an unexpected answer.".into());
            }
            Ok(Some(path.to_owned()))
        }
        Some(1) => Ok(None),
        _ => Err("The folder chooser closed unexpectedly. Type the folder's path instead.".into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_the_chosen_folder_or_a_cancel() {
        assert_eq!(
            parse(Some(0), b"/home/me/Private Files\n"),
            Ok(Some("/home/me/Private Files".into()))
        );
        assert_eq!(parse(Some(1), b""), Ok(None));
        assert!(parse(Some(0), b"\n").is_err());
        assert!(parse(Some(0), b"/a\n/b\n").is_err());
        assert!(parse(Some(5), b"").is_err());
        assert!(parse(None, b"").is_err());
    }
}
