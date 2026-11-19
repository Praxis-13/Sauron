//! Locate the system programs BeauCold runs.
//!
//! Only fixed, administrator-owned directories are searched. The user's PATH is
//! never used, so a program planted in a writable directory cannot receive
//! passwords or vault data.
use std::path::{Path, PathBuf};

const SYSTEM_DIRS: &[&str] = &[
    "/usr/bin",
    "/bin",
    "/usr/sbin",
    "/sbin",
    "/run/current-system/sw/bin",
];

/// The first system copy of `name`, or `/usr/bin/<name>` so errors name a real location.
pub fn path(name: &str) -> PathBuf {
    find_in(SYSTEM_DIRS, name).unwrap_or_else(|| Path::new("/usr/bin").join(name))
}

/// The first of several alternative programs that is installed.
pub fn first(names: &[&str]) -> PathBuf {
    names
        .iter()
        .find_map(|name| find_in(SYSTEM_DIRS, name))
        .unwrap_or_else(|| path(names[0]))
}

fn find_in(dirs: &[&str], name: &str) -> Option<PathBuf> {
    dirs.iter()
        .map(|dir| Path::new(dir).join(name))
        .find(|candidate| candidate.is_file())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_system_programs_and_falls_back_to_usr_bin() {
        assert!(path("sh").is_file());
        assert_eq!(
            path("beaucold-no-such-tool"),
            PathBuf::from("/usr/bin/beaucold-no-such-tool")
        );
        assert!(first(&["beaucold-no-such-tool", "sh"]).ends_with("sh"));
    }
}
