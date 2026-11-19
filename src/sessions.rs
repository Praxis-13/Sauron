//! Observe logind's remote user sessions for the current account.
use std::{collections::BTreeSet, process::Command};

fn loginctl(args: &[&str]) -> Result<String, ()> {
    let output = Command::new(beaucold::tools::path("loginctl"))
        .args(args)
        .output()
        .map_err(|_| ())?;
    if !output.status.success() {
        return Err(());
    }
    String::from_utf8(output.stdout).map_err(|_| ())
}

pub fn snapshot() -> Result<BTreeSet<String>, ()> {
    let uid = unsafe { libc::getuid() }.to_string();
    let ids = loginctl(&["show-user", &uid, "--property=Sessions", "--value"])?;
    let mut sessions = BTreeSet::new();
    for id in ids.split_whitespace() {
        let properties = loginctl(&[
            "show-session",
            "-p",
            "User",
            "-p",
            "Remote",
            "-p",
            "Class",
            "-p",
            "State",
            "-p",
            "Id",
            "--",
            id,
        ])?;
        if remote_user(&properties, &uid, id)? {
            sessions.insert(id.to_owned());
        }
    }
    Ok(sessions)
}

fn remote_user(properties: &str, uid: &str, id: &str) -> Result<bool, ()> {
    let get = |key| {
        properties
            .lines()
            .filter_map(|line| line.split_once('='))
            .find(|(name, _)| *name == key)
            .map(|(_, value)| value)
            .ok_or(())
    };
    Ok(get("Id")? == id
        && get("User")? == uid
        && get("Remote")? == "yes"
        && matches!(
            get("Class")?,
            "user" | "user-early" | "user-light" | "user-early-light"
        )
        && matches!(get("State")?, "active" | "online"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn remote_flag_account_and_session_class_are_required() {
        let record = "Id=c1\nUser=1000\nClass=user\nState=online\nRemote=yes\nTTY=pts/4";
        assert_eq!(remote_user(record, "1000", "c1"), Ok(true));
        assert_eq!(remote_user(record, "1001", "c1"), Ok(false));
        for (from, to) in [
            ("Remote=yes", "Remote=no"),
            ("online", "closing"),
            ("Class=user", "Class=greeter"),
        ] {
            assert_eq!(
                remote_user(&record.replace(from, to), "1000", "c1"),
                Ok(false)
            );
        }
    }
}
