//! The face-unlock password in the desktop keyring (Secret Service over D-Bus),
//! with the same items and behaviour as the earlier Python helper, so saved
//! passwords keep working.
//!
//! Secrets cross D-Bus encrypted (Diffie-Hellman session, AES-128-CBC), the
//! same as Python's `secretstorage`, and never appear on a command line.
use secret_service::{EncryptionType, Error, SecretService};
use std::collections::HashMap;
use zeroize::Zeroizing;

const LABEL: &str = "BeauCold directory password";
const CONTENT_TYPE: &str = "text/plain";
pub const NOT_SET_UP: &str = "Set up face unlock in Settings first.";
pub const LOCKED: &str = "The desktop keyring is locked.";
pub const NO_ANSWER: &str = "The desktop keyring did not respond. Use your directory password.";
/// Long enough to type into a real unlock prompt; a keyring that cannot show
/// its prompt (or has no default keyring) would otherwise wait forever.
const PATIENCE: std::time::Duration = std::time::Duration::from_secs(120);

/// The lookup key keeps its ScreenGuard-era value so saved passwords keep working.
fn attributes(vault: &str) -> HashMap<&str, &str> {
    HashMap::from([
        ("application", "ScreenGuard"),
        ("purpose", "face-unlock"),
        ("vault", vault),
    ])
}

fn unavailable(e: Error) -> String {
    let kind = match e {
        Error::Crypto(_) => "Crypto",
        Error::Zbus(_) | Error::ZbusFdo(_) | Error::Zvariant(_) => "DBus",
        Error::Locked => "Locked",
        Error::NoResult => "NoResult",
        Error::Prompt => "Prompt",
        Error::Unavailable => "Unavailable",
        _ => "Error",
    };
    format!("Desktop keyring unavailable ({kind}). Use your directory password.")
}

enum Action<'a> {
    Store(&'a [u8]),
    Read,
    Forget,
}

async fn act(vault: &str, action: Action<'_>) -> Result<Option<Zeroizing<Vec<u8>>>, String> {
    let service = SecretService::connect(EncryptionType::Dh)
        .await
        .map_err(unavailable)?;
    let collection = match service.get_default_collection().await {
        Ok(c) => c,
        Err(Error::NoResult) => match action {
            Action::Forget => return Ok(None),
            Action::Read => return Err(NOT_SET_UP.into()),
            Action::Store(_) => service
                .create_collection("Default", "default")
                .await
                .map_err(unavailable)?,
        },
        Err(e) => return Err(unavailable(e)),
    };
    if collection.is_locked().await.map_err(unavailable)? {
        collection.unlock().await.map_err(|e| match e {
            Error::Prompt | Error::Locked => LOCKED.to_string(),
            e => unavailable(e),
        })?;
    }
    match action {
        Action::Store(secret) => {
            collection
                .create_item(LABEL, attributes(vault), secret, true, CONTENT_TYPE)
                .await
                .map_err(unavailable)?;
            Ok(None)
        }
        Action::Read => {
            let items = collection
                .search_items(attributes(vault))
                .await
                .map_err(unavailable)?;
            let [item] = items.as_slice() else {
                return Err(NOT_SET_UP.into());
            };
            Ok(Some(Zeroizing::new(
                item.get_secret().await.map_err(unavailable)?,
            )))
        }
        Action::Forget => {
            for item in collection
                .search_items(attributes(vault))
                .await
                .map_err(unavailable)?
            {
                item.delete().await.map_err(unavailable)?;
            }
            Ok(None)
        }
    }
}

/// Run on a private thread with its own small runtime, so callers can be
/// plain threads or tasks inside BeauCold's runtime alike.
fn run(vault: &str, action: Action<'_>) -> Result<Option<Zeroizing<Vec<u8>>>, String> {
    std::thread::scope(|scope| {
        scope
            .spawn(|| {
                tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .map_err(|e| {
                        format!("Desktop keyring unavailable ({e}). Use your directory password.")
                    })?
                    .block_on(async {
                        tokio::time::timeout(PATIENCE, act(vault, action))
                            .await
                            .unwrap_or_else(|_| Err(NO_ANSWER.into()))
                    })
            })
            .join()
            .unwrap_or_else(|_| {
                Err("Desktop keyring unavailable. Use your directory password.".into())
            })
    })
}

/// Save (or replace) the secret for this vault.
pub fn store(vault: &str, secret: &[u8]) -> Result<(), String> {
    run(vault, Action::Store(secret)).map(|_| ())
}

/// The saved secret; exactly one matching item must exist.
pub fn read(vault: &str) -> Result<Zeroizing<Vec<u8>>, String> {
    run(vault, Action::Read)?.ok_or_else(|| NOT_SET_UP.into())
}

/// Delete every saved secret for this vault. Nothing saved is not an error.
pub fn forget(vault: &str) -> Result<(), String> {
    run(vault, Action::Forget).map(|_| ())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uses_the_same_lookup_attributes_as_the_python_helper() {
        let a = attributes("/home/u/.local/share/beaucold/vault");
        assert_eq!(a.len(), 3);
        assert_eq!(a["application"], "ScreenGuard");
        assert_eq!(a["purpose"], "face-unlock");
        assert_eq!(a["vault"], "/home/u/.local/share/beaucold/vault");
    }

    #[test]
    fn errors_read_like_the_python_helper() {
        assert_eq!(
            unavailable(Error::Unavailable),
            "Desktop keyring unavailable (Unavailable). Use your directory password."
        );
    }
}
