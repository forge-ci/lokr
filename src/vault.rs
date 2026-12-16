//! Native OS credential vault adapter (Keychain, Secret Service, Windows Credential Manager).
//!
//! Runs keyring operations on a bounded worker thread so callers on small stacks
//! or async executors do not block or overflow while talking to the OS store.

use zeroize::Zeroizing;

/// Outcome error when the OS credential store cannot be reached.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VaultError {
    Unavailable,
}

impl std::fmt::Display for VaultError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("native credential vault unavailable")
    }
}

impl std::error::Error for VaultError {}

/// Read a stored secret from the OS keyring, or `Ok(None)` when absent.
pub fn get(service: &str, account: &str) -> Result<Option<Zeroizing<String>>, VaultError> {
    with_entry(service, account, |entry| match entry.get_password() {
        Ok(secret) => Ok(Some(Zeroizing::new(secret))),
        Err(keyring::Error::NoEntry) => Ok(None),
        Err(_) => Err(VaultError::Unavailable),
    })
}

/// Store a secret in the OS keyring.
pub fn set(service: &str, account: &str, secret: &str) -> Result<(), VaultError> {
    let secret = Zeroizing::new(secret.to_owned());
    with_entry(service, account, move |entry| {
        entry
            .set_password(&secret)
            .map_err(|_| VaultError::Unavailable)
    })
}

/// Remove a stored secret from the OS keyring (idempotent when already absent).
pub fn delete(service: &str, account: &str) -> Result<(), VaultError> {
    with_entry(service, account, |entry| match entry.delete_credential() {
        Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
        Err(_) => Err(VaultError::Unavailable),
    })
}

fn with_entry<T: Send + 'static>(
    service: &str,
    account: &str,
    operation: impl FnOnce(keyring::Entry) -> Result<T, VaultError> + Send + 'static,
) -> Result<T, VaultError> {
    let service = service.to_owned();
    let account = account.to_owned();
    let worker = std::thread::Builder::new()
        .name("lokr-vault".to_string())
        .stack_size(4 * 1024 * 1024)
        .spawn(move || {
            let entry =
                keyring::Entry::new(&service, &account).map_err(|_| VaultError::Unavailable)?;
            operation(entry)
        })
        .map_err(|_| VaultError::Unavailable)?;
    worker.join().unwrap_or(Err(VaultError::Unavailable))
}
