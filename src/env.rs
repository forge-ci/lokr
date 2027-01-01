//! Typed, request-scoped environment access for lokr (forge-ci/lokr#14).
//!
//! Every process-environment read and child-process environment write routes
//! through this module using closed enums rather than raw strings. Tests inject
//! a [`Snapshot`] instead of mutating process-global environment state.

use crate::NormalizedPath;
use std::collections::BTreeMap;
use std::ffi::{OsStr, OsString};
use std::process::Command;

/// Ownership classification of an environment key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyScope {
    /// Owned by lokr itself (`LOKR_*`).
    Owned,
    /// Provided by the host operating system or display stack.
    External,
}

/// Closed enum of every environment variable lokr reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum EnvKey {
    /// `LOKR_TEST_MODE`: disables interactive prompts in tests and headless runs.
    LokrTestMode,
    /// `LOKR_HOME`: overrides lokr state directory in tests/verification.
    LokrHome,
    /// `LOKR_SCAN_KEYRING`: explicit `"1"` opt-in for interactive keyring scan.
    LokrScanKeyring,
    /// `LOKR_WRITE_PREVIEW_DIR`: optional directory for L1 snapshot PNG previews.
    LokrWritePreviewDir,
    /// `HOME`: Unix home directory.
    Home,
    /// `USERPROFILE`: Windows home directory.
    UserProfile,
    /// `DISPLAY`: X11 display socket.
    Display,
    /// `WAYLAND_DISPLAY`: Wayland compositor socket.
    WaylandDisplay,
    /// `WAYLAND_SOCKET`: Inherited Wayland fd number.
    WaylandSocket,
}

impl EnvKey {
    pub const ALL: &'static [Self] = &[
        Self::LokrTestMode,
        Self::LokrHome,
        Self::LokrScanKeyring,
        Self::LokrWritePreviewDir,
        Self::Home,
        Self::UserProfile,
        Self::Display,
        Self::WaylandDisplay,
        Self::WaylandSocket,
    ];

    pub const fn name(self) -> &'static str {
        match self {
            Self::LokrTestMode => "LOKR_TEST_MODE",
            Self::LokrHome => "LOKR_HOME",
            Self::LokrScanKeyring => "LOKR_SCAN_KEYRING",
            Self::LokrWritePreviewDir => "LOKR_WRITE_PREVIEW_DIR",
            Self::Home => "HOME",
            Self::UserProfile => "USERPROFILE",
            Self::Display => "DISPLAY",
            Self::WaylandDisplay => "WAYLAND_DISPLAY",
            Self::WaylandSocket => "WAYLAND_SOCKET",
        }
    }

    pub const fn scope(self) -> KeyScope {
        match self {
            Self::LokrTestMode
            | Self::LokrHome
            | Self::LokrScanKeyring
            | Self::LokrWritePreviewDir => KeyScope::Owned,
            Self::Home
            | Self::UserProfile
            | Self::Display
            | Self::WaylandDisplay
            | Self::WaylandSocket => KeyScope::External,
        }
    }
}

/// Closed allowlist of environment keys lokr may set or remove on child processes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ChildKey {
    LokrTestMode,
    LokrHome,
    LokrRequestPid,
    LokrPrivatePath,
    Display,
    WaylandDisplay,
    WaylandSocket,
    LibglAlwaysSoftware,
}

impl ChildKey {
    pub const ALL: &'static [Self] = &[
        Self::LokrTestMode,
        Self::LokrHome,
        Self::LokrRequestPid,
        Self::LokrPrivatePath,
        Self::Display,
        Self::WaylandDisplay,
        Self::WaylandSocket,
        Self::LibglAlwaysSoftware,
    ];

    pub const fn name(self) -> &'static str {
        match self {
            Self::LokrTestMode => "LOKR_TEST_MODE",
            Self::LokrHome => "LOKR_HOME",
            Self::LokrRequestPid => "LOKR_REQUEST_PID",
            Self::LokrPrivatePath => "LOKR_PRIVATE_PATH",
            Self::Display => "DISPLAY",
            Self::WaylandDisplay => "WAYLAND_DISPLAY",
            Self::WaylandSocket => "WAYLAND_SOCKET",
            Self::LibglAlwaysSoftware => "LIBGL_ALWAYS_SOFTWARE",
        }
    }
}

/// Immutable, typed environment snapshot captured from the OS or injected in tests.
#[derive(Debug, Clone, Default)]
pub struct Snapshot {
    known: BTreeMap<EnvKey, OsString>,
    all_pairs: Vec<(OsString, OsString)>,
}

impl Snapshot {
    /// Capture the current process environment once.
    pub fn capture() -> Self {
        Self::from_pairs(std::env::vars_os())
    }

    /// Construct a snapshot from injected `(key, value)` pairs without touching
    /// global process state.
    pub fn from_pairs<K, V>(pairs: impl IntoIterator<Item = (K, V)>) -> Self
    where
        K: Into<OsString>,
        V: Into<OsString>,
    {
        Self::from_pairs_for(pairs, cfg!(windows))
    }

    /// Construct a snapshot using explicit platform case-sensitivity rules.
    pub fn from_pairs_for<K, V>(pairs: impl IntoIterator<Item = (K, V)>, windows: bool) -> Self
    where
        K: Into<OsString>,
        V: Into<OsString>,
    {
        let mut known = BTreeMap::new();
        let mut all_pairs = Vec::new();
        for (raw_key, raw_val) in pairs {
            let k: OsString = raw_key.into();
            let v: OsString = raw_val.into();
            if let Some(name) = k.to_str() {
                if let Some(&key) = EnvKey::ALL.iter().find(|candidate| {
                    name == candidate.name()
                        || (windows && name.eq_ignore_ascii_case(candidate.name()))
                }) {
                    known.insert(key, v.clone());
                }
            }
            all_pairs.push((k, v));
        }
        Self { known, all_pairs }
    }

    /// Raw native value for a known typed key.
    pub fn get_os(&self, key: EnvKey) -> Option<&OsStr> {
        self.known.get(&key).map(OsString::as_os_str)
    }

    /// All `(key, value)` pairs captured in this snapshot (used by secret-name scanning).
    pub fn raw_pairs(&self) -> &[(OsString, OsString)] {
        &self.all_pairs
    }

    /// True when `LOKR_TEST_MODE` is present (even if empty, matching legacy semantics).
    pub fn test_mode(&self) -> bool {
        self.get_os(EnvKey::LokrTestMode).is_some()
    }

    /// Explicit `"1"` opt-in for interactive keyring scanning (`LOKR_SCAN_KEYRING=1`).
    /// Unset, empty, or any other value returns `false` (fail-closed).
    pub fn scan_keyring(&self) -> bool {
        self.get_os(EnvKey::LokrScanKeyring) == Some(OsStr::new("1"))
    }

    /// Resolve the lokr state home override (`LOKR_HOME`) or user home (`HOME` / `USERPROFILE`).
    pub fn lokr_home(&self) -> Option<NormalizedPath> {
        self.non_empty_path(EnvKey::LokrHome)
            .or_else(|| self.user_home())
    }

    /// Resolve the user home directory (`HOME`, falling back to `USERPROFILE`).
    pub fn user_home(&self) -> Option<NormalizedPath> {
        self.non_empty_path(EnvKey::Home)
            .or_else(|| self.non_empty_path(EnvKey::UserProfile))
    }

    /// Whether a Linux graphical display (`DISPLAY` or `WAYLAND_DISPLAY`) is present.
    pub fn has_linux_display(&self) -> bool {
        self.get_os(EnvKey::Display).is_some() || self.get_os(EnvKey::WaylandDisplay).is_some()
    }

    pub fn display(&self) -> Option<&OsStr> {
        self.get_os(EnvKey::Display)
    }

    pub fn wayland_display(&self) -> Option<&OsStr> {
        self.get_os(EnvKey::WaylandDisplay)
    }

    pub fn preview_dir(&self) -> Option<NormalizedPath> {
        self.non_empty_path(EnvKey::LokrWritePreviewDir)
    }

    fn non_empty_path(&self, key: EnvKey) -> Option<NormalizedPath> {
        let value = self.get_os(key)?;
        if value.is_empty() {
            return None;
        }
        Some(NormalizedPath::new(value))
    }
}

/// Single controlled place for the Linux XWayland fallback retry (F5):
/// `winit` inspects `WAYLAND_DISPLAY` directly from the process environment,
/// so falling back to X11 after a failed Wayland open clears only that key.
pub fn clear_wayland_for_x11_retry() {
    std::env::remove_var(EnvKey::WaylandDisplay.name());
}

/// Allowlisted child-process environment overrides.
#[derive(Debug, Default, Clone)]
pub struct ChildEnv {
    set: BTreeMap<ChildKey, OsString>,
    remove: Vec<ChildKey>,
}

impl ChildEnv {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn set(mut self, key: ChildKey, value: impl Into<OsString>) -> Self {
        self.remove.retain(|k| *k != key);
        self.set.insert(key, value.into());
        self
    }

    pub fn remove(mut self, key: ChildKey) -> Self {
        self.set.remove(&key);
        if !self.remove.contains(&key) {
            self.remove.push(key);
        }
        self
    }

    /// Apply only the allowlisted mutations to a child `Command`.
    pub fn apply(&self, command: &mut Command) {
        for &key in &self.remove {
            command.env_remove(key.name());
        }
        for (&key, value) in &self.set {
            command.env(key.name(), value);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn snapshot_handles_unset_empty_and_invalid_values() {
        let empty = Snapshot::from_pairs(Vec::<(&str, &str)>::new());
        assert!(!empty.test_mode());
        assert!(!empty.scan_keyring());
        assert!(empty.user_home().is_none());
        assert!(!empty.has_linux_display());
        assert!(empty.preview_dir().is_none());

        let blank_and_invalid = Snapshot::from_pairs([
            ("LOKR_TEST_MODE", ""),
            ("LOKR_SCAN_KEYRING", "true"),
            ("HOME", ""),
            ("USERPROFILE", "/fallback/home"),
            ("LOKR_WRITE_PREVIEW_DIR", ""),
        ]);
        // Legacy semantics: LOKR_TEST_MODE presence disables interaction even if empty.
        assert!(blank_and_invalid.test_mode());
        // Fail-closed: only exact "1" enables keyring scanning.
        assert!(!blank_and_invalid.scan_keyring());
        // Empty HOME falls back cleanly to USERPROFILE.
        assert_eq!(
            blank_and_invalid.user_home(),
            Some(NormalizedPath::new("/fallback/home"))
        );
        assert!(blank_and_invalid.preview_dir().is_none());

        let enabled = Snapshot::from_pairs([
            ("LOKR_SCAN_KEYRING", "1"),
            ("LOKR_HOME", "/custom/lokr"),
            ("HOME", "/ignored/home"),
            ("WAYLAND_DISPLAY", "wayland-0"),
            ("DISPLAY", ":0"),
        ]);
        assert!(enabled.scan_keyring());
        assert_eq!(
            enabled.lokr_home(),
            Some(NormalizedPath::new("/custom/lokr"))
        );
        assert_eq!(
            enabled.user_home(),
            Some(NormalizedPath::new("/ignored/home"))
        );
        assert!(enabled.has_linux_display());
    }

    #[test]
    fn snapshot_respects_windows_case_insensitivity() {
        let pairs = [
            ("userprofile", "C:\\Users\\Alice"),
            ("lokr_scan_keyring", "1"),
        ];
        let win = Snapshot::from_pairs_for(pairs, true);
        assert_eq!(
            win.user_home(),
            Some(NormalizedPath::new("C:\\Users\\Alice"))
        );
        assert!(win.scan_keyring());

        let unix = Snapshot::from_pairs_for(pairs, false);
        assert!(unix.user_home().is_none());
        assert!(!unix.scan_keyring());
    }

    #[test]
    fn child_env_set_and_remove_are_mutually_exclusive() {
        let env = ChildEnv::new()
            .set(ChildKey::WaylandDisplay, "wayland-0")
            .remove(ChildKey::WaylandDisplay)
            .set(ChildKey::LokrTestMode, "1");
        assert!(!env.set.contains_key(&ChildKey::WaylandDisplay));
        assert!(env.remove.contains(&ChildKey::WaylandDisplay));
        assert_eq!(
            env.set.get(&ChildKey::LokrTestMode),
            Some(&OsString::from("1"))
        );
    }

    #[test]
    fn docs_env_json_covers_all_rust_env_and_child_keys() {
        #[derive(serde::Deserialize)]
        struct EnvDoc {
            keys: Vec<EnvDocKey>,
        }
        #[derive(serde::Deserialize)]
        struct EnvDocKey {
            name: String,
            owner: String,
        }

        let doc: EnvDoc =
            serde_json::from_str(include_str!("../docs/env.json")).expect("valid docs/env.json");
        let by_name: BTreeMap<&str, &str> = doc
            .keys
            .iter()
            .map(|entry| (entry.name.as_str(), entry.owner.as_str()))
            .collect();

        for &key in EnvKey::ALL {
            let owner = by_name
                .get(key.name())
                .unwrap_or_else(|| panic!("EnvKey::{} missing from docs/env.json", key.name()));
            let expected_owner = match key.scope() {
                KeyScope::Owned => "owned",
                KeyScope::External => "foreign",
            };
            assert_eq!(
                *owner,
                expected_owner,
                "owner mismatch in docs/env.json for {}",
                key.name()
            );
        }

        for &key in ChildKey::ALL {
            assert!(
                by_name.contains_key(key.name()),
                "ChildKey::{} missing from docs/env.json",
                key.name()
            );
        }
    }
}
