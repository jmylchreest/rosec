//! Command definitions shared by the executable and its generated reference.
pub mod cli;
pub mod cli_compat;

/// Display order and symbols in the provider list's CAPS column.
pub const CAPABILITY_CODES: &[(&str, char)] = &[
    ("Sync", 'S'),
    ("Write", 'W'),
    ("Ssh", 's'),
    ("KeyWrapping", 'K'),
    ("PasswordChange", 'P'),
    ("OfflineCache", 'C'),
    ("Notifications", 'N'),
    ("Fido2", 'F'),
];
