//! Construct errors from structural locations and application-owned hints only.
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::ops::Range;
use std::path::Path;

use serde_path_to_error::{Path as FieldPath, Segment};
use toml::{Table, Value};

use crate::config::Config;

const PAM_HINT: &str = "expected an array of native-vault, local, remote, enrolled";

pub(crate) fn syntax_error(file: &Path, text: &str, span: Option<Range<usize>>) -> anyhow::Error {
    let mut msg = format!("invalid TOML in {} (values omitted)", file.display());
    if let Some(prefix) = span.and_then(|s| text.get(..s.start)) {
        let line = prefix.bytes().filter(|b| *b == b'\n').count() + 1;
        let column = prefix
            .rsplit('\n')
            .next()
            .unwrap_or_default()
            .chars()
            .count()
            + 1;
        write!(
            msg,
            "\n   line {line}, column {column}  invalid TOML syntax"
        )
        .unwrap();
    }
    anyhow::Error::msg(msg)
}

fn render(file: &Path, rows: BTreeMap<String, &'static str>) -> anyhow::Error {
    let mut msg = format!(
        "invalid configuration in {} (values omitted)",
        file.display()
    );
    let width = rows.keys().map(String::len).max().unwrap_or_default();
    for (field, hint) in rows {
        write!(msg, "\n   {field:<width$}  {hint}").unwrap();
    }
    anyhow::Error::msg(msg)
}

pub(crate) fn include_error(file: &Path, index: Option<usize>) -> anyhow::Error {
    let row = match index {
        Some(index) => (
            format!("[include][{index}]"),
            "expected a nonempty file path",
        ),
        None => ("[include]".to_owned(), "expected an array of file paths"),
    };
    render(file, BTreeMap::from([row]))
}

pub(crate) fn pam_error(file: &Path) -> anyhow::Error {
    render(
        file,
        BTreeMap::from([("[service].pam_allowed_providers".into(), PAM_HINT)]),
    )
}

fn row(path: &FieldPath, entry_index: Option<usize>) -> (String, &'static str) {
    let mut field = String::new();
    let mut last_key = "";
    let mut index_override = entry_index;
    for segment in path {
        match segment {
            Segment::Map { key } => {
                // Arbitrary option names and enum discriminants can contain secrets.
                // The cache table also rejects arbitrary keys during deserialization.
                if last_key == "options"
                    || (last_key == "cache" && key != "max_age_days")
                    || !key
                        .bytes()
                        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'_')
                {
                    break;
                }
                if field.is_empty() {
                    write!(field, "[{key}]").unwrap();
                } else {
                    write!(field, ".{key}").unwrap();
                }
                last_key = key;
            }
            Segment::Seq { index } => {
                write!(field, "[{}]", index_override.take().unwrap_or(*index)).unwrap();
            }
            Segment::Enum { .. } | Segment::Unknown => break,
        }
    }
    let hint = match last_key {
        "pam_allowed_providers" => PAM_HINT,
        "dedup_strategy" => "valid values: newest, priority",
        "dedup_time_fallback" => "valid values: created, none",
        "wasm_prefer" => "valid values: user, system, newest",
        "wasm_verify" => "valid values: required, disabled, if-present",
        "tls_mode" => "valid values: bundled, system",
        "tls_mode_probe" => "valid values: bundled, system, disabled",
        "ssh_fuse" | "totp_fuse" | "fido2" | "landlock_enabled" | "enabled" | "offline_cache"
        | "on_logout" | "on_session_lock" => "expected true or false",
        "refresh_interval_secs"
        | "idle_timeout_minutes"
        | "max_unlocked_minutes"
        | "max_age_days"
        | "unlock_timeout_secs" => "expected a non-negative integer",
        _ => "invalid value",
    };
    (field, hint)
}

pub(crate) fn typed_error(file: &Path, path: &FieldPath) -> anyhow::Error {
    render(file, BTreeMap::from([row(path, None)]))
}

// Config's root fields and the fields of its singleton sections have defaults.
// Check those independently on the error path. Keep whole provider/collection
// entries together since their required fields must be validated as a unit.
pub(crate) fn document_error(file: &Path, document: Table, first: &FieldPath) -> anyhow::Error {
    let mut rows = BTreeMap::from([row(first, None)]);
    for (key, value) in document {
        let mut check = |value, index| {
            let fragment = Value::Table(Table::from_iter([(key.clone(), value)]));
            if let Err(error) = serde_path_to_error::deserialize::<_, Config>(fragment) {
                let (field, hint) = row(error.path(), index);
                rows.insert(field, hint);
            }
        };
        match (key.as_str(), value) {
            ("service" | "prompt" | "autolock" | "sandbox", Value::Table(fields)) => {
                for field in fields {
                    check(Value::Table(Table::from_iter([field])), None);
                }
            }
            ("provider" | "collection", Value::Array(entries)) => {
                for (index, entry) in entries.into_iter().enumerate() {
                    check(Value::Array(vec![entry]), Some(index));
                }
            }
            (_, value) => check(value, None),
        }
    }
    render(file, rows)
}
