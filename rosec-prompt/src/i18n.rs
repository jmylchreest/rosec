use std::collections::HashMap;
use std::sync::LazyLock;

include!(concat!(env!("OUT_DIR"), "/locales.rs"));

static CATALOGS: LazyLock<HashMap<&'static str, HashMap<String, String>>> = LazyLock::new(|| {
    CATALOG_SOURCES
        .iter()
        .map(|(language, source)| {
            (
                *language,
                serde_json::from_str(source).expect("valid prompt locale catalog"),
            )
        })
        .collect()
});

pub(crate) fn locale() -> String {
    let values = ["LC_ALL", "LC_MESSAGES", "LANG"]
        .into_iter()
        .filter_map(|key| std::env::var(key).ok())
        .collect::<Vec<_>>();
    resolve_locale(values.iter().map(String::as_str))
}

fn resolve_locale<'a>(values: impl IntoIterator<Item = &'a str>) -> String {
    values
        .into_iter()
        .find(|value| !value.is_empty())
        .map(language_tag)
        .map(str::to_ascii_lowercase)
        .filter(|language| CATALOGS.contains_key(language.as_str()))
        .unwrap_or_else(|| "en".to_string())
}

pub(crate) fn tr(key: &str) -> String {
    tr_for(&locale(), key)
}

pub(crate) fn tr_for(locale: &str, key: &str) -> String {
    let language = language_tag(locale).to_ascii_lowercase();
    let catalogs = &*CATALOGS;
    catalogs
        .get(language.as_str())
        .or_else(|| catalogs.get("en"))
        .and_then(|catalog| catalog.get(key))
        .or_else(|| catalogs.get("en").and_then(|catalog| catalog.get(key)))
        .cloned()
        .unwrap_or_else(|| key.to_string())
}

fn language_tag(locale: &str) -> &str {
    locale.split(['_', '-', '.', '@']).next().unwrap_or("en")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn catalogs_are_discovered_and_share_the_fallback_keys() {
        let english = CATALOGS.get("en").expect("English fallback catalog");
        for (language, catalog) in CATALOGS.iter() {
            assert_eq!(catalog.len(), english.len(), "catalog {language}");
            assert!(
                english.keys().all(|key| catalog.contains_key(key)),
                "catalog {language} is missing a key"
            );
        }
    }

    #[test]
    fn locale_tags_and_unknown_keys_fall_back_safely() {
        assert_eq!(tr_for("en_US.UTF-8", "action.cancel"), "Cancel");
        assert_eq!(tr_for("unsupported", "action.cancel"), "Cancel");
        assert_eq!(tr_for("unsupported", "missing.key"), "missing.key");
    }

    #[test]
    fn locale_precedence_uses_the_first_nonempty_environment_value() {
        assert_eq!(resolve_locale(["C", "fr_FR.UTF-8"]), "en");
        assert_eq!(resolve_locale(["", "de_DE.UTF-8", "fr_FR.UTF-8"]), "de");
        assert_eq!(resolve_locale(["", "unsupported"]), "en");
    }
}
