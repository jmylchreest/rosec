use super::*;
use crate::private_bus::PrivateBus;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Notify;

const FIRST: &str = "/first_1234567890abcdef";
const MISSING: &str = "/missing";
const SECOND: &str = "/second_0123456789abcdef";
const LOCKED: &str = "/locked_1234567890abcdef";
const LOCKED_ONLY: &str = "/other_fedcba0987654321";

struct Service;

#[zbus::interface(name = "org.freedesktop.Secret.Service")]
impl Service {
    fn search_items(
        &self,
        _attrs: HashMap<String, String>,
    ) -> (Vec<OwnedObjectPath>, Vec<OwnedObjectPath>) {
        let path = |s| OwnedObjectPath::try_from(s).unwrap();
        (
            vec![path(FIRST), path(MISSING), path(SECOND)],
            vec![path(LOCKED), path(LOCKED_ONLY)],
        )
    }
}

struct Item {
    label: &'static str,
    user: &'static str,
    gate: Arc<Notify>,
}

#[zbus::interface(name = "org.freedesktop.Secret.Item")]
impl Item {
    #[zbus(property)]
    async fn label(&self) -> String {
        // The first property read depends on a later one. Serial reads would
        // hang, and emitting results as they finish would reorder the rows.
        match self.label {
            "First" => self.gate.notified().await,
            "Second" => self.gate.notify_one(),
            _ => {}
        }
        self.label.to_owned()
    }

    #[zbus(property)]
    fn attributes(&self) -> HashMap<String, String> {
        HashMap::from([("username".into(), self.user.into())])
    }
}

async fn fixture(bus: &PrivateBus) -> (Connection, Connection) {
    let gate = Arc::new(Notify::new());
    let mut builder = zbus::connection::Builder::address(bus.address.as_str())
        .name("org.freedesktop.secrets")
        .serve_at("/org/freedesktop/secrets", Service);
    for (path, label, user) in [
        (FIRST, "First", "alice"),
        (SECOND, "Second", "alice"),
        (LOCKED, "First locked", "alex"),
        (LOCKED_ONLY, "First other", "bob"),
    ] {
        builder = builder.serve_at(
            path,
            Item {
                label,
                user,
                gate: Arc::clone(&gate),
            },
        );
    }
    let service = builder.build().await.unwrap();
    let client = zbus::connection::Builder::address(bus.address.as_str())
        .build()
        .await
        .unwrap();
    (service, client)
}

#[tokio::test]
async fn concurrent_reads_preserve_order_and_display_unreadable_paths() {
    let bus = PrivateBus::new();
    let (_service, client) = fixture(&bus).await;
    let (unlocked, locked) = search_exact(&client, &HashMap::new(), true).await.unwrap();
    let rows = tokio::time::timeout(
        Duration::from_secs(10),
        listed_items(&client, unlocked, locked),
    )
    .await
    .expect("item metadata reads did not overlap");
    let labels: Vec<_> = rows.iter().map(|r| (r.label.as_str(), r.locked)).collect();
    assert_eq!(
        labels,
        [
            ("First", false),
            (MISSING, false),
            ("Second", false),
            ("First locked", true),
            ("First other", true)
        ]
    );
    assert_eq!(rows[0].attrs["username"], "alice");
    assert_eq!(rows[1].path, MISSING);
    assert!(rows[1].attrs.is_empty());
}

#[tokio::test]
async fn listings_drain_multiple_windows_and_keep_locked_failures() {
    let bus = PrivateBus::new();
    let (_service, client) = fixture(&bus).await;
    let n = MAX_METADATA_READS * 2 + 1;
    let rows = listed_items(
        &client,
        vec![SECOND.to_owned(); n],
        vec![MISSING.to_owned(), LOCKED.to_owned()],
    )
    .await;
    assert_eq!(rows.len(), n + 2);
    assert!(
        rows[..n]
            .iter()
            .all(|row| row.label == "Second" && !row.locked)
    );
    assert!(rows[n].locked && rows[n].attrs.is_empty());
    assert_eq!(rows[n].label, MISSING);
    assert_eq!(rows[n + 1].label, "First locked");
}

#[tokio::test]
async fn fallback_globs_filter_both_groups_and_skip_failed_reads() {
    let bus = PrivateBus::new();
    let (_service, client) = fixture(&bus).await;
    for (query, unlocked, locked) in [
        (
            HashMap::from([("name".into(), "*".into())]),
            vec![FIRST, SECOND],
            vec![LOCKED, LOCKED_ONLY],
        ),
        (
            HashMap::from([
                ("name".into(), "F*".into()),
                ("username".into(), "al*".into()),
                ("absent".into(), "*".into()),
            ]),
            vec![FIRST],
            vec![LOCKED],
        ),
    ] {
        let (u, l) = tokio::time::timeout(
            Duration::from_secs(10),
            search_with_glob_fallback(&client, &query, false, true),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(u, unlocked);
        assert_eq!(l, locked);
    }
}

#[tokio::test]
async fn short_ids_prefer_unlocked_matches_then_locked_and_report_missing() {
    let bus = PrivateBus::new();
    let (_service, client) = fixture(&bus).await;
    assert_eq!(
        resolve_item_path(&client, "1234567890abcdef")
            .await
            .unwrap(),
        (FIRST.to_owned(), false)
    );
    assert_eq!(
        resolve_item_path(&client, "fedcba0987654321")
            .await
            .unwrap(),
        (LOCKED_ONLY.to_owned(), true)
    );
    assert_eq!(
        resolve_item_path(&client, "ffffffffffffffff")
            .await
            .unwrap_err()
            .to_string(),
        "no item found with ID ffffffffffffffff"
    );
}
