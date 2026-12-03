//! Atomic publication of cache revocations for one configuration scope.
use super::*;
use std::collections::BTreeMap;

// Keys are the same scoped account hashes used for vault snapshot filenames.
// Values identify the owner record to inspect, even if the configured ID is reused.
#[derive(Default, Serialize, Deserialize)]
#[serde(transparent)]
pub(super) struct Revocations(BTreeMap<String, String>);

const JOURNAL: &str = ".cache-revocations.json";
const MAX_JOURNAL_BYTES: u64 = 4 * 1024 * 1024;

impl Revocations {
    pub(super) fn load(dir: &Path) -> Result<Self> {
        match crate::bounded_file::read(&dir.join(JOURNAL), MAX_JOURNAL_BYTES) {
            Ok(bytes) => Ok(serde_json::from_slice(&bytes)?),
            Err(error) if error.kind() == ErrorKind::NotFound => Ok(Self::default()),
            Err(error) => Err(error.into()),
        }
    }

    fn save(&self, dir: &Path) -> Result<()> {
        let path = dir.join(JOURNAL);
        if self.0.is_empty() {
            return unlink(&path);
        }
        let staged = stage_record(&path, self)?;
        ensure!(
            staged.as_file().metadata()?.len() <= MAX_JOURNAL_BYTES,
            "cache revocation journal is too large"
        );
        staged.persist(path)?;
        sync_record_directory(dir)
            .context("cache revocations were published; directory sync is pending")
    }

    pub(super) fn contains(&self, owner: &Owner) -> bool {
        !self.0.is_empty() && self.0.contains_key(&hex(&owner.binding))
    }

    /// Both the login slot and the scoped vault snapshot have been cleaned up.
    pub(super) fn acknowledge(&mut self, dir: &Path, owner: &Owner) -> Result<()> {
        if !self.0.is_empty() && self.0.remove(&hex(&owner.binding)).is_some() {
            self.save(dir)?;
        }
        Ok(())
    }

    fn inspect(&mut self, root: &Path, dir: &Path, config: &Config) -> Result<bool> {
        let mut changed = false;
        for entry in config.provider.iter().filter(|entry| !entry.offline_cache) {
            let Some(configured) = crate::login_slot_policy::configured_binding(entry) else {
                continue;
            };
            let record = record_name(&entry.id);
            let path = dir.join(format!("{record}.owner"));
            let owner = read_record::<Owner>(&path)?;
            if owner.is_none()
                && !cache::scoped_store_directory(cache::StoreKind::Vault)?.try_exists()?
                && !LogoutReceipt::path(dir, &record)?.try_exists()?
            {
                continue;
            }

            let binding = scoped_snapshot_binding(root, entry, configured)?;
            let current = owner.filter(|owner| owner.binding == binding);
            let binding = hex(&binding);
            if current
                .as_ref()
                .is_none_or(|owner| owner.offline_cache_disabled)
            {
                let snapshot =
                    cache::store_file_path(&format!("scoped:{binding}"), cache::StoreKind::Vault)?;
                if !snapshot.try_exists()?
                    && (current.is_some() || !has_live_receipt(dir, &record, &binding)?)
                {
                    continue;
                }
            }
            if let std::collections::btree_map::Entry::Vacant(slot) = self.0.entry(binding) {
                slot.insert(entry.id.clone());
                changed = true;
            }
        }
        Ok(changed)
    }

    /// Retired owners leave their scoped snapshots available for later attachment.
    /// Remove only the files named by the accepted policy.
    pub(super) fn clean_retired(dir: &Path) -> Result<()> {
        let mut journal = Self::load(dir)?;
        let previous_len = journal.0.len();
        let mut failure = None;
        journal.0.retain(
            |binding, id| match clean_retired_snapshot(dir, binding, id) {
                Ok(removed) => !removed,
                Err(error) => {
                    failure = Some(error);
                    true
                }
            },
        );
        if previous_len != journal.0.len() {
            journal.save(dir)?;
        }
        failure.map_or(Ok(()), Err)
    }
}

pub(super) fn scoped_snapshot_binding(
    root: &Path,
    entry: &ProviderEntry,
    configured: [u8; 32],
) -> Result<[u8; 32]> {
    Enrollment::scope(
        root,
        crate::login_slot_policy::snapshot_binding(entry, configured)?,
    )
}

fn clean_retired_snapshot(dir: &Path, binding: &str, id: &str) -> Result<bool> {
    let record = record_name(id);
    let path = dir.join(format!("{record}.owner"));
    if read_record::<Owner>(&path)?.is_some_and(|owner| hex(&owner.binding) == binding) {
        return Ok(false);
    }
    cache::delete_cache_file(&format!("scoped:{binding}"))?;
    // A missing owner can return after an enrollment storage outage.
    ensure!(
        !has_live_receipt(dir, &record, binding)?,
        "cache revocation is waiting for the enrollment owner"
    );
    Ok(true)
}

fn has_live_receipt(dir: &Path, record: &str, binding: &str) -> Result<bool> {
    let receipt = read_record::<LogoutRecord>(&LogoutReceipt::path(dir, record)?)?;
    Ok(receipt.is_some_and(|r| r.owner.is_some() && r.binding.is_some_and(|b| hex(&b) == binding)))
}

/// Validate the whole batch before a single atomic replacement makes it visible.
pub fn record_cache_revocations(root: &Path, config: &Config) -> Result<()> {
    if !config.provider.iter().any(|entry| {
        !entry.offline_cache && crate::login_slot_policy::configured_binding(entry).is_some()
    }) {
        return Ok(());
    }
    let dir = directory(root)?;
    let _guard = match File::open(dir.join(".lock")) {
        Ok(file) => {
            file.lock()?;
            file
        }
        Err(error) if error.kind() == ErrorKind::NotFound => {
            // Attach takes this lock before validating its config or creating an owner.
            // An unused provider should not require a writable data directory.
            if !Revocations::default().inspect(root, &dir, config)?
                && !dir.join(".lock").try_exists()?
            {
                return Ok(());
            }
            lock(&dir)?
        }
        Err(error) => return Err(error.into()),
    };
    let current = rosec_core::config_load::load(root)?.config;
    ensure!(
        serde_json::to_value(&current)? == serde_json::to_value(config)?,
        "configuration changed during revocation"
    );
    let mut journal = Revocations::load(&dir)?;
    if journal.inspect(root, &dir, config)? {
        journal.save(&dir)?;
    } else if !journal.0.is_empty() {
        // Retry durability if an earlier rename succeeded but directory sync failed.
        sync_record_directory(&dir)
            .context("cache revocations were published; directory sync is pending")?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config_at(path: &Path, text: &str) -> Config {
        fs::write(path, text).unwrap();
        rosec_core::config_load::load(path).unwrap().config
    }

    fn open(path: &Path, entry: &ProviderEntry) -> Enrollment {
        Enrollment::attach(
            path,
            &entry.id,
            crate::login_slot_policy::configured_binding(entry).unwrap(),
            entry,
        )
        .unwrap()
    }

    fn dummy_snapshot(owner: &Enrollment) -> PathBuf {
        let path = cache::store_file_path(&owner.cache_id, cache::StoreKind::Vault).unwrap();
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, b"fixture").unwrap();
        path
    }

    #[test]
    fn cache_policy_targets_the_configured_account() {
        cache::tests::with_tmp_home(|| {
            let tmp = tempfile::tempdir().unwrap();
            let path = tmp.path().join("config.toml");
            let account = |who: &str, extra: &str| {
                format!(
                    "[[provider]]\nid='work'\nkind='bitwarden-pm'\n{extra}\n[provider.options]\nemail='{who}'\n"
                )
            };
            let a = config_at(&path, &account("a", ""));
            // The daemon supplies a device ID even when the config omits it.
            let data = cache::data_directory().unwrap();
            fs::create_dir_all(&data).unwrap();
            fs::write(data.join("device_id"), "managed-device\n").unwrap();
            let runtime = config_at(
                &tmp.path().join("runtime.toml"),
                &format!("{}device_id='managed-device'\n", account("a", "")),
            );
            let binding =
                crate::login_slot_policy::configured_binding(&runtime.provider[0]).unwrap();
            let owner = Enrollment::attach(&path, "work", binding, &a.provider[0]).unwrap();
            let a_file = dummy_snapshot(&owner);
            let mut b = config_at(&path, &account("b", ""));
            reconcile(&path, &mut b).unwrap();
            let b_file = dummy_snapshot(&open(&path, &b.provider[0]));
            assert!(a_file.is_file());
            let mut a = config_at(&path, &account("a", "enabled=false\noffline_cache=false"));
            record_cache_revocations(&path, &a).unwrap();
            let saved = a_file.with_extension("saved");
            fs::rename(&a_file, &saved).unwrap();
            fs::create_dir(&a_file).unwrap();
            assert!(reconcile(&path, &mut a).is_err());
            assert!(b_file.is_file());

            fs::remove_dir(&a_file).unwrap();
            fs::rename(saved, &a_file).unwrap();
            let mut restored = config_at(&path, &account("b", ""));
            reconcile(&path, &mut restored).unwrap();
            assert!(!a_file.exists());
            assert!(b_file.is_file());
        });
    }

    #[test]
    fn rejected_batch_preserves_all_enrollments() {
        cache::tests::with_tmp_home(|| {
            use std::os::unix::fs::symlink;
            let tmp = tempfile::tempdir().unwrap();
            let path = tmp.path().join("config.toml");
            let config = |enabled| {
                ["one", "two"]
                    .into_iter()
                    .map(|id| {
                        format!(
                            "[[provider]]\nid='{id}'\nkind='protonpass'\noffline_cache={enabled}\n"
                        )
                    })
                    .collect::<String>()
            };
            let old = config_at(&path, &config(true));
            let first = open(&path, &old.provider[0]);
            let snapshot = dummy_snapshot(&first);
            open(&path, &old.provider[1]);
            let new = config_at(&path, &config(false));
            let second_owner = first.directory.join("two.owner");
            let saved = second_owner.with_extension("saved");
            fs::rename(&second_owner, &saved).unwrap();
            // Inject a filesystem lookup error for the second owner only.
            symlink("two.owner", &second_owner).unwrap();
            assert!(record_cache_revocations(&path, &new).is_err());
            assert!(first.current_guard().is_ok());
            fs::remove_file(&second_owner).unwrap();
            fs::rename(saved, second_owner).unwrap();
            let mut restored = config_at(&path, &config(true));
            reconcile(&path, &mut restored).unwrap();
            assert!(snapshot.exists());

            let mut accepted = config_at(&path, &config(false));
            record_cache_revocations(&path, &accepted).unwrap();
            assert!(first.current_guard().is_err());
            reconcile(&path, &mut accepted).unwrap();
            assert!(!snapshot.exists());
        });
    }

    #[test]
    fn a_live_logout_receipt_keeps_a_missing_owner_fenced() {
        cache::tests::with_tmp_home(|| {
            let tmp = tempfile::tempdir().unwrap();
            let path = tmp.path().join("config.toml");
            let entry = "[[provider]]\nid='work'\nkind='protonpass'\n";
            let enabled = config_at(&path, entry);
            let owner = open(&path, &enabled.provider[0]);
            let (revision, epoch) = owner.authorization().unwrap();
            owner
                .activate(revision, epoch, [1; 32], [2; 32], || Ok(()))
                .unwrap();
            let owner_path = owner.directory.join("work.owner");
            let saved = owner_path.with_extension("saved");
            fs::rename(&owner_path, &saved).unwrap();
            let mut disabled = config_at(&path, &format!("{entry}offline_cache=false\n"));
            record_cache_revocations(&path, &disabled).unwrap();
            assert!(reconcile(&path, &mut disabled).is_err());
            fs::rename(saved, owner_path).unwrap();
            assert!(owner.current_guard().is_err());
            let recovered = config_at(&path, entry);
            assert!(
                open(&path, &recovered.provider[0])
                    .require_active([2; 32])
                    .is_err()
            );
        });
    }

    #[test]
    fn unused_disabled_provider_needs_no_enrollment_directory() {
        cache::tests::with_tmp_home(|| {
            use std::os::unix::fs::PermissionsExt;
            let root = cache::data_directory().unwrap();
            fs::create_dir_all(&root).unwrap();
            let tmp = tempfile::tempdir().unwrap();
            let path = tmp.path().join("config.toml");
            let config = config_at(
                &path,
                "[[provider]]\nid='unused'\nkind='protonpass'\nenabled=false\noffline_cache=false\n",
            );
            assert!(!root.join("enrollments").exists());
            let perms = fs::metadata(&root).unwrap().permissions();
            fs::set_permissions(&root, fs::Permissions::from_mode(0o500)).unwrap();
            let result = record_cache_revocations(&path, &config);
            fs::set_permissions(&root, perms).unwrap();
            result.unwrap();
            assert!(!root.join("enrollments").exists());
        });
    }

    #[test]
    fn replacement_owner_waits_for_deferred_snapshot_cleanup() {
        cache::tests::with_tmp_home(|| {
            let tmp = tempfile::tempdir().unwrap();
            let path = tmp.path().join("config.toml");
            let entry = "[[provider]]\nid='work'\nkind='bitwarden-pm'\n[provider.options]\nemail='me'\ndevice_id='device'\n";
            let enabled = config_at(&path, entry);
            let owner = open(&path, &enabled.provider[0]);
            let snapshot = dummy_snapshot(&owner);
            fs::remove_file(&snapshot).unwrap();
            fs::create_dir(&snapshot).unwrap();
            let mut disabled = config_at(
                &path,
                &entry.replace(
                    "[provider.options]",
                    "enabled=false\noffline_cache=false\n[provider.options]",
                ),
            );
            record_cache_revocations(&path, &disabled).unwrap();
            reconcile(&path, &mut disabled).unwrap();
            assert!(owner.require_cache_enabled().is_err());
            fs::rename(
                owner.directory.join("work.owner"),
                owner.directory.join("work.saved"),
            )
            .unwrap();
            let enabled = config_at(&path, entry);
            record_cache_revocations(&path, &enabled).unwrap();
            let reopened = open(&path, &enabled.provider[0]);
            assert_eq!(owner.cache_id, reopened.cache_id);
            assert!(snapshot.is_dir());
            assert!(reopened.require_cache_enabled().is_err());
            fs::remove_dir(&snapshot).unwrap();
            fs::write(&snapshot, b"old snapshot").unwrap();
            let ready = open(&path, &enabled.provider[0]);
            ready.require_cache_enabled().unwrap();
            assert!(!snapshot.exists());
        });
    }

    #[test]
    fn unused_bitwarden_skips_unrelated_device_file() {
        cache::tests::with_tmp_home(|| {
            let tmp = tempfile::tempdir().unwrap();
            let path = tmp.path().join("config.toml");
            let data = cache::data_directory().unwrap();
            fs::create_dir_all(&data).unwrap();
            fs::write(data.join("device_id"), [255]).unwrap();
            let disabled = config_at(
                &path,
                "[[provider]]\nid='unused'\nkind='bitwarden-pm'\nenabled=false\noffline_cache=false\n",
            );
            assert!(!data.join("enrollments").exists());
            assert!(!data.join("scoped").exists());
            assert!(!data.join("logout").exists());
            record_cache_revocations(&path, &disabled).unwrap();
            assert!(!data.join("enrollments").exists());
        });
    }

    #[test]
    fn cache_policy_uses_current_device_when_toml_is_unchanged() {
        cache::tests::with_tmp_home(|| {
            let tmp = tempfile::tempdir().unwrap();
            let path = tmp.path().join("config.toml");
            let entry =
                "[[provider]]\nid='work'\nkind='bitwarden-pm'\n[provider.options]\nemail='me'\n";
            let enabled = config_at(&path, entry);
            let data = cache::data_directory().unwrap();
            fs::create_dir_all(&data).unwrap();
            let attach_device = |id: &str| {
                fs::write(data.join("device_id"), id).unwrap();
                let e = &enabled.provider[0];
                let configured = crate::login_slot_policy::configured_binding(e).unwrap();
                let binding = crate::login_slot_policy::snapshot_binding(e, configured).unwrap();
                Enrollment::attach(&path, &e.id, binding, e).unwrap()
            };
            let first = dummy_snapshot(&attach_device("device-a"));
            let second = dummy_snapshot(&attach_device("device-b"));
            assert!(first.is_file());
            let mut disabled = config_at(
                &path,
                &entry.replace(
                    "[provider.options]",
                    "enabled=false\noffline_cache=false\n[provider.options]",
                ),
            );
            fs::write(data.join("device_id"), [255]).unwrap();
            assert!(record_cache_revocations(&path, &disabled).is_err());
            assert!(first.is_file() && second.is_file());

            fs::write(data.join("device_id"), "device-a").unwrap();
            record_cache_revocations(&path, &disabled).unwrap();
            reconcile(&path, &mut disabled).unwrap();
            assert!(!first.exists());
            assert!(second.is_file());
        });
    }
}
