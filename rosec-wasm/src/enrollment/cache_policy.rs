//! Atomic publication of cache revocations for one configuration scope.
use super::*;
use std::collections::{BTreeMap, BTreeSet, btree_map::Entry};

// Keys are the scoped account hashes used for vault snapshots. Login wrappers
// use a separate per-owner nonce that can disappear when an owner is replaced.
#[derive(Default, Serialize, Deserialize)]
#[serde(transparent)]
pub(super) struct Revocations(BTreeMap<String, Revocation>);

#[derive(Serialize, Deserialize)]
struct Revocation {
    id: String,
    slot_owners: BTreeSet<[u8; 16]>,
}

impl Revocation {
    fn delete_slots(&self) -> Result<()> {
        for nonce in &self.slot_owners {
            login_slot::delete(&format!("scoped:{}", hex(nonce)))?;
        }
        Ok(())
    }
}

const JOURNAL: &str = ".cache-revocations.json";
const MAX_JOURNAL_BYTES: u64 = 4 * 1024 * 1024;

impl Revocations {
    pub(super) fn load(dir: &Path) -> Result<Self> {
        match crate::bounded_file::read(&dir.join(JOURNAL), MAX_JOURNAL_BYTES) {
            Ok(bytes) => {
                #[derive(Deserialize)]
                #[serde(untagged)]
                enum Journal {
                    Current(Revocations),
                    Legacy(BTreeMap<String, String>),
                }

                Ok(match serde_json::from_slice(&bytes)? {
                    Journal::Current(journal) => journal,
                    Journal::Legacy(accounts) => Self(
                        accounts
                            .into_iter()
                            .map(|(binding, id)| {
                                (
                                    binding,
                                    Revocation {
                                        id,
                                        slot_owners: BTreeSet::new(),
                                    },
                                )
                            })
                            .collect(),
                    ),
                })
            }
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

    pub(super) fn contains(&self, binding: &[u8; 32]) -> bool {
        !self.0.is_empty() && self.0.contains_key(&hex(binding))
    }

    fn include(&mut self, binding: String, id: &str, owner: Option<u128>) -> bool {
        match self.0.entry(binding) {
            Entry::Vacant(slot) => {
                slot.insert(Revocation {
                    id: id.to_owned(),
                    slot_owners: owner.map(u128::to_be_bytes).into_iter().collect(),
                });
                true
            }
            Entry::Occupied(mut slot) => {
                owner.is_some_and(|nonce| slot.get_mut().slot_owners.insert(nonce.to_be_bytes()))
            }
        }
    }

    pub(super) fn record(
        &mut self,
        dir: &Path,
        binding: &[u8; 32],
        id: &str,
        owner: Option<u128>,
    ) -> Result<()> {
        if self.include(hex(binding), id, owner) {
            self.save(dir)
        } else {
            sync_record_directory(dir)
        }
    }

    /// Finish cleanup for previous owners before acknowledging the account.
    pub(super) fn acknowledge(&mut self, dir: &Path, owner: &Owner) -> Result<()> {
        if !self.0.is_empty()
            && let Entry::Occupied(slot) = self.0.entry(hex(&owner.binding))
        {
            slot.get().delete_slots()?;
            slot.remove();
            self.save(dir)?;
        }
        Ok(())
    }

    fn inspect<'a>(
        &mut self,
        root: &Path,
        dir: &Path,
        entries: &[&ProviderEntry],
        policy_for: &impl Fn(&str) -> Option<&'a PluginPolicy>,
    ) -> Result<bool> {
        let mut changed = false;
        let mut snapshots_present = None;
        for &entry in entries {
            let policy = policy_for(&entry.kind);
            let record = record_name(&entry.id);
            let path = dir.join(format!("{record}.owner"));
            let owner = read_record::<Owner>(&path)?;
            let receipt = if owner.is_none() {
                live_receipt(dir, &record)?
            } else {
                None
            };
            if owner.is_none()
                && (policy.is_none()
                    || (entry.kind == "bitwarden-pm" && !entry.options.contains_key("device_id")))
                && receipt.is_none()
            {
                let present = match snapshots_present {
                    Some(present) => present,
                    None => *snapshots_present.insert(cache::has_scoped_vault_snapshots()?),
                };
                if !present {
                    continue;
                }
            }

            let binding = scoped_snapshot_binding(root, entry, policy)?;
            let current = owner.as_ref().filter(|owner| owner.binding == binding);
            let receipt_owner = if owner.is_some() && current.is_none() {
                live_receipt(dir, &record)?
            } else {
                receipt
            }
            .filter(|receipt| receipt.binding == Some(binding))
            .and_then(|receipt| receipt.owner);
            let binding = hex(&binding);
            if current.is_none_or(|owner| owner.offline_cache_disabled)
                && receipt_owner.is_none()
                && !cache::store_file_path(&format!("scoped:{binding}"), cache::StoreKind::Vault)?
                    .try_exists()?
            {
                continue;
            }
            let nonce = current.map(|owner| owner.nonce).or(receipt_owner);
            changed |= self.include(binding, &entry.id, nonce);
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
            |binding, target| match clean_retired_snapshot(dir, binding, target) {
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

/// A missing owner's receipt may be the last copy of its slot nonce, especially
/// for journals written before slot owners were recorded. Preserve it before
/// replacing or retiring the receipt.
pub(super) fn preserve_orphan_revocation(
    dir: &Path,
    record: &str,
    id: &str,
    disabling: Option<[u8; 32]>,
) -> Result<()> {
    let marker = dir.join(format!("{record}.revoke"));
    let legacy = marker.try_exists()?;
    let mut batch = Revocations::load(dir)?;
    if !legacy && disabling.is_none() && batch.0.is_empty() {
        return Ok(());
    }
    let receipt = read_record::<LogoutRecord>(&LogoutReceipt::path(dir, record)?)?;
    if let Some((binding, nonce)) = receipt.and_then(|r| Some((r.binding?, r.owner))) {
        if legacy || disabling == Some(binding) || batch.contains(&binding) {
            batch.record(dir, &binding, id, nonce)?;
        }
    } else if legacy {
        anyhow::bail!("cannot identify the owner of the pending cache revocation");
    }
    if legacy {
        unlink(&marker)?;
    }
    Ok(())
}

pub(super) fn scoped_snapshot_binding(
    root: &Path,
    entry: &ProviderEntry,
    policy: Option<&PluginPolicy>,
) -> Result<[u8; 32]> {
    let policy = policy.with_context(|| {
        format!(
            "plugin policy for '{}' is unavailable during cache revocation",
            entry.kind
        )
    })?;
    Enrollment::scope(
        root,
        crate::login_slot_policy::snapshot_binding(entry, policy)?,
    )
}

fn clean_retired_snapshot(dir: &Path, binding: &str, target: &Revocation) -> Result<bool> {
    let record = record_name(&target.id);
    let path = dir.join(format!("{record}.owner"));
    if read_record::<Owner>(&path)?.is_some_and(|owner| hex(&owner.binding) == binding) {
        return Ok(false);
    }
    cache::delete_cache_file(&format!("scoped:{binding}"))?;
    target.delete_slots()?;
    // A missing owner can return after an enrollment storage outage.
    ensure!(
        !has_live_receipt(dir, &record, binding)?,
        "cache revocation is waiting for the enrollment owner"
    );
    Ok(true)
}

fn has_live_receipt(dir: &Path, record: &str, binding: &str) -> Result<bool> {
    Ok(live_receipt(dir, record)?.is_some_and(|r| r.binding.is_some_and(|b| hex(&b) == binding)))
}

fn live_receipt(dir: &Path, record: &str) -> Result<Option<LogoutRecord>> {
    Ok(
        read_record::<LogoutRecord>(&LogoutReceipt::path(dir, record)?)?
            .filter(|r| r.owner.is_some()),
    )
}

/// Validate the whole batch before a single atomic replacement makes it visible.
pub fn record_cache_revocations(root: &Path, config: &Config) -> Result<()> {
    let registry = enrollment_registry(config);
    record_cache_revocations_with_policies(root, config, &|kind| {
        registry.get(kind).map(|p| &p.policy)
    })
}

/// Publish revocations using the policies selected for this configuration.
pub fn record_cache_revocations_with_policies<'a>(
    root: &Path,
    config: &Config,
    policy_for: &impl Fn(&str) -> Option<&'a PluginPolicy>,
) -> Result<()> {
    record_selected(root, config, policy_for, |_| true)
}

pub(super) fn record_selected<'a>(
    root: &Path,
    config: &Config,
    policy_for: &impl Fn(&str) -> Option<&'a PluginPolicy>,
    include: impl Fn(&ProviderEntry) -> bool,
) -> Result<()> {
    let entries: Vec<_> = config
        .provider
        .iter()
        .filter(|entry| {
            !entry.offline_cache_enabled()
                && crate::login_slot_policy::configured_binding(entry).is_some()
                && include(entry)
        })
        .collect();
    if entries.is_empty() {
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
            if !Revocations::default().inspect(root, &dir, &entries, policy_for)?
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
    if journal.inspect(root, &dir, &entries, policy_for)? {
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
    use crate::enrollment::tests::{fixture_policy, reconcile, record_cache_revocations};

    fn prepare_daemon_cache_policy<'a>(
        path: &Path,
        config: &Config,
        policy: &impl Fn(&str) -> Option<&'a PluginPolicy>,
        startup: bool,
    ) -> Result<std::collections::HashSet<String>> {
        let blocked = std::collections::HashSet::new();
        super::prepare_daemon_cache_policy(
            path,
            config,
            policy,
            (!startup).then_some((config, &blocked)),
        )
    }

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
    fn removing_sm_cache_opt_in_revokes_the_snapshot_before_reenable() {
        cache::tests::with_tmp_home(|| {
            let tmp = tempfile::tempdir().unwrap();
            let path = tmp.path().join("config.toml");
            let entry =
                "[[provider]]\nid='sm'\nkind='bitwarden-sm'\noptions.organization_id='org'\n";
            let opted_in = format!("{entry}offline_cache=true\n");
            let enabled = config_at(&path, &opted_in);
            let owner = open(&path, &enabled.provider[0]);
            let snapshot = dummy_snapshot(&owner);

            let default_policy = config_at(&path, entry);
            record_cache_revocations(&path, &default_policy).unwrap();
            assert!(owner.current_guard().is_err());
            let mut reenabled = config_at(&path, &opted_in);
            reconcile(&path, &mut reenabled).unwrap();
            assert!(!snapshot.exists());
            open(&path, &reenabled.provider[0])
                .require_cache_enabled()
                .unwrap();
        });
    }

    #[test]
    fn startup_outage_fences_sm_until_the_original_snapshot_is_revoked() {
        cache::tests::with_tmp_home(|| {
            let tmp = tempfile::tempdir().unwrap();
            let path = tmp.path().join("config.toml");
            let text = |enabled| {
                format!(
                    "[[provider]]\nid='native'\nkind='local'\npath='native.vault'\n[[provider]]\nid='team'\nkind='bitwarden-sm'\noffline_cache={enabled}\n[provider.options]\norganization_id='org'\n"
                )
            };
            let active = config_at(&path, &text(true));
            let owner = open(&path, &active.provider[1]);
            let snapshot = dummy_snapshot(&owner);
            let slot = cache::store_file_path(&owner.storage_id, cache::StoreKind::Vault)
                .unwrap()
                .with_extension("login-slots");
            fs::create_dir_all(slot.parent().unwrap()).unwrap();
            fs::write(&slot, b"original wrapper").unwrap();
            let base = owner.directory.parent().unwrap();
            let backup = base.with_extension("unavailable");
            fs::rename(base, &backup).unwrap();
            fs::write(base, b"enrollment outage").unwrap();
            let disabled = config_at(&path, &text(false));
            let prepare = |config: &Config, startup| {
                prepare_daemon_cache_policy(&path, config, &fixture_policy, startup).unwrap()
            };
            assert_eq!(prepare(&disabled, true), ["team".to_owned()].into());
            let mut enabled = config_at(&path, &text(true));
            assert_eq!(prepare(&enabled, true), ["team".to_owned()].into());
            fs::remove_file(base).unwrap();
            fs::rename(backup, base).unwrap();
            assert!(owner.current_guard().is_err());
            assert!(prepare(&enabled, false).is_empty());
            reconcile(&path, &mut enabled).unwrap();
            assert!(!snapshot.exists());
            assert!(!slot.exists());
            assert!(prepare(&enabled, true).is_empty());
        });
    }

    #[test]
    fn absent_policy_keeps_only_its_provider_pending_across_restart() {
        cache::tests::with_tmp_home(|| {
            let tmp = tempfile::tempdir().unwrap();
            let path = tmp.path().join("config.toml");
            let text = |enabled| {
                format!(
                    "[[provider]]\nid='work'\nkind='protonpass'\n[[provider]]\nid='team'\nkind='bitwarden-sm'\noffline_cache={enabled}\n[provider.options]\norganization_id='org'\n"
                )
            };
            let active = config_at(&path, &text(true));
            let original = open(&path, &active.provider[0]);
            let snapshot = dummy_snapshot(&original);
            let disabled = config_at(&path, &text(false));
            let incomplete = |kind: &str| {
                if kind == "bitwarden-sm" {
                    None
                } else {
                    fixture_policy(kind)
                }
            };
            let blocked = ["team".to_owned()].into();
            assert_eq!(
                prepare_daemon_cache_policy(&path, &disabled, &incomplete, true).unwrap(),
                blocked
            );
            // The failed retry keeps the startup restriction and the running provider.
            assert_eq!(
                super::prepare_daemon_cache_policy(
                    &path,
                    &disabled,
                    &incomplete,
                    Some((&disabled, &blocked))
                )
                .unwrap(),
                blocked
            );
            let changed = config_at(
                &path,
                &text(false).replace("organization_id='org'", "organization_id='other'"),
            );
            assert!(
                super::prepare_daemon_cache_policy(
                    &path,
                    &changed,
                    &incomplete,
                    Some((&disabled, &blocked))
                )
                .is_err()
            );
            let extra = config_at(
                &path,
                &format!(
                    "{}[[provider]]\nid='new'\nkind='bitwarden-sm'\noptions.organization_id='new'\n",
                    text(false)
                ),
            );
            assert!(
                super::prepare_daemon_cache_policy(
                    &path,
                    &extra,
                    &incomplete,
                    Some((&disabled, &blocked))
                )
                .is_err()
            );
            original.current_guard().unwrap();
            let enabled = config_at(&path, &text(true));
            assert_eq!(
                prepare_daemon_cache_policy(&path, &enabled, &fixture_policy, true).unwrap(),
                blocked
            );
            let disabled = config_at(&path, &text(false));
            assert!(
                prepare_daemon_cache_policy(&path, &disabled, &fixture_policy, false)
                    .unwrap()
                    .is_empty()
            );
            original.current_guard().unwrap();
            assert!(snapshot.is_file());

            // The unknown account journal retains its acknowledgment. A new failed batch
            // must not use it to publish the proposed disable for the running provider.
            let proposed = config_at(
                &path,
                &format!(
                    "{}[[provider]]\nid='other'\nkind='bitwarden-sm'\noptions.organization_id='new'\n",
                    text(true).replace(
                        "kind='protonpass'",
                        "kind='protonpass'\noffline_cache=false"
                    )
                ),
            );
            assert!(prepare_daemon_cache_policy(&path, &proposed, &incomplete, false).is_err());
            original.current_guard().unwrap();
            assert!(snapshot.is_file());
        });
    }

    #[test]
    fn unresolved_disable_does_not_clear_another_devices_fence() {
        cache::tests::with_tmp_home(|| {
            let tmp = tempfile::tempdir().unwrap();
            let path = tmp.path().join("config.toml");
            let text = |enabled| {
                format!(
                    "[[provider]]\nid='work'\nkind='bitwarden-pm'\noffline_cache={enabled}\noptions.email='me'\n"
                )
            };
            let device = cache::data_directory().unwrap().join("device_id");
            fs::create_dir_all(device.parent().unwrap()).unwrap();
            let enabled = config_at(&path, &text(true));
            fs::write(&device, "device-a").unwrap();
            let e = &enabled.provider[0];
            let binding =
                crate::login_slot_policy::snapshot_binding(e, fixture_policy(&e.kind).unwrap())
                    .unwrap();
            let owner = Enrollment::attach(&path, &e.id, binding, e).unwrap();
            let original = dummy_snapshot(&owner);
            fs::remove_file(&device).unwrap();
            let disabled = config_at(&path, &text(false));
            assert!(
                prepare_daemon_cache_policy(&path, &disabled, &fixture_policy, true)
                    .unwrap()
                    .contains("work")
            );
            fs::write(&device, "device-b").unwrap();
            assert!(
                prepare_daemon_cache_policy(&path, &disabled, &fixture_policy, false)
                    .unwrap()
                    .is_empty()
            );
            assert!(original.exists());
            fs::write(&device, "device-a").unwrap();
            let enabled = config_at(&path, &text(true));
            assert!(
                prepare_daemon_cache_policy(&path, &enabled, &fixture_policy, true)
                    .unwrap()
                    .contains("work")
            );
            // Spelling out the former managed device leaves the physical account unchanged.
            let explicit = config_at(
                &path,
                &format!("{}options.device_id='device-a'\n", text(true)),
            );
            assert!(
                prepare_daemon_cache_policy(&path, &explicit, &fixture_policy, true)
                    .unwrap()
                    .contains("work")
            );
            assert!(owner.current_guard().is_err());
            let mut disabled = config_at(&path, &text(false));
            assert!(
                prepare_daemon_cache_policy(&path, &disabled, &fixture_policy, false)
                    .unwrap()
                    .is_empty()
            );
            reconcile(&path, &mut disabled).unwrap();
            assert!(!original.exists());
        });
    }

    #[test]
    fn native_only_startup_is_independent_of_both_unavailable_journals() {
        cache::tests::with_tmp_home(|| {
            let tmp = tempfile::tempdir().unwrap();
            let path = tmp.path().join("config.toml");
            let data = cache::data_directory().unwrap();
            fs::create_dir_all(&data).unwrap();
            for name in ["enrollments", "pending-cache-policy"] {
                fs::write(data.join(name), b"unavailable").unwrap();
            }
            let native = "[[provider]]\nid='native'\nkind='local'\npath='native.vault'\n";
            let config = config_at(&path, native);
            assert!(
                prepare_daemon_cache_policy(&path, &config, &fixture_policy, true)
                    .unwrap()
                    .is_empty()
            );
            let config = config_at(
                &path,
                &format!(
                    "{native}[[provider]]\nid='team'\nkind='bitwarden-sm'\noptions.organization_id='org'\n"
                ),
            );
            assert!(prepare_daemon_cache_policy(&path, &config, &fixture_policy, true).is_err());
            let config = config_at(
                &path,
                &format!(
                    "{native}[[provider]]\nid='team'\nkind='bitwarden-sm'\noffline_cache=true\noptions.organization_id='org'\n"
                ),
            );
            assert_eq!(
                prepare_daemon_cache_policy(&path, &config, &fixture_policy, true).unwrap(),
                ["team".to_owned()].into()
            );
        });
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
            assert!(reconcile(&path, &mut disabled).is_err());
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
                let binding =
                    crate::login_slot_policy::snapshot_binding(e, fixture_policy(&e.kind).unwrap())
                        .unwrap();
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

    #[test]
    fn revocation_preserves_other_device_snapshot_when_owner_is_missing() {
        for legacy_marker in [false, true] {
            cache::tests::with_tmp_home(|| {
                let tmp = tempfile::tempdir().unwrap();
                let path = tmp.path().join("config.toml");
                let text = |device: &str, cache: bool| {
                    format!(
                        "[[provider]]\nid='work'\nkind='bitwarden-pm'\noffline_cache={cache}\n[provider.options]\nemail='me'\ndevice_id='{device}'\n"
                    )
                };
                let b = config_at(&path, &text("b", true));
                let saved_b = dummy_snapshot(&open(&path, &b.provider[0]));
                let mut a = config_at(&path, &text("a", true));
                reconcile(&path, &mut a).unwrap();
                let owner = open(&path, &a.provider[0]);
                let snapshot_a = dummy_snapshot(&owner);
                let mut a = config_at(&path, &text("a", false));
                record_cache_revocations(&path, &a).unwrap();
                reconcile(&path, &mut a).unwrap();
                open(&path, &a.provider[0]);
                assert!(saved_b.is_file());
                fs::rename(
                    owner.directory.join("work.owner"),
                    owner.directory.join("work.saved"),
                )
                .unwrap();
                if legacy_marker {
                    fs::write(&snapshot_a, b"pending legacy cleanup").unwrap();
                    write_record(&owner.directory.join("work.revoke"), &()).unwrap();
                }
                let mut b = config_at(&path, &text("b", true));
                record_cache_revocations(&path, &b).unwrap();
                // A live receipt keeps legacy cleanup pending until the successor attaches.
                assert_eq!(reconcile(&path, &mut b).is_err(), legacy_marker);
                open(&path, &b.provider[0]);
                reconcile(&path, &mut b).unwrap();
                assert!(saved_b.is_file());
                assert!(!snapshot_a.exists());
            });
        }
    }

    #[test]
    fn disabled_policy_retries_until_snapshot_is_removed() {
        cache::tests::with_tmp_home(|| {
            let tmp = tempfile::tempdir().unwrap();
            let path = tmp.path().join("config.toml");
            let text = "[[provider]]\nid='work'\nkind='protonpass'\n";
            let active = config_at(&path, text);
            let owner = open(&path, &active.provider[0]);
            let snapshot = dummy_snapshot(&owner);
            let mut disabled = config_at(
                &path,
                &format!("{text}enabled=false\noffline_cache=false\n"),
            );
            record_cache_revocations(&path, &disabled).unwrap();
            fs::remove_file(&snapshot).unwrap();
            fs::create_dir(&snapshot).unwrap();
            assert!(reconcile(&path, &mut disabled).is_err());
            assert!(!Revocations::load(&owner.directory).unwrap().0.is_empty());
            fs::remove_dir(&snapshot).unwrap();
            fs::write(&snapshot, b"old snapshot").unwrap();
            reconcile(&path, &mut disabled).unwrap();
            assert!(!snapshot.exists());
            assert!(Revocations::load(&owner.directory).unwrap().0.is_empty());
        });
    }

    #[test]
    fn unused_provider_skips_empty_snapshot_store() {
        cache::tests::with_tmp_home(|| {
            let tmp = tempfile::tempdir().unwrap();
            let path = tmp.path().join("config.toml");
            let config = config_at(
                &path,
                "[[provider]]\nid='unused'\nkind='bitwarden-pm'\nenabled=false\noffline_cache=false\n",
            );
            let data = cache::data_directory().unwrap();
            let store = data.join("scoped/cache");
            fs::create_dir_all(&store).unwrap();
            fs::write(data.join("device_id"), [255]).unwrap();
            record_cache_revocations(&path, &config).unwrap();
            fs::write(store.join("unrelated.login-slots"), b"slot").unwrap();
            record_cache_revocations(&path, &config).unwrap();
            assert!(!data.join("enrollments").exists());
            fs::write(store.join(format!("{}.bin", "a".repeat(64))), b"snapshot").unwrap();
            assert!(record_cache_revocations(&path, &config).is_err());
        });
    }

    #[test]
    fn dormant_provider_finishes_published_revocation() {
        cache::tests::with_tmp_home(|| {
            let tmp = tempfile::tempdir().unwrap();
            let path = tmp.path().join("config.toml");
            let base = "[[provider]]\nid='work'\nkind='protonpass'\n";
            let initial = config_at(&path, base);
            let owner = open(&path, &initial.provider[0]);
            let snapshot = dummy_snapshot(&owner);
            let disabled = config_at(&path, &format!("{base}offline_cache=false\n"));
            record_cache_revocations(&path, &disabled).unwrap();
            // Restart after publication and before the owner update.
            let mut dormant = config_at(&path, &format!("{base}enabled=false\n"));
            record_cache_revocations(&path, &dormant).unwrap();
            fs::remove_file(&snapshot).unwrap();
            fs::create_dir(&snapshot).unwrap();
            assert!(reconcile(&path, &mut dormant).is_err());
            fs::remove_dir(&snapshot).unwrap();
            fs::write(&snapshot, b"old snapshot").unwrap();
            reconcile(&path, &mut dormant).unwrap();
            assert!(!snapshot.exists());
            assert!(Revocations::load(&owner.directory).unwrap().0.is_empty());
        });
    }

    #[test]
    fn replacement_removes_original_login_wrapper() {
        for legacy in [false, true] {
            cache::tests::with_tmp_home(|| {
                let tmp = tempfile::tempdir().unwrap();
                let path = tmp.path().join("config.toml");
                let base = "[[provider]]\nid='work'\nkind='protonpass'\n";
                let initial = config_at(&path, base);
                let owner = open(&path, &initial.provider[0]);
                let snapshot = dummy_snapshot(&owner);
                let wrapper = cache::store_file_path(&owner.storage_id, cache::StoreKind::Vault)
                    .unwrap()
                    .with_extension("login-slots");
                let key = cache::derive_cache_key(b"fixture", "primary", "work").unwrap();
                let slot = login_slot::LoginSlot::wrap(
                    &owner.binding,
                    b"fixture",
                    b"login",
                    key,
                    "slot".into(),
                    "PAM".into(),
                )
                .unwrap();
                let (mut revision, epoch) = owner.authorization().unwrap();
                owner
                    .publish_snapshot(
                        slot.key_id,
                        SnapshotRevision::Authenticated(&mut revision),
                        || Ok(()),
                    )
                    .unwrap();
                owner.save_slot(revision, epoch, slot).unwrap();
                assert!(wrapper.is_file());
                let disabled = config_at(&path, &format!("{base}offline_cache=false\n"));
                record_cache_revocations(&path, &disabled).unwrap();
                fs::rename(
                    owner.directory.join("work.owner"),
                    owner.directory.join("work.saved"),
                )
                .unwrap();
                if legacy {
                    // Old journals named only the provider. Its receipt still identifies the wrapper.
                    write_record(
                        &owner.directory.join(JOURNAL),
                        &BTreeMap::from([(hex(&owner.binding), "work")]),
                    )
                    .unwrap();
                } else {
                    fs::remove_file(&owner.logout.path).unwrap();
                }
                let saved = wrapper.with_extension("saved");
                fs::rename(&wrapper, &saved).unwrap();
                fs::create_dir(&wrapper).unwrap();
                let mut restored = config_at(&path, base);
                let replacement = open(&path, &restored.provider[0]);
                assert_ne!(owner.storage_id, replacement.storage_id);
                replacement.current_guard().unwrap();
                assert!(replacement.require_cache_enabled().is_err());
                assert!(reconcile(&path, &mut restored).is_err());
                assert!(!Revocations::load(&owner.directory).unwrap().0.is_empty());
                fs::remove_dir(&wrapper).unwrap();
                fs::rename(saved, &wrapper).unwrap();
                reconcile(&path, &mut restored).unwrap();
                replacement.require_cache_enabled().unwrap();
                assert!(!snapshot.exists());
                assert!(Revocations::load(&owner.directory).unwrap().0.is_empty());
                assert!(!wrapper.exists());
            });
        }
    }

    #[test]
    fn retired_receipt_with_empty_store_skips_device_lookup() {
        cache::tests::with_tmp_home(|| {
            let tmp = tempfile::tempdir().unwrap();
            let path = tmp.path().join("config.toml");
            let base = "[[provider]]\nid='work'\nkind='bitwarden-pm'\n";
            let initial = config_at(
                &path,
                &format!("{base}[provider.options]\nemail='a'\ndevice_id='old'\n"),
            );
            let owner = open(&path, &initial.provider[0]);
            detach(&path, "work").unwrap();
            let receipt = read_record::<LogoutRecord>(&owner.logout.path)
                .unwrap()
                .unwrap();
            assert!(receipt.owner.is_none());
            assert!(!cache::has_scoped_vault_snapshots().unwrap());
            fs::write(cache::data_directory().unwrap().join("device_id"), [255]).unwrap();
            let disabled = config_at(
                &path,
                &format!(
                    "{base}enabled=false\noffline_cache=false\n[provider.options]\nemail='b'\n"
                ),
            );
            record_cache_revocations(&path, &disabled).unwrap();
        });
    }

    #[test]
    fn policy_defaulted_endpoint_retains_registration() {
        cache::tests::with_tmp_home(|| {
            let tmp = tempfile::tempdir().unwrap();
            let path = tmp.path().join("config.toml");
            let text = "[[provider]]\nid='work'\nkind='protonpass'\n";
            let config = config_at(&path, text);
            let entry = &config.provider[0];
            let policy = crate::policy::PluginPolicy::from_toml_bytes(
                b"schema_version=1\nkind='protonpass'\nname='Proton fixture'\n[options]\noptional=['api_url']\n[options.defaults]\napi_url='https://example.test'\n"
            ).unwrap();
            let mut effective = entry.clone();
            effective
                .options
                .insert("api_url".into(), "https://example.test".into());
            let binding = crate::login_slot_policy::configured_binding(&effective).unwrap();
            let owner = Enrollment::attach(&path, &entry.id, binding, entry).unwrap();
            let token =
                crate::wasm_cred::RegisteredToken::seal(&owner.storage_id, "fixture", "fixture")
                    .unwrap();
            owner
                .replace_registration(owner.revision().unwrap(), token)
                .unwrap();
            let snapshot = dummy_snapshot(&owner);
            let mut disabled = config_at(&path, &format!("{text}offline_cache=false\n"));
            assert!(record_cache_revocations_with_policies(&path, &disabled, &|_| None).is_err());
            owner.current_guard().unwrap();
            record_cache_revocations_with_policies(&path, &disabled, &|_| Some(&policy)).unwrap();
            reconcile_with_policies(&path, &mut disabled, &|_| Some(&policy)).unwrap();
            assert!(!snapshot.exists());
            let replacement =
                Enrollment::attach(&path, &entry.id, binding, &disabled.provider[0]).unwrap();
            assert_eq!(owner.storage_id, replacement.storage_id);
            assert_eq!(
                replacement
                    .registration()
                    .unwrap()
                    .unwrap()
                    .open(&replacement.storage_id, "fixture")
                    .unwrap()
                    .as_str(),
                "fixture"
            );
            reconcile_with_policies(&path, &mut disabled, &|_| Some(&policy)).unwrap();
            replacement.current_guard().unwrap();
        });
    }

    #[test]
    fn missing_managed_device_defers_revocation() {
        cache::tests::with_tmp_home(|| {
            let tmp = tempfile::tempdir().unwrap();
            let path = tmp.path().join("config.toml");
            let opts = "[provider.options]\nemail='me'\n";
            let base = "[[provider]]\nid='work'\nkind='bitwarden-pm'\n";
            let active = config_at(&path, &format!("{base}{opts}"));
            let device = cache::data_directory().unwrap().join("device_id");
            fs::create_dir_all(device.parent().unwrap()).unwrap();
            fs::write(&device, "device-a").unwrap();
            let e = &active.provider[0];
            let binding =
                crate::login_slot_policy::snapshot_binding(e, fixture_policy(&e.kind).unwrap())
                    .unwrap();
            let owner = Enrollment::attach(&path, &e.id, binding, e).unwrap();
            let snapshot = dummy_snapshot(&owner);
            fs::remove_file(&device).unwrap();
            let mut disabled = config_at(
                &path,
                &format!("{base}enabled=false\noffline_cache=false\n{opts}"),
            );
            assert!(record_cache_revocations(&path, &disabled).is_err());
            assert!(reconcile(&path, &mut disabled).is_err());
            assert!(snapshot.is_file());
            owner.current_guard().unwrap();
            fs::write(&device, "  \n").unwrap();
            assert!(record_cache_revocations(&path, &disabled).is_err());
            assert!(reconcile(&path, &mut disabled).is_err());
            owner.current_guard().unwrap();
            fs::write(&device, "device-a").unwrap();
            record_cache_revocations(&path, &disabled).unwrap();
            reconcile(&path, &mut disabled).unwrap();
            assert!(!snapshot.exists());
            assert!(Revocations::load(&owner.directory).unwrap().0.is_empty());
        });
    }
}
