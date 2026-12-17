//! SSH agent session and listener.

use std::future::Future;
use std::io;
use std::os::unix::fs::MetadataExt;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::{Arc, RwLock};

use anyhow::Context as _;
use signature::Signer as _;
use ssh_key::{HashAlg, PublicKey, Signature};
use tracing::{debug, info, warn};

use crate::keystore::KeyStore;
use crate::protocol::{self, Backend, Identity, RSA_SHA2_256, RSA_SHA2_512, SignRequest};

/// Callback invoked when an SSH key with `require_confirm` is used in a sign
/// request.  Receives the key fingerprint and the vault item name.
///
/// Returns `true` to allow the signing operation, `false` to deny it.
pub type ConfirmCallback =
    Arc<dyn Fn(String, String) -> Pin<Box<dyn Future<Output = bool> + Send>> + Send + Sync>;

/// Remove only the socket bound by this listener, including on task cancellation.
/// A replacement at the same path belongs to a different listener.
struct BoundSocket {
    path: PathBuf,
    device: u64,
    inode: u64,
}

impl Drop for BoundSocket {
    fn drop(&mut self) {
        if let Ok(meta) = self.path.symlink_metadata()
            && (meta.dev(), meta.ino()) == (self.device, self.inode)
            && let Err(error) = std::fs::remove_file(&self.path)
        {
            warn!(%error, path = %self.path.display(), "failed to remove SSH socket");
        }
    }
}

/// Rosec policy adapter for the Unix SSH agent server.
#[derive(Clone)]
pub struct SshAgent {
    store: Arc<RwLock<KeyStore>>,
    socket_path: PathBuf,
    /// Optional callback for interactive sign confirmation.
    ///
    /// When set and a key has `require_confirm = true`, the agent calls this
    /// before signing. Without a callback, requests for confirmable keys fail.
    confirm: Option<ConfirmCallback>,
}

impl std::fmt::Debug for SshAgent {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SshAgent")
            .field("socket_path", &self.socket_path)
            .field("confirm", &self.confirm.as_ref().map(|_| "…"))
            .finish_non_exhaustive()
    }
}

impl SshAgent {
    /// Look up a key entry by fingerprint and project its identity fields.
    /// Drops the read lock before returning so callers can safely await.
    fn read_identity(&self, fingerprint: &str) -> Result<KeyIdentity, io::Error> {
        let store = self
            .store
            .read()
            .map_err(|_| other_err("key store lock poisoned"))?;
        let (entry, generation) = store
            .signing_key(fingerprint)
            .ok_or_else(|| other_err("key not found"))?;
        Ok(KeyIdentity {
            generation,
            require_confirm: entry.require_confirm,
            provider_id: entry.provider_id.clone(),
            item_id: entry.item_id.clone(),
            item_name: entry.item_name.clone(),
        })
    }

    /// Re-acquire the lock, verify the entry still matches `expected`, and
    /// sign in a single critical section. Returns
    /// `"key changed during confirmation"` if any identity field differs from
    /// what the user originally confirmed — defending against a "same key,
    /// different vault item" race where the user sees a confirm dialog for
    /// key A but the slot has rotated to key B by the time they click Allow.
    fn check_identity_and_sign(
        &self,
        fingerprint: &str,
        expected: &KeyIdentity,
        data: &[u8],
        flags: u32,
    ) -> Result<Signature, io::Error> {
        let store = self
            .store
            .read()
            .map_err(|_| other_err("key store lock poisoned"))?;
        let (entry, generation) = store
            .signing_key(fingerprint)
            .ok_or_else(|| other_err("key removed during confirmation"))?;

        if generation != expected.generation
            || entry.require_confirm != expected.require_confirm
            || entry.provider_id != expected.provider_id
            || entry.item_id != expected.item_id
        {
            warn!(
                fingerprint = %fingerprint,
                expected_provider = %expected.provider_id,
                expected_item_id = %expected.item_id,
                actual_provider = %entry.provider_id,
                actual_item_id = %entry.item_id,
                "sign: key identity changed during confirmation, denying"
            );
            return Err(other_err(
                "key changed during confirmation, denying for safety",
            ));
        }

        let signature = match (entry.private_key.key_data().rsa(), flags) {
            (Some(rsa), 0 | RSA_SHA2_512) => (rsa, Some(HashAlg::Sha512)).try_sign(data),
            (Some(rsa), RSA_SHA2_256) => (rsa, Some(HashAlg::Sha256)).try_sign(data),
            (None, 0) => entry.private_key.try_sign(data),
            _ => return Err(other_err("unsupported SSH agent signature flags")),
        };
        signature.map_err(|e| other_err(format!("signing failed: {e}")))
    }

    pub fn new(store: Arc<RwLock<KeyStore>>, socket_path: PathBuf) -> Self {
        Self {
            store,
            socket_path,
            confirm: None,
        }
    }

    /// Set the interactive confirmation callback for sign requests.
    pub fn with_confirm(mut self, cb: ConfirmCallback) -> Self {
        self.confirm = Some(cb);
        self
    }

    /// Bind the Unix socket and start accepting connections.
    pub async fn listen(self) -> anyhow::Result<()> {
        self.bind()?.await
    }

    /// Finish binding before the daemon advertises SSH or mounts its export.
    pub fn bind(self) -> anyhow::Result<impl Future<Output = anyhow::Result<()>> + Send> {
        let bind_result = crate::sandbox::bind_with_tight_umask(|| {
            tokio::net::UnixListener::bind(&self.socket_path)
        });

        let listener =
            bind_result.with_context(|| format!("bind SSH agent socket {:?}", self.socket_path))?;

        let meta = self.socket_path.symlink_metadata()?;
        let socket = BoundSocket {
            path: self.socket_path.clone(),
            device: meta.dev(),
            inode: meta.ino(),
        };
        crate::sandbox::lock_socket_perms(&self.socket_path)
            .with_context(|| format!("chmod 0600 {:?}", self.socket_path))?;

        Ok(async move {
            let _socket = socket;
            protocol::serve(listener, self, protocol::Limits::default())
                .await
                .context("SSH agent listener")
        })
    }
}

fn other_err(msg: impl Into<String>) -> io::Error {
    io::Error::other(msg.into())
}

/// Identity captured at the first lookup of a sign request, used to detect a
/// "same fingerprint, different vault item" swap during the async confirmation
/// callback. If any field differs on the second lookup the sign is refused.
#[derive(Clone, Debug, PartialEq, Eq)]
struct KeyIdentity {
    generation: u64,
    require_confirm: bool,
    provider_id: String,
    item_id: String,
    item_name: String,
}

impl Backend for SshAgent {
    async fn identities(&self) -> Result<Vec<Identity>, io::Error> {
        let store = self
            .store
            .read()
            .map_err(|_| other_err("key store lock poisoned"))?;

        let identities = store
            .unique_keys()
            .map(|entry| {
                Ok(Identity {
                    key_blob: entry
                        .private_key
                        .public_key()
                        .to_bytes()
                        .map_err(io::Error::other)?,
                    comment: entry.item_name.clone(),
                })
            })
            .collect::<io::Result<Vec<_>>>()?;

        debug!(count = identities.len(), "request_identities");
        Ok(identities)
    }

    async fn sign(&self, request: SignRequest<'_>) -> io::Result<Vec<u8>> {
        let public = PublicKey::from_bytes(request.key_blob).map_err(io::Error::other)?;
        let key_data = public.key_data();
        let key_data = key_data
            .certificate()
            .map_or(key_data, |cert| cert.public_key());
        let fingerprint = key_data.fingerprint(HashAlg::Sha256).to_string();
        if !matches!(
            (key_data.rsa().is_some(), request.flags),
            (_, 0) | (true, RSA_SHA2_256 | RSA_SHA2_512)
        ) {
            return Err(other_err("unsupported SSH agent signature flags"));
        }

        // First-pass lookup: capture identity for the confirm dialog and the
        // post-callback identity check. Lock is released before any await.
        let identity = self.read_identity(&fingerprint)?;

        if identity.require_confirm {
            if let Some(ref cb) = self.confirm {
                info!(
                    fingerprint = %fingerprint,
                    item = %identity.item_name,
                    "sign request requires confirmation"
                );
                let allowed = cb(fingerprint.clone(), identity.item_name.clone()).await;
                if !allowed {
                    warn!(
                        fingerprint = %fingerprint,
                        item = %identity.item_name,
                        "sign request denied by user"
                    );
                    return Err(other_err("sign request denied by user"));
                }
                info!(
                    fingerprint = %fingerprint,
                    item = %identity.item_name,
                    "sign request confirmed by user"
                );
            } else {
                warn!(
                    fingerprint = %fingerprint,
                    item = %identity.item_name,
                    "sign request for key with ssh_confirm=true but no confirmation callback set, denying"
                );
                return Err(other_err(
                    "sign request denied: no confirmation callback configured",
                ));
            }
        }

        debug!(
            fingerprint = %fingerprint,
            item = %identity.item_name,
            data_len = request.data.len(),
            "sign"
        );

        // Second-pass: re-fetch under the lock and verify identity is unchanged
        // before signing. Refuses if a different vault item has taken over the
        // slot during the async confirmation gap.
        let signature =
            self.check_identity_and_sign(&fingerprint, &identity, request.data, request.flags)?;
        Vec::try_from(signature).map_err(io::Error::other)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keystore::build_entry;
    use signature::Verifier;
    use ssh_key::{PrivateKey, private::Ed25519Keypair};

    #[tokio::test]
    async fn listener_cleanup_preserves_replacement_socket() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("agent.sock");
        let bind = || SshAgent::new(KeyStore::new(), path.clone()).bind();
        let old = bind().unwrap();
        assert!(bind().is_err());
        std::os::unix::net::UnixStream::connect(&path).unwrap();

        std::fs::remove_file(&path).unwrap();
        let replacement = bind().unwrap();
        drop(old);
        std::os::unix::net::UnixStream::connect(&path).unwrap();
        drop(replacement);
        assert!(!path.exists());
    }

    #[tokio::test]
    async fn duplicate_key_respects_confirmation_on_either_copy() {
        let key = PrivateKey::from(Ed25519Keypair::from_seed(&[42; 32]));
        let public_key = key.public_key().clone();
        let entry = build_entry(
            key,
            "item".into(),
            "Test key".into(),
            "provider".into(),
            vec![],
            vec![],
            None,
            true,
            None,
        )
        .unwrap();
        let store = KeyStore::new();
        let mut unconfirmed_copy = entry.clone();
        unconfirmed_copy.item_id = "another-item".into();
        unconfirmed_copy.require_confirm = false;
        {
            let mut keys = store.write().unwrap();
            keys.insert(unconfirmed_copy);
            keys.insert(entry);
        }
        let mut agent = SshAgent::new(store, PathBuf::new())
            .with_confirm(Arc::new(|_, _| Box::pin(async { false })));
        let identities = agent.identities().await.unwrap();
        assert_eq!(identities.len(), 1);
        let request = || SignRequest {
            key_blob: &identities[0].key_blob,
            data: b"dependency migration regression",
            flags: 0,
        };
        assert!(agent.sign(request()).await.is_err());
        agent = agent.with_confirm(Arc::new(|_, _| Box::pin(async { true })));
        let signature = agent.sign(request()).await.unwrap();
        let signature = Signature::try_from(signature.as_slice()).unwrap();
        Verifier::verify(&public_key, request().data, &signature).unwrap();
    }
}
