//! Wire-level regression tests independent of the agent's protocol library.
use std::{os::unix::fs::PermissionsExt, sync::Arc, time::Duration};

use rosec_ssh_agent::{ConfirmCallback, KeyStore, SshAgent, keystore::build_entry};
use signature::Verifier;
use ssh_key::{Algorithm, EcdsaCurve, HashAlg, PrivateKey, PublicKey, Signature};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::UnixStream,
    sync::Notify,
    task::JoinHandle,
    time::{sleep, timeout},
};

const FAILURE: &[u8] = &[5];
const LIST: &[u8] = &[11];
const EMPTY_LIST: &[u8] = &[12, 0, 0, 0, 0];
const DATA: &[u8] = b"rosec agent protocol regression";
const LIMIT: Duration = Duration::from_secs(5);

struct Agent {
    directory: tempfile::TempDir,
    listener: JoinHandle<anyhow::Result<()>>,
}

impl Agent {
    fn start(store: &Arc<std::sync::RwLock<KeyStore>>, confirm: Option<ConfirmCallback>) -> Self {
        let directory = tempfile::tempdir().unwrap();
        let mut agent = SshAgent::new(Arc::clone(store), directory.path().join("agent.sock"));
        if let Some(confirm) = confirm {
            agent = agent.with_confirm(confirm);
        }
        Self {
            directory,
            listener: tokio::spawn(agent.listen()),
        }
    }

    async fn connect(&self) -> UnixStream {
        let path = self.directory.path().join("agent.sock");
        let stream = timeout(LIMIT, async {
            loop {
                if let Ok(stream) = UnixStream::connect(&path).await {
                    break stream;
                }
                assert!(!self.listener.is_finished(), "SSH agent listener exited");
                sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("SSH agent socket ready");
        assert_eq!(
            std::fs::metadata(path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        stream
    }
}

impl Drop for Agent {
    fn drop(&mut self) {
        self.listener.abort();
    }
}

fn add_key(
    store: &Arc<std::sync::RwLock<KeyStore>>,
    algorithm: Algorithm,
    confirm: bool,
) -> PublicKey {
    let key = if matches!(algorithm, Algorithm::Rsa { .. }) {
        let pair = ssh_key::private::RsaKeypair::random(&mut rand::rng(), 2048).unwrap();
        PrivateKey::new(pair.into(), "fixture").unwrap()
    } else {
        PrivateKey::random(&mut rand::rng(), algorithm).unwrap()
    };
    let public = key.public_key().clone();
    store.write().unwrap().insert(
        build_entry(
            key,
            "test-item".into(),
            "Fixture key".into(),
            "test-provider".into(),
            vec![],
            vec![],
            None,
            confirm,
            None,
        )
        .unwrap(),
    );
    public
}

fn put_string(out: &mut Vec<u8>, value: &[u8]) {
    out.extend_from_slice(&u32::try_from(value.len()).unwrap().to_be_bytes());
    out.extend_from_slice(value);
}

async fn request(socket: &mut UnixStream, payload: &[u8]) -> Vec<u8> {
    timeout(LIMIT, async {
        socket
            .write_u32(payload.len().try_into().unwrap())
            .await
            .unwrap();
        socket.write_all(payload).await.unwrap();
        let len = socket.read_u32().await.unwrap();
        assert!(len <= 64 * 1024, "unexpected test response size");
        let mut reply = vec![0; len as usize];
        socket.read_exact(&mut reply).await.unwrap();
        reply
    })
    .await
    .expect("agent replied")
}

fn sign_request(key: &PublicKey, flags: u32) -> Vec<u8> {
    let mut payload = vec![13];
    put_string(&mut payload, &key.to_bytes().unwrap());
    put_string(&mut payload, DATA);
    payload.extend_from_slice(&flags.to_be_bytes());
    payload
}

#[tokio::test]
async fn lists_signs_and_clears_supported_identities() {
    for (key_algorithm, expected_signature_algorithm) in [
        (Algorithm::Ed25519, Algorithm::Ed25519),
        (
            Algorithm::Rsa { hash: None },
            Algorithm::Rsa {
                hash: Some(HashAlg::Sha512),
            },
        ),
        (
            Algorithm::Ecdsa {
                curve: EcdsaCurve::NistP256,
            },
            Algorithm::Ecdsa {
                curve: EcdsaCurve::NistP256,
            },
        ),
        (
            Algorithm::Ecdsa {
                curve: EcdsaCurve::NistP384,
            },
            Algorithm::Ecdsa {
                curve: EcdsaCurve::NistP384,
            },
        ),
        (
            Algorithm::Ecdsa {
                curve: EcdsaCurve::NistP521,
            },
            Algorithm::Ecdsa {
                curve: EcdsaCurve::NistP521,
            },
        ),
    ] {
        let store = KeyStore::new();
        let agent = Agent::start(&store, None);
        let mut socket = agent.connect().await;
        assert_eq!(request(&mut socket, LIST).await, EMPTY_LIST);

        let public = add_key(&store, key_algorithm, false);
        let mut expected = vec![12, 0, 0, 0, 1];
        put_string(&mut expected, &public.to_bytes().unwrap());
        put_string(&mut expected, b"Fixture key");
        assert_eq!(request(&mut socket, LIST).await, expected);

        let reply = request(&mut socket, &sign_request(&public, 0)).await;
        assert_eq!(reply[0], 14);
        assert_eq!(
            u32::from_be_bytes(reply[1..5].try_into().unwrap()) as usize,
            reply.len() - 5
        );
        let signature = Signature::try_from(&reply[5..]).unwrap();
        assert_eq!(signature.algorithm(), expected_signature_algorithm);
        Verifier::verify(&public, DATA, &signature).unwrap();
        if matches!(public.algorithm(), Algorithm::Rsa { .. }) {
            for (flags, hash) in [(2, HashAlg::Sha256), (4, HashAlg::Sha512)] {
                let reply = request(&mut socket, &sign_request(&public, flags)).await;
                assert_eq!(reply[0], 14);
                let signature = Signature::try_from(&reply[5..]).unwrap();
                assert_eq!(signature.algorithm(), Algorithm::Rsa { hash: Some(hash) });
                Verifier::verify(&public, DATA, &signature).unwrap();
            }
        } else {
            assert_eq!(
                request(&mut socket, &sign_request(&public, 2)).await,
                FAILURE
            );
        }
        for flags in [6, 8] {
            assert_eq!(
                request(&mut socket, &sign_request(&public, flags)).await,
                FAILURE
            );
        }

        store.write().unwrap().clear();
        assert_eq!(request(&mut socket, LIST).await, EMPTY_LIST);
        assert_eq!(
            request(&mut socket, &sign_request(&public, 0)).await,
            FAILURE
        );
    }
}

#[tokio::test]
async fn serves_sequential_frames_after_another_client_disconnects() {
    let store = KeyStore::new();
    let agent = Agent::start(&store, None);
    let disconnected = agent.connect().await;
    let mut active = agent.connect().await;
    drop(disconnected);

    // Two complete list requests can arrive in the same socket read.
    timeout(LIMIT, async {
        active
            .write_all(&[0, 0, 0, 1, 11, 0, 0, 0, 1, 11])
            .await
            .unwrap();
        for _ in 0..2 {
            assert_eq!(active.read_u32().await.unwrap(), 5);
            let mut reply = [0; 5];
            active.read_exact(&mut reply).await.unwrap();
            assert_eq!(reply, EMPTY_LIST);
        }
    })
    .await
    .expect("both responses arrived");
}

#[tokio::test]
async fn certificate_credential_selects_the_loaded_public_key() {
    let store = KeyStore::new();
    let public = add_key(&store, Algorithm::Ed25519, false);
    let ca = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap();
    let mut certificate =
        ssh_key::certificate::Builder::new(vec![7; 32], public.key_data().clone(), 1, 100).unwrap();
    certificate.valid_principal("fixture").unwrap();
    let certificate = certificate.sign(&ca).unwrap();
    let mut payload = vec![13];
    put_string(&mut payload, &certificate.to_bytes().unwrap());
    put_string(&mut payload, DATA);
    payload.extend_from_slice(&0u32.to_be_bytes());

    let agent = Agent::start(&store, None);
    let mut socket = agent.connect().await;
    let reply = request(&mut socket, &payload).await;
    assert_eq!(reply[0], 14);
    let signature = Signature::try_from(&reply[5..]).unwrap();
    Verifier::verify(&public, DATA, &signature).unwrap();
}

#[tokio::test]
async fn rejects_agent_mutation_and_extensions_without_changing_identities() {
    let store = KeyStore::new();
    let public = add_key(&store, Algorithm::Ed25519, false);
    let agent = Agent::start(&store, None);
    let mut socket = agent.connect().await;
    let identities = request(&mut socket, LIST).await;
    assert_ne!(identities, EMPTY_LIST);
    let mut remove = vec![18];
    put_string(&mut remove, &public.to_bytes().unwrap());
    assert_eq!(request(&mut socket, &remove).await, FAILURE);
    assert_eq!(request(&mut socket, &[19]).await, FAILURE);
    for command in [22, 23] {
        let mut payload = vec![command];
        put_string(&mut payload, b"agent-passphrase-fixture");
        assert_eq!(request(&mut socket, &payload).await, FAILURE);
    }

    let mut extension = vec![27];
    put_string(&mut extension, b"query");
    assert_eq!(request(&mut socket, &extension).await, FAILURE);
    assert_eq!(request(&mut socket, LIST).await, identities);
}

#[tokio::test]
async fn refuses_confirmable_key_without_a_callback() {
    let store = KeyStore::new();
    let public = add_key(&store, Algorithm::Ed25519, true);
    let agent = Agent::start(&store, None);
    let mut socket = agent.connect().await;
    assert_eq!(
        request(&mut socket, &sign_request(&public, 0)).await,
        FAILURE
    );
}

#[tokio::test]
async fn revocation_and_reload_during_confirmation_deny_signing() {
    let store = KeyStore::new();
    let public = add_key(&store, Algorithm::Ed25519, true);
    let entered = Arc::new(Notify::new());
    let release = Arc::new(Notify::new());
    let confirm: ConfirmCallback = {
        let entered = Arc::clone(&entered);
        let release = Arc::clone(&release);
        Arc::new(move |_, _| {
            let entered = Arc::clone(&entered);
            let release = Arc::clone(&release);
            Box::pin(async move {
                entered.notify_one();
                release.notified().await;
                true
            })
        })
    };
    let agent = Agent::start(&store, Some(confirm));
    let mut signing_socket = agent.connect().await;
    let sign =
        tokio::spawn(async move { request(&mut signing_socket, &sign_request(&public, 0)).await });

    timeout(LIMIT, entered.notified()).await.unwrap();
    // Another connection can list keys while the first waits for confirmation.
    let mut other = agent.connect().await;
    assert_ne!(request(&mut other, LIST).await, EMPTY_LIST);
    let original = {
        let mut store = store.write().unwrap();
        let original = store.iter().next().unwrap().clone();
        store.remove_provider("test-provider");
        original
    };
    assert_eq!(request(&mut other, LIST).await, EMPTY_LIST);
    store.write().unwrap().insert(original);
    assert_ne!(request(&mut other, LIST).await, EMPTY_LIST);

    release.notify_one();
    assert_eq!(sign.await.unwrap(), FAILURE);
}

#[tokio::test]
async fn explicit_confirmation_denial_preserves_identity() {
    let store = KeyStore::new();
    let public = add_key(&store, Algorithm::Ed25519, true);
    let prompted = Arc::new(Notify::new());
    let confirm: ConfirmCallback = {
        let prompted = Arc::clone(&prompted);
        Arc::new(move |_, _| {
            prompted.notify_one();
            Box::pin(async { false })
        })
    };
    let agent = Agent::start(&store, Some(confirm));
    let mut socket = agent.connect().await;
    let identities = request(&mut socket, LIST).await;
    assert_ne!(identities, EMPTY_LIST);
    assert_eq!(
        request(&mut socket, &sign_request(&public, 0)).await,
        FAILURE
    );
    timeout(LIMIT, prompted.notified()).await.unwrap();
    assert_eq!(request(&mut socket, LIST).await, identities);
}

#[tokio::test]
async fn stalled_and_malformed_clients_do_not_interrupt_healthy_client() {
    let store = KeyStore::new();
    let public = add_key(&store, Algorithm::Ed25519, false);
    let agent = Agent::start(&store, None);

    let mut stalled = agent.connect().await;
    stalled.write_u32(2).await.unwrap();
    stalled.write_all(LIST).await.unwrap(); // One byte is still outstanding.

    let mut healthy = agent.connect().await;
    let identities = request(&mut healthy, LIST).await;
    assert_ne!(identities, EMPTY_LIST);

    let mut malformed = agent.connect().await;
    // An oversized length must close this connection without waiting for its body.
    malformed.write_u32(u32::MAX).await.unwrap();
    let mut byte = [0];
    assert_eq!(
        timeout(LIMIT, malformed.read(&mut byte))
            .await
            .unwrap()
            .unwrap(),
        0
    );

    assert_eq!(request(&mut healthy, LIST).await, identities);
    let reply = request(&mut healthy, &sign_request(&public, 0)).await;
    assert_eq!(reply[0], 14);
    let signature = Signature::try_from(&reply[5..]).unwrap();
    Verifier::verify(&public, DATA, &signature).unwrap();

    // Finish the incomplete request to prove the server kept it isolated.
    stalled.write_all(&[0]).await.unwrap();
    assert_eq!(
        timeout(LIMIT, stalled.read(&mut byte))
            .await
            .unwrap()
            .unwrap(),
        0
    );
}

#[tokio::test]
async fn unchanged_identity_survives_unrelated_snapshot_refresh() {
    let store = KeyStore::new();
    let public = add_key(&store, Algorithm::Ed25519, true);
    let refreshed = KeyStore::new();
    add_key(&refreshed, Algorithm::Ed25519, false);
    let mut unrelated = refreshed.read().unwrap().iter().next().unwrap().clone();
    unrelated.provider_id = "other-provider".into();
    unrelated.item_id = "other-item".into();
    let confirm: ConfirmCallback = {
        let store = Arc::clone(&store);
        Arc::new(move |_, _| {
            let mut store = store.write().unwrap();
            let entries = store
                .iter()
                .chain(std::iter::once(&unrelated))
                .cloned()
                .collect();
            store.replace_snapshot(entries);
            Box::pin(async { true })
        })
    };
    let agent = Agent::start(&store, Some(confirm));
    let mut socket = agent.connect().await;
    let reply = request(&mut socket, &sign_request(&public, 0)).await;
    assert_eq!(reply[0], 14);
    let signature = Signature::try_from(&reply[5..]).unwrap();
    Verifier::verify(&public, DATA, &signature).unwrap();
    assert_eq!(store.read().unwrap().unique_count(), 2);
}

#[tokio::test(start_paused = true)]
async fn idle_clients_release_full_listener_capacity() {
    use std::num::NonZeroUsize;

    use rosec_ssh_agent::protocol::{Limits, serve};
    use tokio::net::UnixListener;

    let store = KeyStore::new();
    let public = add_key(&store, Algorithm::Ed25519, false);
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("agent.sock");
    let listener = UnixListener::bind(&path).unwrap();
    let limits = Limits {
        connections: NonZeroUsize::new(2).unwrap(),
        idle_timeout: Duration::from_secs(2),
        ..Limits::default()
    };
    let server = tokio::spawn(serve(listener, SshAgent::new(store, path.clone()), limits));

    let mut idle_clients = Vec::new();
    for _ in 0..limits.connections.get() {
        let mut client = UnixStream::connect(&path).await.unwrap();
        assert_ne!(request(&mut client, LIST).await, EMPTY_LIST);
        idle_clients.push(client);
    }

    let mut waiting = UnixStream::connect(&path).await.unwrap();
    let mut checked = tokio::spawn(async move {
        assert_ne!(request(&mut waiting, LIST).await, EMPTY_LIST);
        let reply = request(&mut waiting, &sign_request(&public, 0)).await;
        assert_eq!(reply[0], 14);
        let signature = Signature::try_from(&reply[5..]).unwrap();
        Verifier::verify(&public, DATA, &signature).unwrap();
    });
    assert!(
        timeout(limits.idle_timeout / 2, &mut checked)
            .await
            .is_err()
    );
    timeout(LIMIT, checked).await.unwrap().unwrap();

    for mut client in idle_clients {
        assert_eq!(
            timeout(LIMIT, client.read(&mut [0]))
                .await
                .unwrap()
                .unwrap(),
            0
        );
    }
    server.abort();
}
