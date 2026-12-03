//! Run with the production Bitwarden guest built first:
//! cargo test -p rosec-wasm bitwarden_sync -- --ignored

use super::*;
use std::collections::VecDeque;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};

use aes::Aes256;
use base64::engine::general_purpose::STANDARD;
use block_padding::Pkcs7;
use cbc::cipher::{BlockModeEncrypt, KeyIvInit};
use hmac::{Hmac, KeyInit, Mac};
use serde_json::{Value, json};
use sha2::Sha256;

const PASSWORD: &str = "fixture-password";
const EMAIL: &str = "sync@example.invalid";

fn encrypt(keys: &[u8; 64], text: &[u8]) -> String {
    let iv = [7; 16];
    let body = cbc::Encryptor::<Aes256>::new_from_slices(&keys[..32], &iv)
        .unwrap()
        .encrypt_padded_vec::<Pkcs7>(text);
    let mut mac = Hmac::<Sha256>::new_from_slice(&keys[32..]).unwrap();
    mac.update(&iv);
    mac.update(&body);
    format!(
        "2.{}|{}|{}",
        STANDARD.encode(iv),
        STANDARD.encode(body),
        STANDARD.encode(mac.finalize().into_bytes())
    )
}

fn fixture() -> (Value, Value) {
    // Cheap, deterministic KDF parameters are confined to this fixture server.
    let mut master = [0; 32];
    pbkdf2::pbkdf2_hmac::<Sha256>(PASSWORD.as_bytes(), EMAIL.as_bytes(), 1, &mut master);
    let hkdf = hkdf::Hkdf::<Sha256>::from_prk(&master).unwrap();
    let mut identity = [0; 64];
    hkdf.expand(b"enc", &mut identity[..32]).unwrap();
    hkdf.expand(b"mac", &mut identity[32..]).unwrap();
    let vault = [42; 64];
    let login = json!({
        "access_token": "initial-access", "refresh_token": "initial-refresh",
        "key": encrypt(&identity, &vault)
    });
    let sync = json!({"profile": {}, "ciphers": [{
        "id": "fixture-item", "type": 1,
        "name": encrypt(&vault, b"Fixture login"),
        "login": {"password": encrypt(&vault, b"fixture-secret")}
    }]});
    (login, sync)
}

#[test]
fn cli_enrollment_fixture_matches_bitwarden_responses() {
    let (login, sync) = fixture();
    let responses: Value = serde_json::from_str(include_str!(
        "../../tests/support/bitwarden-enrollment.json"
    ))
    .unwrap();
    assert_eq!(responses, json!({ "login": login, "sync": sync }));
}

enum Reply {
    Json(u16, Value),
    JsonAfter(u16, Value, Box<dyn FnOnce(u16) + Send>),
    Disconnect,
    Partial,
    StallHeaders(Value),
    StallBody(Value),
}

struct Step {
    path: &'static str,
    body_contains: &'static str,
    reply: Reply,
}

fn sync_step(reply: Reply) -> Step {
    Step {
        path: "/api/sync",
        body_contains: "",
        reply,
    }
}

fn refresh_step(reply: Reply) -> Step {
    Step {
        path: "/identity/connect/token",
        body_contains: "refresh_token=initial-refresh",
        reply,
    }
}

fn initial_steps(login: Value, sync: &Value) -> VecDeque<Step> {
    VecDeque::from([
        Step {
            path: "/identity/accounts/prelogin",
            body_contains: EMAIL,
            reply: Reply::Json(200, json!({"kdf": 0, "kdfIterations": 1})),
        },
        Step {
            path: "/identity/connect/token",
            body_contains: "grant_type=password",
            reply: Reply::Json(200, login),
        },
        sync_step(Reply::Json(200, sync.clone())),
    ])
}

struct Server {
    url: String,
    port: u16,
    stop: Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl Server {
    fn new(mut steps: VecDeque<Step>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let address = listener.local_addr().unwrap();
        let url = format!("http://{address}");
        let port = address.port();
        let stop = Arc::new(AtomicBool::new(false));
        let stopped = Arc::clone(&stop);
        let thread = std::thread::spawn(move || {
            while !stopped.load(Ordering::Relaxed) {
                let (mut socket, _) = match listener.accept() {
                    Ok(s) => s,
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(5));
                        continue;
                    }
                    Err(e) => panic!("fixture accept: {e}"),
                };
                socket
                    .set_read_timeout(Some(Duration::from_secs(2)))
                    .unwrap();
                let mut header = Vec::new();
                while !header.ends_with(b"\r\n\r\n") {
                    let mut byte = [0];
                    socket.read_exact(&mut byte).unwrap();
                    header.push(byte[0]);
                    assert!(header.len() < 8192);
                }
                let header = String::from_utf8(header).unwrap();
                let length = header
                    .lines()
                    .find_map(|line| {
                        let (name, value) = line.split_once(':')?;
                        name.eq_ignore_ascii_case("content-length")
                            .then(|| value.trim().parse::<usize>().unwrap())
                    })
                    .unwrap_or(0);
                assert!(length < 8192);
                let mut body = vec![0; length];
                socket.read_exact(&mut body).unwrap();
                let step = steps.pop_front().expect("unexpected HTTP request");
                assert_eq!(header.split_whitespace().nth(1).unwrap(), step.path);
                assert!(
                    String::from_utf8(body)
                        .unwrap()
                        .contains(step.body_contains)
                );
                let reply = match step.reply {
                    Reply::JsonAfter(status, body, before_reply) => {
                        before_reply(port);
                        Reply::Json(status, body)
                    }
                    reply => reply,
                };
                match reply {
                    Reply::Json(status, body) | Reply::JsonAfter(status, body, _) => {
                        let body = body.to_string();
                        write!(socket, "HTTP/1.1 {status} Fixture\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).unwrap();
                    }
                    Reply::Disconnect => {}
                    Reply::Partial => {
                        socket.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 1000\r\nX-Fixture: partial\r\nConnection: close\r\n\r\n{\"partial\":").unwrap();
                    }
                    Reply::StallHeaders(body) => {
                        // Leave margin for kernel socket-timeout granularity.
                        std::thread::sleep(Duration::from_secs(12));
                        let body = body.to_string();
                        // The response would succeed if the request deadline
                        // were removed. Broken pipes are expected after timeout.
                        let _ = write!(
                            socket,
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        );
                    }
                    Reply::StallBody(body) => {
                        let body = body.to_string();
                        write!(
                            socket,
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            body.len(),
                            &body[..1]
                        )
                        .unwrap();
                        std::thread::sleep(Duration::from_secs(12));
                        let _ = socket.write_all(&body.as_bytes()[1..]);
                    }
                }
                if steps.is_empty() {
                    return;
                }
            }
            assert!(steps.is_empty(), "fixture requests were not completed");
        });
        Self {
            url,
            port,
            stop,
            thread: Some(thread),
        }
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        let result = self.thread.take().unwrap().join();
        if !std::thread::panicking() {
            result.unwrap();
        }
    }
}

fn fixture_provider_id(port: u16) -> String {
    format!("bitwarden-sync-fixture-{port}")
}

fn fixture_provider(server: &Server, offline_cache: bool) -> WasmProvider {
    let mut provider = build_fixture_provider(server, offline_cache);
    provider.readiness_probes.clear();
    if offline_cache {
        assert!(provider.capabilities().contains(&Capability::LoginPassword));
        provider.capabilities = &[
            Capability::Sync,
            Capability::OfflineCache,
            Capability::LoginPassword,
        ];
    } else {
        provider.capabilities = &[Capability::Sync];
    }
    provider
}

fn build_fixture_provider(server: &Server, offline_cache: bool) -> WasmProvider {
    let wasm = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../rosec-bitwarden-pm/target/wasm32-wasip1/release/rosec_bitwarden_pm.wasm");
    let wasm_bytes =
        Arc::new(std::fs::read(&wasm).expect("build the Bitwarden PM WASM guest first"));
    // Production discovery probes the manifest before starting a sandboxed
    // worker. This also creates Wasmtime's cache directory before Landlock
    // grants access to it; a fresh CI runner has no pre-existing cache.
    let mut probe = extism::Plugin::new(wasm_bytes.as_slice(), [], true).unwrap();
    let manifest: Value =
        serde_json::from_slice(&probe.call::<_, Vec<u8>>("plugin_manifest", ()).unwrap()).unwrap();
    assert_eq!(manifest["kind"], "bitwarden-pm");
    drop(probe);
    let config = WasmProviderConfig {
        id: fixture_provider_id(server.port),
        name: "Fixture".into(),
        kind: "bitwarden-pm".into(),
        wasm_path: wasm.display().to_string(),
        wasm_bytes,
        // The hostname gates HTTP destinations; the URL also grants the
        // ephemeral fixture port in the worker's Landlock ruleset.
        allowed_hosts: vec!["127.0.0.1".into(), server.url.clone()],
        wasm_memory_limit_mib: Default::default(),
        allowed_paths: vec![],
        allowed_files: vec![],
        options: HashMap::from([
            ("email".into(), json!(EMAIL)),
            ("base_url".into(), json!(server.url)),
            (
                "device_id".into(),
                json!("00000000-0000-0000-0000-000000000001"),
            ),
        ]),
        offline_cache,
        cache: Default::default(),
        tls_mode: rosec_core::config::TlsMode::Bundled,
        tls_mode_probe: rosec_core::config::TlsMode::Bundled,
        unlock_timeout_secs: 30,
    };
    if offline_cache {
        crate::enrollment::fixture_provider(config)
    } else {
        WasmProvider::new(config).unwrap()
    }
}

async fn unlock(provider: &WasmProvider) {
    provider
        .unlock(UnlockInput::Password(Zeroizing::new(PASSWORD.to_owned())))
        .await
        .unwrap();
    assert_accessible(provider).await;
}

async fn unlocked(server: &Server) -> WasmProvider {
    let provider = fixture_provider(server, false);
    unlock(&provider).await;
    provider
}

async fn assert_accessible(provider: &WasmProvider) {
    assert!(!provider.status().await.unwrap().locked);
    let secret = provider
        .get_secret_attr("fixture-item", "password")
        .await
        .unwrap();
    assert_eq!(secret.as_slice(), b"fixture-secret");
}

#[test]
#[ignore = "requires the compiled Bitwarden PM WASM guest; run in provider CI"]
fn bitwarden_sync_online_auth_survives_unavailable_enrollment_storage() {
    crate::cache::tests::with_tmp_home(|| {
        tokio::runtime::Runtime::new().unwrap().block_on(async {
            let (login, sync) = fixture();
            let root = crate::cache::data_directory().unwrap();
            let restore_root = root.clone();
            let saved = Arc::new(std::sync::OnceLock::<(
                crate::enrollment::Enrollment,
                [u8; 32],
            )>::new());
            let checking = Arc::clone(&saved);
            let mut steps = initial_steps(login, &sync);
            steps.push_back(sync_step(Reply::Json(401, json!({}))));
            steps.push_back(refresh_step(Reply::JsonAfter(
                400,
                json!({"error":"invalid_grant"}),
                Box::new(move |_| {
                    // Repair the owner before the host has received the rejection.
                    std::fs::remove_file(restore_root.join("enrollments")).unwrap();
                    std::fs::rename(
                        restore_root.join("saved-enrollments"),
                        restore_root.join("enrollments"),
                    )
                    .unwrap();
                    let (owner, tag) = checking.get().unwrap();
                    assert!(owner.require_active(*tag).is_err());
                    assert!(owner.authorization().is_err());
                }),
            )));
            let server = Server::new(steps);
            let existing = build_fixture_provider(&server, true);
            let owner = existing.slot_owner().unwrap();
            let (rev, epoch) = owner.authorization().unwrap();
            let slot = crate::cache::login_slot::LoginSlot::wrap(
                &owner.binding,
                &[1; 32],
                b"linux",
                crate::cache::derive_cache_key(&[1; 32], PASSWORD, &owner.cache_id).unwrap(),
                "id".into(),
                "PAM".into(),
            )
            .unwrap();
            let tag = slot.tag;
            owner.save_slot(rev, epoch, slot).unwrap();
            saved.set((owner.clone(), tag)).unwrap();
            let pending = owner.authorization().unwrap();
            std::fs::rename(root.join("enrollments"), root.join("saved-enrollments")).unwrap();
            std::fs::write(root.join("enrollments"), "unavailable").unwrap();
            let mut provider = build_fixture_provider(&server, true);
            let receipt = provider
                .logout_enrollment()
                .expect("degraded logout identity");
            assert_eq!(
                receipt.identity(),
                existing.logout_enrollment().unwrap().identity()
            );
            provider.readiness_probes.clear();
            assert!(!provider.capabilities().contains(&Capability::LoginPassword));
            assert!(!provider.offline_cache_enabled());
            provider.capabilities = &[Capability::Sync, Capability::OfflineCache];
            unlock(&provider).await;
            let vault =
                crate::cache::store_file_path(provider.cache_id(), crate::cache::StoreKind::Vault)
                    .unwrap();
            assert!(!vault.exists());
            assert!(matches!(
                provider.sync().await,
                Err(ProviderError::AuthFailed)
            ));
            drop(provider);
            let restarted = build_fixture_provider(&server, true);
            assert!(restarted.slot_owner().unwrap().require_active(tag).is_err());
            assert!(owner.remove_slot(pending.0, Some(pending.1)).is_err());
        });
    });
}

#[test]
#[ignore = "requires the compiled Bitwarden PM WASM guest; run in provider CI"]
fn bitwarden_sync_enrollment_requires_fresh_primary_authentication() {
    use rosec_core::LoginPasswordSlotAction;

    crate::cache::tests::with_tmp_home(|| {
        tokio::runtime::Runtime::new().unwrap().block_on(async {
            let (login, sync) = fixture();
            let mut steps = initial_steps(login.clone(), &sync);
            steps.push_back(Step {
                path: "/identity/accounts/prelogin",
                body_contains: EMAIL,
                reply: Reply::Json(200, json!({"kdf": 0, "kdfIterations": 1})),
            });
            steps.push_back(Step {
                path: "/identity/connect/token",
                body_contains: "grant_type=password",
                reply: Reply::Json(400, json!({"error": "invalid_grant"})),
            });
            steps.extend(initial_steps(login.clone(), &sync));
            steps.extend(initial_steps(login, &sync));

            let server = Server::new(steps);
            let provider = fixture_provider(&server, true);
            let published = Arc::new(AtomicBool::new(false));
            let unlocked = Arc::clone(&published);
            let locked = Arc::clone(&published);
            provider
                .set_event_callbacks(ProviderCallbacks {
                    on_unlocked: Some(Arc::new(move || unlocked.store(true, Ordering::SeqCst))),
                    on_locked: Some(Arc::new(move || locked.store(false, Ordering::SeqCst))),
                    ..Default::default()
                })
                .unwrap();
            unlock(&provider).await;
            assert!(published.load(Ordering::SeqCst));
            let action = LoginPasswordSlotAction::Enroll;
            assert!(
                provider
                    .authenticate_login_password_slot(
                        UnlockInput::Password("incorrect".to_owned().into()),
                        action
                    )
                    .await
                    .is_err()
            );
            assert!(!published.load(Ordering::SeqCst));
            assert!(provider.status().await.unwrap().locked);
            assert!(provider.login_password_slot().unwrap().is_none());

            unlock(&provider).await;
            provider.lock().await.unwrap();
            let grant = provider
                .authenticate_login_password_slot(
                    UnlockInput::Password(PASSWORD.to_owned().into()),
                    action,
                )
                .await
                .unwrap();
            provider
                .enroll_login_password(grant, "linux-password".to_owned().into(), "PAM".into())
                .await
                .unwrap();
        });
    });
}

#[test]
#[ignore = "requires the compiled Bitwarden PM WASM guest; run in provider CI"]
fn bitwarden_sync_primary_unlock_rechecks_owner_after_authentication() {
    crate::cache::tests::with_tmp_home(|| {
        tokio::runtime::Runtime::new().unwrap().block_on(async {
            let (login, sync) = fixture();
            let mut steps = initial_steps(login, &sync);
            let config = std::path::PathBuf::from(std::env::var_os("XDG_DATA_HOME").unwrap())
                .join("fixture.toml");
            steps.back_mut().unwrap().reply = Reply::JsonAfter(
                200,
                sync,
                Box::new(move |port| {
                    assert!(
                        crate::enrollment::detach(&config, &fixture_provider_id(port))
                            .unwrap()
                            .is_some()
                    );
                }),
            );
            let server = Server::new(steps);
            let provider = fixture_provider(&server, true);
            assert!(
                provider
                    .unlock(UnlockInput::Password(PASSWORD.to_owned().into()))
                    .await
                    .is_err()
            );
            assert!(provider.status().await.unwrap().locked);
        });
    });
}

#[test]
#[ignore = "requires the compiled Bitwarden PM WASM guest; run in provider CI"]
fn bitwarden_sync_primary_offline_unlock_fails_after_detach() {
    use std::future::{Future, poll_fn};
    use std::task::Poll;

    crate::cache::tests::with_tmp_home(|| {
        tokio::runtime::Runtime::new().unwrap().block_on(async {
            let (login, sync) = fixture();
            let server = Server::new(initial_steps(login, &sync));
            let mut provider = fixture_provider(&server, true);
            unlock(&provider).await;
            provider.lock().await.unwrap();
            provider.readiness_probes = vec![crate::protocol::ReadinessProbe::Tcp {
                host: "unlisted.invalid".into(),
                port: 443,
                timeout_secs: 1,
            }];
            let attempt = provider.unlock(UnlockInput::Password(PASSWORD.to_owned().into()));
            tokio::pin!(attempt);
            poll_fn(|cx| {
                assert!(attempt.as_mut().poll(cx).is_pending());
                Poll::Ready(())
            })
            .await;
            let config = std::path::PathBuf::from(std::env::var_os("XDG_DATA_HOME").unwrap())
                .join("fixture.toml");
            assert!(
                crate::enrollment::detach(&config, provider.id())
                    .unwrap()
                    .is_some()
            );
            assert!(attempt.await.is_err());
            assert!(provider.status().await.unwrap().locked);
        });
    });
}

#[tokio::test]
#[ignore = "requires the compiled Bitwarden PM WASM guest; run in provider CI"]
async fn bitwarden_sync_online_unlock_resumes_after_lock() {
    let (login, sync) = fixture();
    let mut steps = initial_steps(login.clone(), &sync);
    for (token, refresh, fallback) in [
        (
            "grant_type=refresh_token&client_id=cli&refresh_token=initial-refresh",
            Reply::Json(
                200,
                json!({
                    "access_token": "new-access", "refresh_token": "rotated-refresh"
                }),
            ),
            None,
        ),
        (
            "grant_type=refresh_token&client_id=cli&refresh_token=rotated-refresh",
            Reply::Json(400, json!({"error": "invalid_grant"})),
            Some(login),
        ),
    ] {
        steps.push_back(Step {
            path: "/identity/accounts/prelogin",
            body_contains: EMAIL,
            reply: Reply::Json(200, json!({"kdf": 0, "kdfIterations": 1})),
        });
        steps.push_back(Step {
            path: "/identity/connect/token",
            body_contains: token,
            reply: refresh,
        });
        if let Some(login) = fallback {
            steps.push_back(Step {
                path: "/identity/connect/token",
                body_contains: "grant_type=password",
                reply: Reply::Json(200, login),
            });
        }
        steps.push_back(sync_step(Reply::Json(200, sync.clone())));
    }

    let server = Server::new(steps);
    let provider = unlocked(&server).await;
    for _ in 0..2 {
        provider.lock().await.unwrap();
        assert!(provider.status().await.unwrap().locked);
        unlock(&provider).await;
    }
}

#[tokio::test]
#[ignore = "requires the compiled Bitwarden PM WASM guest; run in provider CI"]
async fn bitwarden_sync_transport_recovery() {
    let (login, sync) = fixture();
    let mut steps = initial_steps(login, &sync);
    for fault in [
        Reply::Disconnect,
        Reply::Partial,
        Reply::StallHeaders(sync.clone()),
        Reply::StallBody(sync.clone()),
        Reply::Json(429, json!({})),
        Reply::Json(503, json!({})),
    ] {
        steps.push_back(sync_step(fault));
        steps.push_back(sync_step(Reply::Json(200, sync.clone())));
    }
    let server = Server::new(steps);
    let provider = unlocked(&server).await;
    for fault in 0..6 {
        let result = provider.sync().await;
        assert!(
            matches!(result, Err(ProviderError::Unavailable(_))),
            "fault {fault}: {result:?}"
        );
        assert_accessible(&provider).await;
        assert!(provider.status().await.unwrap().cached);
        provider.sync().await.unwrap();
        assert_accessible(&provider).await;
        assert!(!provider.status().await.unwrap().cached);
    }
    provider.lock().await.unwrap();
    assert!(provider.status().await.unwrap().locked);
    assert!(matches!(
        provider.get_secret_attr("fixture-item", "password").await,
        Err(ProviderError::Locked)
    ));
}

#[tokio::test]
#[ignore = "requires the compiled Bitwarden PM WASM guest; run in provider CI"]
async fn bitwarden_sync_refresh_recovery() {
    let (login, sync) = fixture();
    let mut steps = initial_steps(login, &sync);
    for fault in [
        Reply::Disconnect,
        Reply::Partial,
        Reply::Json(429, json!({"error": "invalid_grant"})),
        Reply::Json(503, json!({"error": "invalid_grant"})),
    ] {
        steps.push_back(sync_step(Reply::Json(401, json!({}))));
        steps.push_back(refresh_step(fault));
    }
    steps.push_back(sync_step(Reply::Json(401, json!({}))));
    // Recover through the same refresh credential without another password login.
    steps.push_back(refresh_step(Reply::Json(
        200,
        json!({"access_token": "new-access"}),
    )));
    steps.push_back(sync_step(Reply::Json(200, sync)));
    let server = Server::new(steps);
    let provider = unlocked(&server).await;
    for _ in 0..4 {
        assert!(matches!(
            provider.sync().await,
            Err(ProviderError::Unavailable(_))
        ));
        assert_accessible(&provider).await;
        assert!(provider.status().await.unwrap().cached);
    }
    provider.sync().await.unwrap();
    assert_accessible(&provider).await;
    assert!(!provider.status().await.unwrap().cached);
}

#[tokio::test]
#[ignore = "requires the compiled Bitwarden PM WASM guest; run in provider CI"]
async fn bitwarden_sync_rejected_refresh_requires_unlock() {
    let (login, sync) = fixture();
    let mut steps = initial_steps(login, &sync);
    steps.push_back(sync_step(Reply::Json(401, json!({}))));
    steps.push_back(refresh_step(Reply::Json(
        400,
        json!({"error": "invalid_grant"}),
    )));
    let server = Server::new(steps);
    let provider = unlocked(&server).await;
    assert!(matches!(
        provider.sync().await,
        Err(ProviderError::AuthFailed)
    ));
    // The daemon locks on AuthFailed; verify that the provider still obeys it.
    provider.lock().await.unwrap();
    assert!(provider.status().await.unwrap().locked);
    assert!(matches!(
        provider.get_secret_attr("fixture-item", "password").await,
        Err(ProviderError::Locked)
    ));
}

#[test]
#[ignore = "requires the compiled Bitwarden PM WASM guest; run in provider CI"]
fn bitwarden_sync_remote_logout_fences_restore_before_waiting_for_cache() {
    use std::future::{Future, poll_fn};
    use std::task::Poll;

    use rosec_core::LoginPasswordSlotAction;

    crate::cache::tests::with_tmp_home(|| {
        tokio::runtime::Runtime::new().unwrap().block_on(async {
            let (login, sync) = fixture();
            let mut steps = initial_steps(login.clone(), &sync);
            steps.extend(initial_steps(login, &sync));
            let server = Server::new(steps);
            let provider = fixture_provider(&server, true);
            let grant = provider
                .authenticate_login_password_slot(
                    UnlockInput::Password(PASSWORD.to_owned().into()),
                    LoginPasswordSlotAction::Enroll,
                )
                .await
                .unwrap();
            provider
                .enroll_login_password(grant, "linux-password".to_owned().into(), "PAM".into())
                .await
                .unwrap();
            assert_accessible(&provider).await;

            let peer = fixture_provider(&server, true);
            let sync_owner = provider.slot_owner().unwrap().sync_guard().unwrap();
            assert!(peer.slot_owner().unwrap().sync_guard().is_err());
            drop(sync_owner);
            let change = peer.change_login_password(
                "linux-password".to_owned().into(),
                "replacement".to_owned().into(),
            );
            tokio::pin!(change);
            // The slot has been read and password derivation is running.
            poll_fn(|cx| {
                assert!(change.as_mut().poll(cx).is_pending());
                Poll::Ready(())
            })
            .await;
            let cache_operation = provider.cache_operation.lock().await;
            let interrupted = provider
                .slot_owner()
                .unwrap()
                .begin_session_check(None)
                .unwrap();
            let generation = provider.worker.generation();
            let machine = rosec_core::machine_key::load_or_create().unwrap();
            let key =
                crate::cache::derive_cache_key(&machine, PASSWORD, provider.cache_id()).unwrap();
            let version = SlotVersion {
                revision: provider.slot_owner().unwrap().revision().unwrap(),
                tag: provider.read_login_slot().unwrap().unwrap().tag,
            };
            let logout = provider.lock_after_remote_logout();
            tokio::pin!(logout);
            poll_fn(|cx| {
                assert!(logout.as_mut().poll(cx).is_pending());
                Poll::Ready(())
            })
            .await;

            assert!(provider.status().await.unwrap().locked);
            assert!(matches!(
                provider
                    .unlock_from_cache(generation, Some((key, version)))
                    .await,
                Err(ProviderError::Locked)
            ));
            assert!(provider.login_password_slot().unwrap().is_some());

            // A new provider has no access to the old provider's in-memory revocation.
            provider
                .slot_owner()
                .unwrap()
                .finish_session_check(interrupted)
                .unwrap();
            let restarted = fixture_provider(&server, true);
            assert!(restarted.login_password_slot().unwrap().is_some());
            let error = restarted
                .unlock_with_login_password("linux-password".to_owned().into())
                .await
                .unwrap_err();
            assert!(error.to_string().contains("Local unlock is suspended"));
            drop(restarted);

            drop(cache_operation);
            logout.await.unwrap();
            assert!(change.await.is_err());
            assert!(peer.login_password_slot().unwrap().is_none());
            assert!(provider.login_password_slot().unwrap().is_none());

            let grant = peer
                .authenticate_login_password_slot(
                    UnlockInput::Password(PASSWORD.to_owned().into()),
                    LoginPasswordSlotAction::Enroll,
                )
                .await
                .unwrap();
            peer.enroll_login_password(grant, "replacement".to_owned().into(), "PAM".into())
                .await
                .unwrap();
            provider
                .unlock_with_login_password("replacement".to_owned().into())
                .await
                .unwrap();
            assert_accessible(&provider).await;
        });
    });
}

#[test]
#[ignore = "requires the compiled Bitwarden PM WASM guest; run in provider CI"]
fn bitwarden_sync_revoked_login_password_stays_blocked_when_slot_deletion_fails() {
    use crate::cache::{self, StoreKind};
    use rosec_core::LoginPasswordSlotAction;

    cache::tests::with_tmp_home(|| {
        tokio::runtime::Runtime::new().unwrap().block_on(async {
            let (login, sync) = fixture();
            let mut steps = initial_steps(login, &sync);
            let (send, enrolled) = std::sync::mpsc::sync_channel::<(
                std::path::PathBuf,
                Arc<crate::enrollment::Enrollment>,
                [u8; 32],
            )>(1);
            steps.push_back(sync_step(Reply::Json(401, json!({}))));
            steps.push_back(refresh_step(Reply::JsonAfter(
                400,
                json!({"error": "invalid_grant"}),
                Box::new(move |_| {
                    let (slot, owner, tag) = enrolled.recv().unwrap();
                    assert!(owner.require_active(tag).is_err());
                    std::fs::rename(&slot, slot.with_extension("saved-slot")).unwrap();
                    std::fs::create_dir(slot).unwrap();
                }),
            )));
            let server = Server::new(steps);
            let provider = fixture_provider(&server, true);
            let slot = cache::store_file_path(provider.storage_id(), StoreKind::Vault)
                .unwrap()
                .with_extension("login-slots");
            let grant = provider
                .authenticate_login_password_slot(
                    UnlockInput::Password(PASSWORD.to_owned().into()),
                    LoginPasswordSlotAction::Enroll,
                )
                .await
                .unwrap();
            provider
                .enroll_login_password(grant, "linux-password".to_owned().into(), "PAM".into())
                .await
                .unwrap();

            let owner = provider.enrollment.as_ref().unwrap();
            let tag = provider.read_login_slot().unwrap().unwrap().tag;
            owner.require_active(tag).unwrap();
            send.send((slot.clone(), Arc::clone(owner), tag)).unwrap();
            assert!(matches!(
                provider.sync().await,
                Err(ProviderError::AuthFailed)
            ));
            drop(provider);
            std::fs::remove_dir(&slot).unwrap();
            std::fs::rename(slot.with_extension("saved-slot"), &slot).unwrap();
            let restarted = fixture_provider(&server, true);
            assert!(restarted.login_password_slot().unwrap().is_some());
            let error = restarted
                .unlock_with_login_password("linux-password".to_owned().into())
                .await
                .unwrap_err();
            assert!(error.to_string().contains("Local unlock is suspended"));
        });
    });
}

#[test]
#[ignore = "requires the compiled Bitwarden PM WASM guest; run in provider CI"]
fn bitwarden_sync_login_password_recovers_session_and_clears_revoked_slot() {
    crate::cache::tests::with_tmp_home(|| {
        tokio::runtime::Runtime::new().unwrap().block_on(async {
            let (login, sync) = fixture();
            let mut steps = initial_steps(login, &sync);
            steps.push_back(sync_step(Reply::Json(401, json!({}))));
            steps.push_back(refresh_step(Reply::Json(
                200,
                json!({"access_token": "fresh"}),
            )));
            steps.push_back(sync_step(Reply::Json(200, sync)));
            steps.push_back(sync_step(Reply::Json(401, json!({}))));
            steps.push_back(refresh_step(Reply::Json(
                400,
                json!({"error": "invalid_grant"}),
            )));
            let server = Server::new(steps);

            let provider = fixture_provider(&server, true);
            let grant = provider
                .authenticate_login_password_slot(
                    UnlockInput::Password(PASSWORD.to_owned().into()),
                    rosec_core::LoginPasswordSlotAction::Enroll,
                )
                .await
                .unwrap();
            provider
                .enroll_login_password(grant, "linux-password".to_owned().into(), "PAM".into())
                .await
                .unwrap();
            drop(provider);

            let provider = fixture_provider(&server, true);
            provider
                .unlock_with_login_password("linux-password".to_owned().into())
                .await
                .unwrap();
            assert!(provider.status().await.unwrap().cached);
            assert_accessible(&provider).await;
            provider.sync().await.unwrap();
            assert!(!provider.status().await.unwrap().cached);
            assert_accessible(&provider).await;

            assert!(matches!(
                provider.sync().await,
                Err(ProviderError::AuthFailed)
            ));
            assert!(provider.login_password_slot().unwrap().is_none());
        });
    });
}

fn secrets_manager_sync_steps(value: &str) -> VecDeque<Step> {
    let mut mac = Hmac::<Sha256>::new_from_slice(b"bitwarden-accesstoken").unwrap();
    mac.update(&[0; 16]);
    let mut token_key = [0; 64];
    hkdf::Hkdf::<Sha256>::from_prk(&mac.finalize().into_bytes())
        .unwrap()
        .expand(b"sm-access-token", &mut token_key)
        .unwrap();
    let org_key = [42; 64];
    let payload = json!({"encryptionKey": STANDARD.encode(org_key)});
    VecDeque::from([
        Step {
            path: "/api/alive",
            body_contains: "",
            reply: Reply::Json(200, json!(null)),
        },
        Step {
            path: "/identity/connect/token",
            body_contains: "client_secret=fixture-machine-token",
            reply: Reply::Json(
                200,
                json!({
                    "access_token": "fixture-bearer",
                    "expires_in": 3600,
                    "encrypted_payload": encrypt(&token_key, payload.to_string().as_bytes()),
                }),
            ),
        },
        Step {
            path: "/api/organizations/fixture-org/secrets",
            body_contains: "",
            reply: Reply::Json(200, json!({"secrets": [{"id": "fixture-secret"}]})),
        },
        Step {
            path: "/api/secrets/get-by-ids",
            body_contains: "fixture-secret",
            reply: Reply::Json(
                200,
                json!({"data": [{
                    "id": "fixture-secret",
                    "key": encrypt(&org_key, b"Fixture SM secret"),
                    "value": encrypt(&org_key, value.as_bytes()),
                }]}),
            ),
        },
        Step {
            path: "/api/organizations/fixture-org/projects",
            body_contains: "",
            reply: Reply::Json(200, json!({"data": []})),
        },
    ])
}

#[test]
#[ignore = "requires the compiled Bitwarden SM WASM guest; run in provider CI"]
fn bitwarden_sm_offline_restores_latest_sync_and_revokes_on_disable() {
    use rosec_core::LoginPasswordSlotAction;

    crate::cache::tests::with_tmp_home(|| {
        tokio::runtime::Runtime::new().unwrap().block_on(async {
            let mut steps = secrets_manager_sync_steps("initial");
            steps.extend(secrets_manager_sync_steps("updated"));
            let server = Server::new(steps);
            let url = server.url.clone();
            let root = tempfile::tempdir().unwrap();
            let config_path = root.path().join("config.toml");
            let config_text = |offline_cache| format!(
                "[[provider]]\nid='sm-fixture'\nkind='bitwarden-sm'\noffline_cache={offline_cache}\n[provider.options]\norganization_id='fixture-org'\nserver_url='{url}'\n"
            );
            std::fs::write(&config_path, config_text(true)).unwrap();
            let wasm_path = Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../rosec-bitwarden-sm/target/wasm32-wasip1/release/rosec_bitwarden_sm.wasm");
            let wasm_bytes = Arc::new(std::fs::read(&wasm_path).unwrap());
            let mut probe = extism::Plugin::new(wasm_bytes.as_slice(), [], true).unwrap();
            probe.call::<_, Vec<u8>>("plugin_manifest", ()).unwrap();
            drop(probe);
            let open = || {
                let mut config = rosec_core::config_load::load(&config_path).unwrap().config;
                crate::enrollment::reconcile(&config_path, &mut config).unwrap();
                let entry = &config.provider[0];
                WasmProvider::new_for_config(
                    WasmProviderConfig {
                        id: entry.id.clone(),
                        name: "SM fixture".into(),
                        kind: entry.kind.clone(),
                        wasm_path: wasm_path.display().to_string(),
                        wasm_bytes: Arc::clone(&wasm_bytes),
                        allowed_hosts: vec!["127.0.0.1".into(), url.clone()],
                        wasm_memory_limit_mib: Default::default(),
                        allowed_paths: vec![],
                        allowed_files: vec![],
                        options: crate::policy::guest_options_for_entry(entry),
                        offline_cache: entry.offline_cache,
                        cache: Default::default(),
                        tls_mode: rosec_core::config::TlsMode::Bundled,
                        tls_mode_probe: rosec_core::config::TlsMode::Bundled,
                        unlock_timeout_secs: 30,
                    },
                    &config_path,
                    entry,
                )
                .unwrap()
            };
            let provider = open();
            let token = format!(
                "0.00000000-0000-0000-0000-000000000001.fixture-machine-token:{}",
                STANDARD.encode([0; 16]),
            );
            let grant = provider
                .authenticate_login_password_slot(
                    UnlockInput::WithRegistration {
                        password: PASSWORD.to_owned().into(),
                        registration_fields: HashMap::from([("access_token".into(), token.into())]),
                    },
                    LoginPasswordSlotAction::Enroll,
                )
                .await
                .unwrap();
            provider
                .enroll_login_password(grant, "linux-password".to_owned().into(), "PAM".into())
                .await
                .unwrap();
            provider.sync().await.unwrap();
            let cache_id = provider.cache_id().to_owned();
            let registered_token = provider.enrollment.as_ref().unwrap()
                .registration().unwrap().unwrap().salt;
            {
                let key = provider.cache_key.lock().unwrap();
                let (encoded, _) = crate::cache::read_cache_file(
                    &cache_id, key.as_ref().unwrap(), crate::cache::DEFAULT_MAX_CACHE_AGE,
                ).unwrap().unwrap();
                let payload = String::from_utf8(STANDARD.decode(encoded.as_slice()).unwrap()).unwrap();
                assert!(!payload.contains("fixture-machine-token"));
                assert!(!payload.contains("fixture-bearer"));
            }
            drop(provider);
            drop(server);

            let offline = open();
            assert!(offline.unlock_with_login_password("wrong".to_owned().into()).await.is_err());
            offline.unlock_with_login_password("linux-password".to_owned().into()).await.unwrap();
            assert_eq!(
                offline.get_secret_attr("fixture-secret", "password").await.unwrap().as_slice(),
                b"updated",
            );
            assert!(offline.status().await.unwrap().cached);
            drop(offline);

            std::fs::write(&config_path, config_text(false)).unwrap();
            let disabled = open();
            assert!(!disabled.capabilities().contains(&Capability::LoginPassword));
            assert!(!crate::cache::store_file_path(&cache_id, crate::cache::StoreKind::Vault)
                .unwrap().exists());
            drop(disabled);

            std::fs::write(&config_path, config_text(true)).unwrap();
            let reenabled = open();
            assert_eq!(
                reenabled.enrollment.as_ref().unwrap().registration().unwrap().unwrap().salt,
                registered_token,
            );
            assert!(reenabled.login_password_slot().unwrap().is_none());
            assert!(reenabled.unlock_with_login_password("linux-password".to_owned().into())
                .await.is_err());
        });
    });
}
