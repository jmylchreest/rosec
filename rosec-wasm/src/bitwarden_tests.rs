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
const REVISION_PATH: &str = "/api/accounts/revision-date";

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

fn revision(status: u16, body: Value) -> Step {
    Step {
        path: REVISION_PATH,
        body_contains: "",
        reply: Reply::Json(status, body),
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
                if step.path == REVISION_PATH {
                    assert!(header.starts_with("GET "));
                    assert!(
                        header.lines().any(|line| {
                            line.split_once(':').is_some_and(|(name, value)| {
                                name.eq_ignore_ascii_case("authorization")
                                    && value.trim() == "Bearer initial-access"
                            })
                        }),
                        "expected authenticated revision request"
                    );
                }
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

fn age_current_snapshot(provider: &WasmProvider, age: Duration) {
    // Keep the snapshot current with the last sync so only its age forces renewal.
    let written = SystemTime::now() - age;
    *provider.last_sync_time.lock().unwrap() = Some(written.into());
    *provider.last_cache_write.lock().unwrap() = Some(written);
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
fn bitwarden_sync_disabled_remember_clears_legacy_record_on_unlock_and_detach() {
    crate::cache::tests::with_tmp_home(|| {
        tokio::runtime::Runtime::new().unwrap().block_on(async {
            let (login, sync) = fixture();
            let server = Server::new(initial_steps(login, &sync));
            let provider = fixture_provider(&server, true);
            let auth_path =
                |id| crate::cache::store_file_path(id, crate::cache::StoreKind::Auth).unwrap();
            let legacy = auth_path(provider.id());
            let scoped = auth_path(provider.storage_id());
            let unrelated = auth_path("another-provider");
            for file in [&legacy, &scoped, &unrelated] {
                std::fs::create_dir_all(file.parent().unwrap()).unwrap();
                std::fs::write(file, b"fixture").unwrap();
            }
            unlock(&provider).await;
            assert!(!legacy.exists());
            assert!(!scoped.exists());
            assert!(unrelated.exists());
            let config = std::path::PathBuf::from(std::env::var_os("XDG_DATA_HOME").unwrap())
                .join("fixture.toml");
            std::fs::write(&legacy, b"fixture").unwrap();
            std::fs::write(&scoped, b"fixture").unwrap();
            crate::enrollment::detach(&config, provider.id())
                .unwrap()
                .unwrap();
            assert!(!legacy.exists());
            assert!(!scoped.exists());
            assert!(unrelated.exists());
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
            // --force supplies registration fields. A cached unlock cannot
            // confirm them or replace the saved credentials.
            let registration = UnlockInput::WithRegistration {
                password: PASSWORD.to_owned().into(),
                registration_fields: HashMap::from([
                    ("client_id".into(), "replacement-id".to_owned().into()),
                    (
                        "client_secret".into(),
                        "replacement-secret".to_owned().into(),
                    ),
                ]),
            };
            assert!(matches!(
                provider.unlock(registration).await,
                Err(ProviderError::Unavailable(_))
            ));
            assert!(provider.status().await.unwrap().locked);
            unlock(&provider).await;
            provider.lock().await.unwrap();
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

#[test]
#[ignore = "requires the compiled Bitwarden PM WASM guest; run in provider CI"]
fn bitwarden_sync_waits_for_snapshot_publication() {
    crate::cache::tests::with_tmp_home(|| {
        tokio::runtime::Runtime::new().unwrap().block_on(async {
            let (login, sync) = fixture();
            let mut steps = initial_steps(login, &sync);
            steps.push_back(sync_step(Reply::Json(200, sync)));
            let server = Server::new(steps);
            let provider = fixture_provider(&server, true);
            unlock(&provider).await;

            let owner = provider.slot_owner().unwrap();
            let key = crate::cache::login_slot::key_id(
                provider.cache_key.lock().unwrap().as_ref().unwrap(),
            );
            let revision = SnapshotRevision::Sync(owner.revision().unwrap());
            let mut refresh = provider.sync();
            owner
                .publish_snapshot(key, revision, || {
                    use futures_util::FutureExt;
                    assert!(refresh.as_mut().now_or_never().is_none());
                    Ok(())
                })
                .unwrap();
            refresh.await.unwrap();
            assert_accessible(&provider).await;
        });
    });
}

#[test]
#[ignore = "requires the compiled Bitwarden PM WASM guest; run in provider CI"]
fn bitwarden_sync_account_revision() {
    crate::cache::tests::with_tmp_home(|| {
        tokio::runtime::Runtime::new().unwrap().block_on(async {
            let (login, sync) = fixture();
            let mut steps = initial_steps(login, &sync);
            // Both dates predate the local sync. Even a 1 ms server change counts.
            let initial = 1_700_000_000_000_u64;
            let changed = initial + 1;
            steps.extend([
                revision(200, json!(initial)),
                sync_step(Reply::Json(200, sync.clone())),
                revision(200, json!(initial)),
                revision(200, json!(changed)),
                sync_step(Reply::Json(503, json!({}))),
                revision(200, json!(changed)),
                sync_step(Reply::Json(200, sync.clone())),
                revision(200, json!(changed)),
                revision(200, Value::Null),
                revision(404, json!(changed)),
                sync_step(Reply::Json(200, sync.clone())),
                revision(200, json!(changed)),
                sync_step(Reply::Json(200, sync.clone())),
                revision(401, json!({})),
                sync_step(Reply::Json(401, json!({}))),
                refresh_step(Reply::Json(200, json!({"access_token": "new-access"}))),
                sync_step(Reply::Json(200, sync)),
            ]);
            let server = Server::new(steps);
            let provider = fixture_provider(&server, true);
            unlock(&provider).await;

            // The first poll establishes a baseline only after a full sync.
            assert!(provider.check_remote_changed().await.unwrap());
            provider.sync().await.unwrap();
            let written = provider.status().await.unwrap().last_cache_write.unwrap();
            assert!(!provider.check_remote_changed().await.unwrap());
            assert_eq!(
                provider.status().await.unwrap().last_cache_write,
                Some(written)
            );

            assert!(provider.check_remote_changed().await.unwrap());
            assert!(matches!(
                provider.sync().await,
                Err(ProviderError::Unavailable(_))
            ));
            assert!(provider.check_remote_changed().await.unwrap());
            provider.sync().await.unwrap();
            assert!(!provider.check_remote_changed().await.unwrap());

            // Invalid or unsupported replies must fall back to a full sync.
            assert!(provider.check_remote_changed().await.unwrap());
            assert!(provider.check_remote_changed().await.unwrap());

            // Renewal takes priority over polling an unchanged revision.
            age_current_snapshot(&provider, provider.config.cache.max_age() / 2);
            assert!(provider.check_remote_changed().await.unwrap());
            provider.sync().await.unwrap();

            // A forced sync without a probe needs a new baseline.
            assert!(provider.check_remote_changed().await.unwrap());
            provider.sync().await.unwrap();

            // A 401 leaves credential refresh to the existing full sync path.
            assert!(provider.check_remote_changed().await.unwrap());
            provider.sync().await.unwrap();
            assert_accessible(&provider).await;
        });
    });
}

#[tokio::test]
#[ignore = "requires the compiled Bitwarden PM WASM guest; run in provider CI"]
async fn bitwarden_sync_revision_remembers_a_busy_notification() {
    use crate::protocol::{NotificationAction, NotificationActionKind, NotificationFrame};
    let (login, sync) = fixture();
    let mut steps = initial_steps(login, &sync);
    let unchanged = || revision(200, json!(1_700_000_000_000_u64));
    steps.extend([
        unchanged(),
        sync_step(Reply::Json(200, sync)),
        unchanged(),
        unchanged(),
    ]);
    let server = Server::new(steps);
    let provider = unlocked(&server).await;
    assert!(provider.check_remote_changed().await.unwrap());
    provider.sync().await.unwrap();
    assert!(!provider.check_remote_changed().await.unwrap());

    // The service can coalesce the notification with an in-flight check.
    let action: NotificationAction = provider
        .worker
        .call(|plugin| {
            call_guest_json(
                plugin,
                "parse_notification",
                &NotificationFrame {
                    text: r#"{"target":"ReceiveMessage","arguments":[{"type":0}]}"#.into(),
                },
            )
        })
        .await
        .unwrap();
    assert_eq!(action.action, NotificationActionKind::Sync);
    assert!(provider.check_remote_changed().await.unwrap());
}

#[test]
#[ignore = "requires the compiled Bitwarden PM WASM guest; run in provider CI"]
fn bitwarden_sync_revision_retries_failed_cache_write() {
    crate::cache::tests::with_tmp_home(|| {
        tokio::runtime::Runtime::new().unwrap().block_on(async {
            let (login, sync) = fixture();
            let mut steps = initial_steps(login, &sync);
            let unchanged = || revision(200, json!(1_700_000_000_000_u64));
            steps.extend([
                unchanged(),
                sync_step(Reply::Json(200, sync.clone())),
                sync_step(Reply::Json(200, sync)),
            ]);
            let server = Server::new(steps);
            let mut provider = fixture_provider(&server, true);
            provider.config.cache.max_age_days = 0;
            unlock(&provider).await;
            assert!(provider.check_remote_changed().await.unwrap());

            // Block atomic replacement without changing the previous write time.
            let path =
                crate::cache::store_file_path(provider.cache_id(), crate::cache::StoreKind::Vault)
                    .unwrap();
            let previous = path.with_extension("previous");
            std::fs::rename(&path, &previous).unwrap();
            std::fs::create_dir(&path).unwrap();
            provider.sync().await.unwrap();
            std::fs::remove_dir(&path).unwrap();
            std::fs::rename(&previous, &path).unwrap();
            let written = provider.status().await.unwrap().last_cache_write.unwrap();
            assert!(provider.check_remote_changed().await.unwrap());
            provider.sync().await.unwrap();
            assert!(provider.status().await.unwrap().last_cache_write.unwrap() > written);
        });
    });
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
                .finish_session_check(
                    interrupted,
                    crate::enrollment::SessionCheckOutcome::Confirmed,
                )
                .unwrap();
            let restarted = fixture_provider(&server, true);
            assert!(restarted.login_password_slot().unwrap().is_some());
            let error = restarted
                .unlock_with_login_password("linux-password".to_owned().into())
                .await
                .unwrap_err();
            assert!(matches!(error.kind(), ProviderError::LocalUnlockSuspended));
            assert!(!restarted.login_password_slot_active().unwrap());
            drop(restarted);

            drop(cache_operation);
            logout.await.unwrap();
            assert!(change.await.is_err());
            assert!(peer.login_password_slot().unwrap().is_none());
            assert!(provider.login_password_slot().unwrap().is_none());
            assert!(matches!(
                peer.login_password_recovery().unwrap(),
                rosec_core::LoginPasswordRecovery::Enrolled(_)
            ));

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
fn bitwarden_sync_rejected_refresh_blocks_enrollment_during_and_after_sync() {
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
fn bitwarden_sync_rejected_refresh_restores_existing_enrollment_after_sign_in() {
    crate::cache::tests::with_tmp_home(|| {
        tokio::runtime::Runtime::new().unwrap().block_on(async {
            let (login, sync) = fixture();
            let mut steps = initial_steps(login.clone(), &sync);
            steps.push_back(sync_step(Reply::Json(401, json!({}))));
            steps.push_back(refresh_step(Reply::Json(
                200,
                json!({"access_token": "fresh"}),
            )));
            steps.push_back(sync_step(Reply::Json(200, sync.clone())));
            steps.push_back(sync_step(Reply::Json(401, json!({}))));
            steps.push_back(refresh_step(Reply::Json(
                400,
                json!({"error": "invalid_grant"}),
            )));
            steps.extend(initial_steps(login, &sync));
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
            let original_slot = provider.login_password_slot().unwrap().unwrap();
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
            provider.lock().await.unwrap();
            drop(provider);

            let restarted = fixture_provider(&server, true);
            assert_eq!(
                restarted.login_password_slot().unwrap(),
                Some(original_slot.clone())
            );
            assert!(matches!(
                restarted
                    .unlock_with_login_password("linux-password".to_owned().into())
                    .await,
                Err(ProviderError::LocalUnlockSuspended)
            ));
            restarted
                .unlock(UnlockInput::Password(PASSWORD.to_owned().into()))
                .await
                .unwrap();
            assert!(restarted.login_password_slot_active().unwrap());
            assert_eq!(
                restarted.login_password_slot().unwrap(),
                Some(original_slot)
            );
            drop(restarted);

            let restarted = fixture_provider(&server, true);
            restarted
                .unlock_with_login_password("linux-password".to_owned().into())
                .await
                .unwrap();
            assert_accessible(&restarted).await;
        });
    });
}

#[test]
#[ignore = "requires the compiled Bitwarden SM WASM guest; run in provider CI"]
fn bitwarden_sm_offline_requires_scoped_host_opt_in() {
    use crate::protocol::ExportCacheResponse;

    crate::cache::tests::with_tmp_home(|| {
        let fixture = SecretsManagerFixture::new("https://sm.example.test");
        let mut guest = extism::Plugin::new(fixture.wasm_bytes.as_slice(), [], true).unwrap();
        // A legacy host forwards user options but supplies no cache policy in the ABI.
        let legacy_init = json!({
            "provider_id": "sm-fixture", "provider_name": "SM fixture",
            "options": {"organization_id": "fixture-org", "scoped_sm_cache": true, "offline_cache": true}
        });
        let response: InitResponse = call_guest_json(&mut guest, "init", &legacy_init).0.unwrap();
        assert!(response.ok);
        assert!(!query_capabilities(&mut guest, "sm-fixture").contains(&Capability::OfflineCache));
        let export: ExportCacheResponse = call_guest_json_no_input(&mut guest, "export_cache")
            .0
            .unwrap();
        assert!(matches!(export.error_kind, Some(ErrorKind::NotSupported)));
        let restore: SimpleResponse =
            call_guest_json(&mut guest, "restore_cache", &json!({ "blob_b64": "" }))
                .0
                .unwrap();
        assert!(matches!(restore.error_kind, Some(ErrorKind::NotSupported)));
        drop(guest);

        let scoped = fixture.open();
        assert!(scoped.offline_cache_enabled());
        let unscoped = WasmProvider::new(scoped.config.clone()).unwrap();
        assert!(!unscoped.capabilities().contains(&Capability::OfflineCache));
        assert!(!unscoped.offline_cache_enabled());
        tokio::runtime::Runtime::new().unwrap().block_on(async {
            for (provider, enabled) in [(&scoped, true), (&unscoped, false)] {
                provider.worker.invalidate();
                let caps: CapabilitiesResponse = provider
                    .worker
                    .call_json_no_input("capabilities")
                    .await
                    .unwrap();
                assert_eq!(
                    caps.capabilities.iter().any(|cap| cap == "offline_cache"),
                    enabled
                );
            }
        });

        fixture.configure_cache(false);
        let disabled = fixture.open();
        assert!(disabled.enrollment.is_some());
        assert!(!disabled.capabilities().contains(&Capability::OfflineCache));
    });
}

fn secrets_manager_ready() -> Step {
    Step {
        path: "/api/alive",
        body_contains: "",
        reply: Reply::Json(200, json!(null)),
    }
}

fn secrets_manager_login(status: u16, body: Value) -> Step {
    Step {
        path: "/identity/connect/token",
        body_contains: "client_secret=fixture-machine-token",
        reply: Reply::Json(status, body),
    }
}

fn secrets_manager_sync_steps(value: &str, expires_in: u64) -> VecDeque<Step> {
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
        secrets_manager_ready(),
        secrets_manager_login(
            200,
            json!({
                "access_token": "fixture-bearer",
                "expires_in": expires_in,
                "encrypted_payload": encrypt(&token_key, payload.to_string().as_bytes()),
            }),
        ),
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

struct SecretsManagerFixture {
    config_dir: tempfile::TempDir,
    url: String,
    wasm_path: std::path::PathBuf,
    wasm_bytes: Arc<Vec<u8>>,
}

impl SecretsManagerFixture {
    fn new(url: &str) -> Self {
        let wasm_path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../rosec-bitwarden-sm/target/wasm32-wasip1/release/rosec_bitwarden_sm.wasm");
        let wasm_bytes = Arc::new(std::fs::read(&wasm_path).unwrap());
        let mut probe = extism::Plugin::new(wasm_bytes.as_slice(), [], true).unwrap();
        probe.call::<_, Vec<u8>>("plugin_manifest", ()).unwrap();
        drop(probe);
        let fixture = Self {
            config_dir: tempfile::tempdir().unwrap(),
            url: url.to_owned(),
            wasm_path,
            wasm_bytes,
        };
        fixture.configure_cache(true);
        fixture
    }

    fn configure_cache(&self, offline_cache: bool) {
        let config = format!(
            "[[provider]]\nid='sm-fixture'\nkind='bitwarden-sm'\noffline_cache={offline_cache}\n[provider.options]\norganization_id='fixture-org'\nserver_url='{}'\n",
            self.url
        );
        std::fs::write(self.config_dir.path().join("config.toml"), config).unwrap();
    }

    fn open(&self) -> WasmProvider {
        let config_path = self.config_dir.path().join("config.toml");
        let mut config = rosec_core::config_load::load(&config_path).unwrap().config;
        crate::enrollment::tests::reconcile(&config_path, &mut config).unwrap();
        let entry = &config.provider[0];
        WasmProvider::new_for_config(
            WasmProviderConfig {
                id: entry.id.clone(),
                name: "SM fixture".into(),
                kind: entry.kind.clone(),
                wasm_path: self.wasm_path.display().to_string(),
                wasm_bytes: Arc::clone(&self.wasm_bytes),
                allowed_hosts: vec!["127.0.0.1".into(), self.url.clone()],
                wasm_memory_limit_mib: Default::default(),
                allowed_paths: vec![],
                allowed_files: vec![],
                options: crate::policy::guest_options_for_entry(entry),
                offline_cache: entry.offline_cache_enabled(),
                cache: Default::default(),
                tls_mode: rosec_core::config::TlsMode::Bundled,
                tls_mode_probe: rosec_core::config::TlsMode::Bundled,
                unlock_timeout_secs: 30,
            },
            &config_path,
            entry,
        )
        .unwrap()
    }
}

async fn enroll_secrets_manager(fixture: &SecretsManagerFixture) -> WasmProvider {
    let provider = fixture.open();
    let grant = provider
        .authenticate_login_password_slot(
            secrets_manager_registration(),
            rosec_core::LoginPasswordSlotAction::Enroll,
        )
        .await
        .unwrap();
    provider
        .enroll_login_password(grant, "linux-password".to_owned().into(), "PAM".into())
        .await
        .unwrap();
    provider
}

fn secrets_manager_registration() -> UnlockInput {
    secrets_manager_registration_with(PASSWORD, "fixture-machine-token")
}

fn secrets_manager_registration_with(password: &str, client_secret: &str) -> UnlockInput {
    let token = format!(
        "0.00000000-0000-0000-0000-000000000001.{client_secret}:{}",
        STANDARD.encode([0; 16]),
    );
    UnlockInput::WithRegistration {
        password: password.to_owned().into(),
        registration_fields: HashMap::from([("access_token".into(), token.into())]),
    }
}

#[test]
#[ignore = "requires the compiled Bitwarden SM WASM guest; run in provider CI"]
fn bitwarden_sm_offline_optional_health_route_allows_online_unlock_and_sync() {
    crate::cache::tests::with_tmp_home(|| {
        tokio::runtime::Runtime::new().unwrap().block_on(async {
            for cache_enabled in [false, true] {
                let mut steps = VecDeque::new();
                for value in ["initial", "updated"] {
                    let mut sync = secrets_manager_sync_steps(value, 3600);
                    if cache_enabled {
                        sync[0].reply = Reply::Json(404, json!({}));
                    } else {
                        sync.pop_front(); // Online-only operations go straight to Bitwarden.
                    }
                    steps.extend(sync);
                }
                let server = Server::new(steps);
                let fixture = SecretsManagerFixture::new(&server.url);
                fixture.configure_cache(cache_enabled);
                let provider = fixture.open();
                provider
                    .unlock(secrets_manager_registration())
                    .await
                    .unwrap();
                provider.sync().await.unwrap();
                assert!(!provider.status().await.unwrap().cached);
                assert_eq!(
                    provider
                        .get_secret_attr("fixture-secret", "password")
                        .await
                        .unwrap()
                        .as_slice(),
                    b"updated"
                );
            }
        });
    });
}

#[test]
#[ignore = "requires the compiled Bitwarden SM WASM guest; run in provider CI"]
fn bitwarden_sm_offline_disabled_allows_online_unlock_when_owner_cannot_be_replaced() {
    use std::os::unix::fs::PermissionsExt;

    crate::cache::tests::with_tmp_home(|| {
        tokio::runtime::Runtime::new().unwrap().block_on(async {
            let mut steps = VecDeque::new();
            for value in ["registration", "unlock", "sync"] {
                let mut online = secrets_manager_sync_steps(value, 3600);
                online.pop_front(); // Online-only operations skip the readiness probe.
                steps.extend(online);
            }
            let server = Server::new(steps);
            let fixture = SecretsManagerFixture::new(&server.url);
            fixture.configure_cache(false);
            let provider = fixture.open();
            provider
                .unlock(secrets_manager_registration())
                .await
                .unwrap();
            provider.lock().await.unwrap();

            let owner = provider.enrollment.as_ref().unwrap();
            let revision = owner.revision().unwrap();
            let root = crate::cache::data_directory().unwrap().join("enrollments");
            let dir = std::fs::read_dir(root)
                .unwrap()
                .next()
                .unwrap()
                .unwrap()
                .path();
            let permissions = std::fs::metadata(&dir).unwrap().permissions();
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o500)).unwrap();
            let result = async {
                provider
                    .unlock(UnlockInput::Password(PASSWORD.to_owned().into()))
                    .await?;
                provider.sync().await
            }
            .await;
            std::fs::set_permissions(dir, permissions).unwrap();

            result.unwrap();
            assert_eq!(owner.revision().unwrap(), revision);
            assert_eq!(
                provider
                    .get_secret_attr("fixture-secret", "password")
                    .await
                    .unwrap()
                    .as_slice(),
                b"sync"
            );
        });
    });
}

#[test]
#[ignore = "requires the compiled Bitwarden SM WASM guest; run in provider CI"]
fn bitwarden_sm_offline_forced_registration_revokes_only_a_verified_current_token() {
    crate::cache::tests::with_tmp_home(|| {
        tokio::runtime::Runtime::new().unwrap().block_on(async {
            let mut steps = secrets_manager_sync_steps("enrolled", 3600);
            for expected in [
                "client_secret=replacement",
                "client_secret=fixture-machine-token",
                "client_secret=fixture-machine-token",
            ] {
                let mut denial = secrets_manager_login(400, json!({"error": "invalid_client"}));
                denial.body_contains = expected;
                steps.extend([secrets_manager_ready(), denial]);
            }
            let server = Server::new(steps);
            let fixture = SecretsManagerFixture::new(&server.url);
            drop(enroll_secrets_manager(&fixture).await);
            for input in [
                secrets_manager_registration_with(PASSWORD, "replacement"),
                secrets_manager_registration_with("different passphrase", "fixture-machine-token"),
            ] {
                assert!(matches!(
                    fixture.open().unlock(input).await,
                    Err(ProviderError::AuthFailed)
                ));
                fixture
                    .open()
                    .unlock_with_login_password("linux-password".to_owned().into())
                    .await
                    .unwrap();
            }
            assert!(matches!(
                fixture.open().unlock(secrets_manager_registration()).await,
                Err(ProviderError::AuthFailed)
            ));
            let restarted = fixture.open();
            assert!(restarted.login_password_slot().unwrap().is_none());
            assert!(
                restarted
                    .unlock_with_login_password("linux-password".to_owned().into())
                    .await
                    .is_err()
            );
        });
    });
}

#[test]
#[ignore = "requires the compiled Bitwarden SM WASM guest; run in provider CI"]
fn bitwarden_sm_offline_restores_latest_sync_and_revokes_on_disable() {
    crate::cache::tests::with_tmp_home(|| {
        tokio::runtime::Runtime::new().unwrap().block_on(async {
            let mut steps = secrets_manager_sync_steps("initial", 3600);
            steps.extend(secrets_manager_sync_steps("updated", 3600));
            let server = Server::new(steps);
            let fixture = SecretsManagerFixture::new(&server.url);
            let provider = enroll_secrets_manager(&fixture).await;
            // Even if Bitwarden has no changes, the scheduler must run a full
            // sync while the previous snapshot is still usable for offline login.
            let half_life = provider.config.cache.max_age() / 2;
            age_current_snapshot(&provider, half_life);
            assert!(provider.check_remote_changed().await.unwrap());
            provider.sync().await.unwrap();
            assert!(
                provider
                    .last_cache_write
                    .lock()
                    .unwrap()
                    .unwrap()
                    .elapsed()
                    .unwrap()
                    < half_life
            );
            let cache_id = provider.cache_id().to_owned();
            let registered_token = provider
                .enrollment
                .as_ref()
                .unwrap()
                .registration()
                .unwrap()
                .unwrap()
                .salt;
            {
                let key = provider.cache_key.lock().unwrap();
                let (encoded, _) = crate::cache::read_cache_file(
                    &cache_id,
                    key.as_ref().unwrap(),
                    crate::cache::DEFAULT_MAX_CACHE_AGE,
                )
                .unwrap()
                .unwrap();
                let payload = STANDARD.decode(encoded.as_slice()).unwrap();
                for credential in [b"fixture-machine-token".as_slice(), b"fixture-bearer"] {
                    assert!(
                        !payload
                            .windows(credential.len())
                            .any(|part| part == credential)
                    );
                }
            }
            drop(provider);
            drop(server);

            let offline = fixture.open();
            assert!(
                offline
                    .unlock_with_login_password("wrong".to_owned().into())
                    .await
                    .is_err()
            );
            offline
                .unlock_with_login_password("linux-password".to_owned().into())
                .await
                .unwrap();
            assert_eq!(
                offline
                    .get_secret_attr("fixture-secret", "password")
                    .await
                    .unwrap()
                    .as_slice(),
                b"updated",
            );
            assert!(offline.status().await.unwrap().cached);
            drop(offline);

            fixture.configure_cache(false);
            let disabled = fixture.open();
            assert!(!disabled.capabilities().contains(&Capability::LoginPassword));
            assert!(
                !crate::cache::store_file_path(&cache_id, crate::cache::StoreKind::Vault)
                    .unwrap()
                    .exists()
            );
            drop(disabled);

            fixture.configure_cache(true);
            let reenabled = fixture.open();
            assert_eq!(
                reenabled
                    .enrollment
                    .as_ref()
                    .unwrap()
                    .registration()
                    .unwrap()
                    .unwrap()
                    .salt,
                registered_token,
            );
            assert!(reenabled.login_password_slot().unwrap().is_none());
            assert!(
                reenabled
                    .unlock_with_login_password("linux-password".to_owned().into())
                    .await
                    .is_err()
            );
        });
    });
}

#[test]
#[ignore = "requires the compiled Bitwarden SM WASM guest; run in provider CI"]
fn bitwarden_sm_offline_password_fallback_requires_a_temporary_remote_failure() {
    use rosec_core::LoginPasswordSlotAction;

    crate::cache::tests::with_tmp_home(|| {
        tokio::runtime::Runtime::new().unwrap().block_on(async {
            let mut steps = secrets_manager_sync_steps("cached SM password", 3600);
            steps.push_back(secrets_manager_ready()); // Incorrect local password never reaches the identity service.
            for _ in 0..3 {
                steps.extend([
                    secrets_manager_ready(),
                    secrets_manager_login(503, json!({})),
                ]);
            }
            steps.extend([
                secrets_manager_ready(),
                secrets_manager_login(400, json!({"error": "invalid_client"})),
            ]);
            let server = Server::new(steps);
            let fixture = SecretsManagerFixture::new(&server.url);
            drop(enroll_secrets_manager(&fixture).await);
            let password = || UnlockInput::Password(PASSWORD.to_owned().into());
            let provider = fixture.open();
            assert!(matches!(
                provider
                    .unlock(UnlockInput::Password("incorrect".to_owned().into()))
                    .await,
                Err(ProviderError::AuthFailed)
            ));
            assert!(matches!(
                provider
                    .authenticate_login_password_slot(password(), LoginPasswordSlotAction::Enroll)
                    .await,
                Err(ProviderError::Unavailable(_))
            ));
            assert!(matches!(
                provider.unlock(secrets_manager_registration()).await,
                Err(ProviderError::Unavailable(_))
            ));
            assert!(provider.status().await.unwrap().locked);

            provider.unlock(password()).await.unwrap();
            assert!(provider.status().await.unwrap().cached);
            assert_eq!(
                provider
                    .get_secret_attr("fixture-secret", "password")
                    .await
                    .unwrap()
                    .as_slice(),
                b"cached SM password"
            );
            provider.lock().await.unwrap();

            assert!(matches!(
                provider.unlock(password()).await,
                Err(ProviderError::AuthFailed)
            ));
            assert!(provider.status().await.unwrap().locked);
            assert!(
                provider
                    .unlock_with_login_password("linux-password".to_owned().into())
                    .await
                    .is_err()
            );
        });
    });
}

#[test]
#[ignore = "requires the compiled Bitwarden SM WASM guest; run in provider CI"]
fn bitwarden_sm_offline_revokes_on_token_rejection_during_scheduled_sync() {
    crate::cache::tests::with_tmp_home(|| {
        tokio::runtime::Runtime::new().unwrap().block_on(async {
            let mut steps = secrets_manager_sync_steps("short-lived bearer", 1);
            // The delta check may probe readiness. The full sync performs the token exchange.
            steps.extend([
                secrets_manager_ready(),
                secrets_manager_ready(),
                secrets_manager_login(400, json!({"error": "invalid_client"})),
            ]);
            let server = Server::new(steps);
            let fixture = SecretsManagerFixture::new(&server.url);
            let provider = enroll_secrets_manager(&fixture).await;
            assert!(provider.check_remote_changed().await.unwrap());
            assert!(matches!(
                provider.sync().await,
                Err(ProviderError::AuthFailed)
            ));
            drop(provider);
            let restarted = fixture.open();
            assert!(restarted.login_password_slot().unwrap().is_none());
            assert!(
                restarted
                    .unlock_with_login_password("linux-password".to_owned().into())
                    .await
                    .is_err()
            );
        });
    });
}
