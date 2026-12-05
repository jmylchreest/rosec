# SSH agent design

## Goal and staging

Keep one package, `rosec-ssh-agent`. Replace its dependency on `ssh-agent-lib`
with a reusable Unix agent server inside the crate. Keep the existing key
store, rosec policy adapter and socket integration in the same package.
The reusable server must use a caller-provided listener and backend.
It must not depend on the rosec daemon, vault, provider, prompt, or FUSE crates.
The existing package already has no dependency on those crates.

First establish the regression baseline on `ssh-agent-lib` 0.6 and the current
patched `ssh-key` 0.6. The implementation and dependency migration follow
in a separate change. The public socket path, FUSE export, and vault unlock
workflow are compatibility requirements.

## Current behavior and migration inventory

| Capability provided by ssh-agent-lib | Rosec today | Proposed wire behavior |
| --- | --- | --- |
| Unix listener, per-client sessions, async framing | Uses the listener and codec | Serve multiple Unix clients. Process requests in order within each connection. |
| List identities | Advertises one entry per public key. FUSE still has per-item metadata. | Return standard key blobs and UTF-8 comments. Return a successful empty list after revocation. |
| Sign | Looks up a public-key fingerprint, optionally prompts, then checks the selected vault item again before signing. Ignores request flags. | Preserve confirmation and recheck. Honor valid RSA flags and reject unsupported flags. |
| Add or remove identities, including constrained adds | Refuses | Return generic failure. Vault changes remain under the provider and daemon lifecycle. |
| Remove all identities, used by `ssh-add -D` | Refuses | Decode as a recognized request and return generic failure from the backend policy. |
| Smartcard and token management | Refuses | Return generic failure. |
| Agent-protocol passphrase lock and unlock | Refuses | Return generic failure. Rosec's vault lock controls key availability. |
| Extensions, certificate credentials, destination constraints | Extension probes receive generic failure. The existing credential type also decodes certificates and projects their key data for signing. | Keep generic failure for unimplemented extensions. Preserve certificate-backed signature requests that identify a loaded key. Do not advertise certificates as separate identities. |
| Blocking and async client libraries, TCP, Windows named pipes, general-purpose key store examples | Unused | Outside the Unix server API. |
| SSH transport and agent forwarding channels | OpenSSH handles transport. Clients can forward the socket. | Keep OpenSSH transport behavior. Do not claim that the server can enforce a forwarded client's destination. |

RFC 9987 recommends honoring remove-all even when single-key removals are
restricted, and specifies a failure reply if refused. Rosec deliberately refuses
it. Clearing cached keys while the vault is unlocked would report success and
allow a provider refresh to silently restore them. Deleting vault entries would
change persistent data. The current emergency action is `rosec lock`. A future
agent-only remove-all operation would need a suppression policy covering all
provider rebuilds and an explicit way to restore availability. It would also
need defined FUSE behavior. A valid refusal must leave identities and store
state intact.

## Interfaces and data flow

The reusable module will expose a server taking a pre-bound Tokio Unix listener,
resource limits, and an application-supplied async backend. The backend provides
identity listing and signing and defaults to refusing remove-all. The server's
identity type contains a canonical public-key blob and comment. Its sign request
contains the credential blob, message bytes, and request flags. The backend
returns a wire-ready SSH signature or denial. The server alone assembles the
outer message and frame.

```text
OpenSSH client -> Unix listener -> bounded frame reader -> request dispatch
   -> rosec adapter -> key store -> optional confirmation -> recheck and sign
   -> response encoder -> OpenSSH client

Provider inventory -> daemon key store -> agent identity list and FUSE snapshot
Vault lock or provider revocation -> key store eviction -> signing denied
```

The parser must consume only the declared frame. Validate frame and field sizes
before allocating or slicing. Require complete fields and reject surplus bytes
in supported request formats. Return generic failure for valid, unsupported
requests, including unknown extensions. A truncated or oversized frame ends
only its connection. Bound connections, in-flight confirmations, frame I/O and
response size. A separate five-minute idle timeout releases connection slots
between requests. The one-minute frame deadline starts at the first byte.
Check these defaults against large legitimate sign requests with OpenSSH. Use checked lengths and clear inbound frame buffers,
since unsupported requests can still contain private key data. Never log raw
request data, private keys, or passphrases.

The daemon owns socket path creation, cleanup and permissions. Keep owner-only
access from the moment the socket becomes reachable. Use a verified private
runtime directory and test mode 0600. The reusable listener API must not alter
process-wide umask. A socket peer check, if used by the daemon, is defense in
depth and cannot identify the remote user behind an OpenSSH forwarding client.

Keep the existing fail-closed rule for confirmation-required entries without a
callback. Never hold the key-store lock during an interactive prompt. Recheck
the selected provider, item and confirmation policy in the same critical
section as signing. Add an authorization generation to reject approval after
a lock, revoke, or replacement that restores the same identifiers. A separate
client must be able to list identities while another waits for confirmation.
Keep private key material in the existing zeroizing key types and out of the
transport-facing API.

## Cryptography and dependencies

Use `ssh-key` 0.7 for OpenSSH key parsing, public-key and signature encoding,
and signing. Use its matching encoding API and `signature` 3 traits. Preserve
Ed25519, RSA SHA-2 and ECDSA P-256, P-384 and P-521. The latter two curves
currently arrive through feature unification with `ssh-agent-lib`; enable them
explicitly when removing it. KeePassXC already uses `ssh-key` 0.7.

Honor explicit RSA SHA-256 and SHA-512 requests. Preserve the current SHA-512
default for zero flags. Reject unknown flags, both RSA flags together, and RSA
flags on non-RSA keys. Keep RSA SHA-1 signing disabled. Use the algorithm-aware
`ssh-key` signing API rather than assembling signatures manually. Review both
plain and certified public credentials against the loaded canonical identity.
Keep AWS-LC in the TLS stack. An additional SSH signing backend is outside
this migration.

Update the CLI key generator and daemon consumers alongside the agent so
the host uses one `ssh-key` version. Recheck the resolved graph before removing
the Git patch or audit exceptions. Verify each exception against an unignored
audit, including the workspace-specific Dalek rule. The migration must not
change the provider ABI or make the KeePassXC guest depend on the host crate.

## Test and rollout gates

| Area | Baseline on current implementation | Required for replacement |
| --- | --- | --- |
| Identity and signing | Real Unix socket tests for empty and populated listings, all five supported algorithms, certificate credentials, signature verification, and revocation | Same tests pass unchanged |
| Unsupported requests | Remove-all and an extension query fail without affecting listing | Add the remaining optional request families and connection recovery |
| Confirmation | Existing duplicate-copy policy test. Wire tests for missing callback and revocation during confirmation while another client lists. | Add remove-and-reload generation test. Confirm denial and success with OpenSSH clients. |
| RSA flags | Zero flags return SHA-512. Explicit flags are a known baseline gap. | Test both explicit algorithms and invalid combinations, including an OpenSSH authentication round trip |
| FUSE and provider | FUSE snapshot, config and naming unit tests, daemon revocation test, opt-in mounted FUSE revocation test, and encrypted KeePassXC attachment round trip | Preserve config and public-key output. Run mounted test on a FUSE-capable host. |
| Decoder and limits | Existing framing and error handling belongs to ssh-agent-lib | Unit tests for split and consecutive frames, malformed and truncated requests, bounds, timeouts and client isolation. Fuzz the replacement parser. |
| Packaging | Current Rust workspace and release jobs | Rust MSRV, dependency and audit checks, OpenSSH interoperability, and Linux release matrix |

The `ssh_agent` fuzz target exercises the production frame length check and
request decoder. Its seed corpus includes identity listing, signing and
remove-all requests. Run it with nightly Rust and cargo-fuzz:

```sh
cargo +nightly fuzz run ssh_agent --no-default-features --features ssh-agent -- -max_total_time=60 -print_final_stats=1
```

The security fuzzing workflow runs this target alongside the WASM policy target
for tagged releases. Client isolation is tested separately at the socket boundary.

Key files for the implementation are the protocol module under
`rosec-ssh-agent/src/`, the current session and key store, the host manifest
and lockfile, the CLI key generator, and the audit workflow. Keep tests at
the protocol and adapter boundaries so they can run before and after the
dependency switch.

## References

- [RFC 9987, SSH Agent Protocol](https://www.rfc-editor.org/rfc/rfc9987.html)
- [RFC 4251, SSH architecture and data types](https://www.rfc-editor.org/rfc/rfc4251.html)
- [RFC 8332, RSA SHA-2](https://www.rfc-editor.org/rfc/rfc8332.html)
- [RFC 5656, ECDSA](https://www.rfc-editor.org/rfc/rfc5656.html)
- [RFC 8709, Ed25519](https://www.rfc-editor.org/rfc/rfc8709.html)
- [ssh-agent-lib 0.6 API](https://docs.rs/ssh-agent-lib/0.6.0/ssh_agent_lib/)
- [ssh-key 0.7 release](https://github.com/RustCrypto/SSH/releases/tag/ssh-key%2Fv0.7.0)
