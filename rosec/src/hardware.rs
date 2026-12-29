//! Interactive provider unlock with a USB FIDO2 authenticator.
//! Terminal ceremonies use libfido2’s own PIN prompt. Graphical unlock uses
//! rosec-prompt and private pipes for the PIN and assertion output.
mod dialog;

use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use anyhow::{Context, Result, bail, ensure};
use base64::prelude::*;
use rosec_core::HardwareCredential;
use zeroize::Zeroizing;

const RP: &str = "vault.rosec.invalid";
type Entry = (String, String, Vec<u8>, Vec<u8>);

fn physical_device(path: &Path) -> Result<PathBuf> {
    use std::os::unix::fs::FileTypeExt;
    let path = path.canonicalize().context("open FIDO2 device")?;
    let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
    ensure!(
        path.parent() == Some(Path::new("/dev"))
            && name
                .strip_prefix("hidraw")
                .is_some_and(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()))
            && path.metadata()?.file_type().is_char_device(),
        "select a USB hidraw device from fido2-token -L"
    );
    let sys = Path::new("/sys/class/hidraw")
        .join(name)
        .join("device")
        .canonicalize()?;
    ensure!(
        sys.ancestors()
            .any(|p| p.join("idVendor").is_file() && p.join("idProduct").is_file()),
        "select a physical USB authenticator"
    );
    Ok(path)
}

async fn choose<'a, T>(
    choices: &'a [T],
    title: &str,
    gui: bool,
    describe: impl Fn(&T) -> String,
) -> Result<&'a T> {
    match choices {
        [] => bail!("no {title} available"),
        [only] => Ok(only),
        _ if gui => {
            let labels = choices.iter().map(describe).collect::<Vec<_>>();
            Ok(&choices[dialog::select(title, &labels).await?])
        }
        _ => {
            eprintln!("{}", title.escape_debug());
            for (index, choice) in choices.iter().enumerate() {
                eprintln!("  {}. {}", index + 1, describe(choice).escape_debug());
            }
            let input = crate::prompt_field("Choice [1]", "", "text").await?;
            numbered_choice(choices, if input.trim().is_empty() { "1" } else { &input })
        }
    }
}

fn numbered_choice<'a, T>(choices: &'a [T], input: &str) -> Result<&'a T> {
    input
        .trim()
        .parse::<usize>()
        .ok()
        .and_then(|number| number.checked_sub(1))
        .and_then(|index| choices.get(index))
        .context("invalid selection")
}

fn devices(explicit: Option<&Path>) -> Result<Vec<(PathBuf, String)>> {
    if let Some(path) = explicit {
        let path = physical_device(path)?;
        let name = product_name(&path);
        return Ok(vec![(path, name)]);
    }
    let output = Command::new("/usr/bin/fido2-token")
        .arg("-L")
        .output()
        .context("enumerate security keys (install the libfido2 tools)")?;
    ensure!(output.status.success(), "could not enumerate FIDO devices");
    let listing = String::from_utf8_lossy(&output.stdout);
    let mut candidates = Vec::new();
    for line in listing.lines() {
        if let Some((node, description)) = line.split_once(": ")
            && let Ok(path) = physical_device(Path::new(node))
        {
            candidates.push((path, description.to_owned()));
        }
    }
    Ok(candidates)
}

fn product_name(path: &Path) -> String {
    let name = path
        .file_name()
        .and_then(|name| {
            Path::new("/sys/class/hidraw")
                .join(name)
                .join("device")
                .canonicalize()
                .ok()
        })
        .and_then(|sys| {
            sys.ancestors()
                .find_map(|p| std::fs::read_to_string(p.join("product")).ok())
        });
    let cleaned: String = name
        .as_deref()
        .unwrap_or("")
        .trim()
        .chars()
        .filter(|c| !c.is_control())
        .take(55)
        .collect();
    if cleaned.is_empty() {
        "Security key".into()
    } else {
        cleaned
    }
}

fn available_label(name: String, existing: &[(String, String)]) -> String {
    if !existing.iter().any(|(_, label)| label == &name) {
        return name;
    }
    for n in 2.. {
        let label = format!("{name} ({n})");
        if !existing.iter().any(|(_, existing)| existing == &label) {
            return label;
        }
    }
    unreachable!()
}

async fn select_device(candidates: &[(PathBuf, String)], gui: bool) -> Result<&Path> {
    let (path, _) = choose(
        candidates,
        "Physical USB security keys",
        gui,
        |(path, name)| format!("{name} [{}]", path.display()),
    )
    .await?;
    Ok(path)
}

fn random_bytes() -> Result<[u8; 32]> {
    let mut bytes = [0; 32];
    std::fs::File::open("/dev/urandom")?.read_exact(&mut bytes)?;
    Ok(bytes)
}

fn ceremony(tool: &str, args: &[&str], device: &Path, request: &str) -> Result<Zeroizing<Vec<u8>>> {
    let mut child = Command::new(tool)
        .args(args)
        .arg(device)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .with_context(|| format!("start {tool} (install the libfido2 tools)"))?;
    let sent = child
        .stdin
        .take()
        .context("missing FIDO2 input pipe")?
        .write_all(request.as_bytes());
    let output = child.wait_with_output()?;
    let bytes = Zeroizing::new(output.stdout);
    ensure!(
        output.status.success(),
        "security key operation failed ({})",
        output.status
    );
    sent?;
    Ok(bytes)
}

async fn derive(
    device: &Path,
    credential: &HardwareCredential,
    gui: bool,
    title: &str,
) -> Result<Zeroizing<[u8; 32]>> {
    credential.validate()?;
    let challenge = BASE64_STANDARD.encode(random_bytes()?);
    let request = format!(
        "{challenge}\n{RP}\n{}\n{}\n",
        BASE64_STANDARD.encode(&credential.credential_id),
        BASE64_STANDARD.encode(credential.salt)
    );
    if gui {
        let output = dialog::assertion(title, device, &request).await?;
        return assertion_secret(&output, &challenge);
    }
    crate::open_tty_owned_fd()
        .context("security key PIN entry requires a terminal; use --gui for a graphical prompt")?;
    eprintln!("{}", pin_notice(title));
    let output = ceremony(
        "/usr/bin/fido2-assert",
        &["-G", "-h", "-p", "-v"],
        device,
        &request,
    )?;
    assertion_secret(&output, &challenge)
}

fn pin_notice(title: &str) -> String {
    format!(
        "{}: enter the security key PIN when prompted, then touch the key.",
        title.escape_debug()
    )
}

fn assertion_secret(output: &[u8], challenge: &str) -> Result<Zeroizing<[u8; 32]>> {
    let mut lines = std::str::from_utf8(output)?.lines();
    ensure!(
        lines.next() == Some(challenge) && lines.next() == Some(RP),
        "unexpected FIDO2 assertion"
    );
    let encoded = lines.nth(2).context("missing hmac-secret")?;
    ensure!(lines.next().is_none(), "unexpected extra assertion data");
    let mut secret = Zeroizing::new([0; 32]);
    ensure!(
        BASE64_STANDARD.decode_slice(encoded, &mut secret[..])? == 32,
        "invalid hmac-secret length"
    );
    Ok(secret)
}

pub async fn enroll(id: &str, device: Option<&Path>, label: Option<String>) -> Result<()> {
    let proxy = crate::verified_proxy(crate::conn().await?).await?;
    enroll_with_proxy(&proxy, id, device, label).await
}

async fn enroll_with_proxy(
    proxy: &zbus::Proxy<'_>,
    id: &str,
    device: Option<&Path>,
    label: Option<String>,
) -> Result<()> {
    // Check support and vault state before asking for a PIN or creating a credential.
    let enrolled = entries(proxy, id).await?;
    let management = proxy
        .call::<_, _, rosec_core::PasswordManagementStatus>("PasswordManagement", &(id,))
        .await;
    let (cached, existing) = match management.map_err(zbus::fdo::Error::from) {
        Ok((route, mut entries, _)) if route == "login-password" => {
            ensure!(
                crate::provider::has_capability(proxy, id, rosec_core::Capability::OfflineCache)
                    .await?,
                "Provider '{id}' does not support security key enrollment"
            );
            entries.extend(enrolled.into_iter().map(|(id, label, _, _)| (id, label)));
            (true, entries)
        }
        Ok(_) | Err(zbus::fdo::Error::UnknownMethod(_)) => {
            (false, proxy.call("ListPasswords", &(id,)).await?)
        }
        Err(error) => return Err(error.into()),
    };
    let tty = crate::open_tty_owned_fd().context("enrollment requires a terminal")?;
    let candidates = devices(device)?;
    let device = select_device(&candidates, false).await?;
    let label = label.unwrap_or_else(|| available_label(product_name(device), &existing));
    ensure!(
        !existing.iter().any(|(_, existing)| existing == &label),
        "an entry already has that label"
    );
    let current = if cached {
        None
    } else {
        let password = crate::prompt_field("Current vault password", "", "password").await?;
        ensure!(
            (1..=4096).contains(&password.len()),
            "expected a vault password of at most 4096 bytes"
        );
        Some(password)
    };
    let challenge = BASE64_STANDARD.encode(random_bytes()?);
    let request = format!(
        "{challenge}\n{RP}\nrosec\n{}\n",
        BASE64_STANDARD.encode(random_bytes()?)
    );
    eprintln!("Create the credential: enter the security key PIN and touch the key.");
    let output = ceremony(
        "/usr/bin/fido2-cred",
        &["-M", "-h", "-t", "pin=true"],
        device,
        &request,
    )?;
    let mut lines = std::str::from_utf8(&output)?.lines();
    ensure!(
        lines.next() == Some(&challenge) && lines.next() == Some(RP),
        "unexpected credential response"
    );
    let credential_id =
        BASE64_STANDARD.decode(lines.nth(2).context("missing FIDO2 credential ID")?)?;
    let credential = HardwareCredential {
        credential_id,
        salt: random_bytes()?,
    };
    let secret = derive(device, &credential, false, "Finish enrollment").await?;
    let entry: String = if let Some(current) = current {
        proxy
            .call(
                "AddHardwareEntry",
                &(
                    id,
                    crate::password_to_pipe_fd(current.as_bytes())?,
                    crate::password_to_pipe_fd(&secret[..])?,
                    &label,
                    credential.credential_id,
                    credential.salt.to_vec(),
                ),
            )
            .await?
    } else {
        proxy
            .call(
                "EnrollCacheHardware",
                &(
                    id,
                    tty,
                    crate::password_to_pipe_fd(&secret[..])?,
                    (&label, credential.credential_id, credential.salt.to_vec()),
                ),
            )
            .await?
    };
    println!(
        "Enrolled security key '{}' for '{}' (entry {}).",
        label.escape_debug(),
        id.escape_debug(),
        entry.escape_debug()
    );
    Ok(())
}

async fn entries(proxy: &zbus::Proxy<'_>, id: &str) -> Result<Vec<Entry>> {
    let entries: Vec<Entry> = match proxy.call("HardwareEntriesWithLabels", &(id,)).await {
        Err(zbus::Error::FDO(error))
            if matches!(error.as_ref(), zbus::fdo::Error::UnknownMethod(_)) =>
        {
            let rows: Vec<(String, Vec<u8>, Vec<u8>)> =
                proxy.call("HardwareEntries", &(id,)).await?;
            rows.into_iter()
                .map(|(id, credential, salt)| (id, String::new(), credential, salt))
                .collect()
        }
        result => result?,
    };
    Ok(entries)
}

async fn submit(
    proxy: &zbus::Proxy<'_>,
    id: &str,
    selected: &Entry,
    device: &Path,
    gui: bool,
) -> Result<()> {
    let credential = HardwareCredential {
        credential_id: selected.2.clone(),
        salt: selected
            .3
            .as_slice()
            .try_into()
            .context("invalid hardware salt")?,
    };
    let secret = derive(
        device,
        &credential,
        gui,
        &format!("Unlock {id} · {}", selected.1),
    )
    .await?;
    let _: () = proxy
        .call(
            "UnlockHardwareEntry",
            &(id, &selected.0, crate::password_to_pipe_fd(&secret[..])?),
        )
        .await?;
    println!("Unlocked '{}' with the security key.", id.escape_debug());
    Ok(())
}

fn entry_label(entry: &Entry) -> String {
    format!(
        "Security key · {}",
        if entry.1.is_empty() {
            &entry.0
        } else {
            &entry.1
        }
    )
}

pub async fn unlock(id: &str, device: Option<&Path>, entry: Option<&str>, gui: bool) -> Result<()> {
    let proxy = crate::verified_proxy(crate::conn().await?).await?;
    let rows = entries(&proxy, id).await?;
    let selected = if let Some(entry) = entry {
        rows.iter()
            .find(|e| e.0 == entry)
            .context("unknown hardware entry")?
    } else {
        choose(&rows, &format!("Unlock {id}"), gui, entry_label).await?
    };
    let candidates = devices(device)?;
    let device = select_device(&candidates, gui).await?;
    submit(&proxy, id, selected, device, gui).await
}

/// An absent tool or disconnected key leaves the ordinary password walk available.
pub(super) fn sweep_devices(device: Option<&Path>) -> Result<Vec<(PathBuf, String)>> {
    match devices(device) {
        Err(_) if device.is_none() => Ok(Vec::new()),
        result => result,
    }
}

/// Attempt hardware before the daemon rechecks which providers still need a password.
pub async fn unlock_available<'a>(
    proxy: &zbus::Proxy<'_>,
    ids: impl Iterator<Item = &'a str>,
    gui: bool,
    prefer: bool,
    candidates: &[(PathBuf, String)],
) -> Result<bool> {
    if candidates.is_empty() {
        return Ok(false);
    }
    let mut enrolled = Vec::new();
    for id in ids {
        match entries(proxy, id).await {
            Ok(rows) if !rows.is_empty() => enrolled.push((id, rows)),
            Ok(_) => (),
            Err(error) => {
                if prefer {
                    eprintln!("Hardware entries unavailable for {id}: {error}");
                }
            }
        }
    }
    let mut unlocked = false;
    for (id, rows) in enrolled {
        let mut options = Vec::new();
        if !prefer {
            options.push(None);
        }
        options.extend(rows.iter().map(Some));
        let selection = choose(&options, &format!("Unlock {id}"), gui, |opt| {
            opt.map(entry_label).unwrap_or_else(|| "Password".into())
        })
        .await?;
        let Some(selected) = selection else { continue };
        let device = select_device(candidates, gui).await?;
        match submit(proxy, id, selected, device, gui).await {
            Ok(()) => unlocked = true,
            Err(error) if error.is::<dialog::Cancelled>() => return Err(error),
            Err(error) => {
                let message = format!("Security key unlock failed for {id}: {error}");
                eprintln!("{}", message.escape_debug());
                if gui {
                    let choices = ["Continue with password", "Cancel unlock"].map(String::from);
                    if dialog::select(&message, &choices).await? != 0 {
                        return Err(dialog::Cancelled.into());
                    }
                }
                // Never repeat a possibly rejected PIN against another entry.
                break;
            }
        }
    }
    Ok(unlocked)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn live_login_enrollment_rejects_fido_before_device_selection() {
        struct Live;
        #[zbus::interface(name = "org.rosec.Daemon")]
        impl Live {
            fn hardware_entries_with_labels(&self, _id: &str) -> Vec<Entry> {
                vec![]
            }
            fn password_management(&self, _id: &str) -> rosec_core::PasswordManagementStatus {
                ("login-password".into(), vec![], false)
            }
        }
        struct Items;
        #[zbus::interface(name = "org.rosec.Items")]
        impl Items {
            fn get_capabilities(&self, _id: &str) -> Vec<String> {
                vec!["LoginPassword".into()]
            }
        }
        let bus = crate::private_bus::PrivateBus::new();
        let conn = zbus::connection::Builder::address(bus.address.as_str())
            .serve_at("/org/rosec/Daemon", Live)
            .serve_at("/org/rosec/Items", Items)
            .build()
            .await
            .unwrap();
        let proxy = zbus::Proxy::new(
            &conn,
            conn.unique_name().unwrap(),
            "/org/rosec/Daemon",
            "org.rosec.Daemon",
        )
        .await
        .unwrap();
        let error = enroll_with_proxy(&proxy, "live", Some(Path::new("/missing")), None)
            .await
            .unwrap_err();
        assert!(
            error
                .to_string()
                .contains("does not support security key enrollment"),
            "{error}"
        );
    }

    #[tokio::test]
    async fn no_device_skips_provider_entry_queries() {
        let bus = crate::private_bus::PrivateBus::new();
        let conn = zbus::connection::Builder::address(bus.address.as_str())
            .build()
            .await
            .unwrap();
        let proxy = zbus::Proxy::new(
            &conn,
            "org.freedesktop.DBus",
            "/org/freedesktop/DBus",
            "org.freedesktop.DBus",
        )
        .await
        .unwrap();
        let ids = std::iter::once_with(|| {
            panic!("hardware discovery visited a provider without a device")
        });
        assert!(
            !unlock_available(&proxy, ids, false, false, &[])
                .await
                .unwrap()
        );
    }

    #[test]
    fn saved_label_cannot_insert_terminal_controls_into_the_pin_prompt() {
        let notice = pin_notice("Unlock local · key\n\x1b[2J");
        assert!(notice.starts_with(r"Unlock local · key\n\u{1b}[2J:"));
    }

    #[test]
    fn product_labels_are_readable_and_unique() {
        let product = "YubiKey FIDO+CCID";
        assert_eq!(available_label(product.into(), &[]), product);
        let existing = [
            ("one".into(), product.into()),
            ("two".into(), format!("{product} (2)")),
        ];
        assert_eq!(
            available_label(product.into(), &existing),
            format!("{product} (3)")
        );
    }

    #[test]
    fn select_one_of_three_security_keys() {
        let keys = ["daily", "spare", "travel"];
        for (index, key) in keys.iter().enumerate() {
            assert_eq!(
                numbered_choice(&keys, &(index + 1).to_string()).unwrap(),
                key
            );
        }
        for bad in ["", "0", "4", "-1", "abc"] {
            assert!(numbered_choice(&keys, bad).is_err());
        }
    }

    #[test]
    fn reads_exactly_one_binary_secret_for_this_challenge() {
        let secret = [0xff; 32];
        let output = format!("abc\n{RP}\nauth\nsig\n{}\n", BASE64_STANDARD.encode(secret));
        assert_eq!(*assertion_secret(output.as_bytes(), "abc").unwrap(), secret);
        assert!(assertion_secret(output.as_bytes(), "other").is_err());
        assert!(assertion_secret(format!("{output}extra\n").as_bytes(), "abc").is_err());
        assert!(
            assertion_secret(format!("abc\n{RP}\nauth\nsig\nAA==\n").as_bytes(), "abc").is_err()
        );
    }
}
