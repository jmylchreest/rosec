//! Generate a synthetic KeePassXC SSH attachment fixture for the host round trip.
use std::{fs, path::PathBuf, process::Command};

use keepass::{Database, DatabaseKey, config::KdfConfig, db::fields};

const KEY_PASSWORD: &str = "test-key-passphrase";
const SETTINGS: &[u8] = br#"<KeeAgentSettings><Location><SelectedType>attachment</SelectedType><AttachmentName>identity</AttachmentName></Location></KeeAgentSettings>"#;

fn main() {
    let directory = PathBuf::from(std::env::args_os().nth(1).expect("fixture directory"));
    let mut db = Database::new();
    db.config.kdf_config = KdfConfig::Aes { rounds: 10 };

    for (name, password) in [
        ("matching", KEY_PASSWORD),
        ("mismatched", "wrong-passphrase"),
    ] {
        let path = directory.join(name);
        let output = Command::new("ssh-keygen")
            .args(["-q", "-t", "ed25519", "-N", KEY_PASSWORD, "-C", name, "-f"])
            .arg(&path)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let encrypted_key = fs::read(&path).unwrap();
        fs::remove_file(path).unwrap();

        let mut root = db.root_mut();
        let mut entry = root.add_entry();
        entry.set_unprotected(fields::TITLE, name);
        entry.set_protected(fields::PASSWORD, password);
        entry.add_attachment("identity", keepass::db::Value::protected(encrypted_key));
        entry.add_attachment(
            "KeeAgent.settings",
            keepass::db::Value::unprotected(SETTINGS.to_vec()),
        );
    }

    db.save(
        &mut fs::File::create(directory.join("ssh.kdbx")).unwrap(),
        DatabaseKey::new().with_password("test-password"),
    )
    .unwrap();
}
