//! Versioned payload codecs. The in-memory model does not define the disk format.
use crate::types::{VaultData, VaultItemData, WrappingEntry};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use zeroize::Zeroizing;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VaultVersion {
    V2,
    V3,
    // Read compatibility for vaults written by the hardware-unlock test build.
    ProvisionalHardwareV4,
    V5,
}
impl TryFrom<u32> for VaultVersion {
    type Error = anyhow::Error;
    fn try_from(value: u32) -> anyhow::Result<Self> {
        match value {
            2 => Ok(Self::V2),
            3 => Ok(Self::V3),
            4 => Ok(Self::ProvisionalHardwareV4),
            5 => Ok(Self::V5),
            _ => anyhow::bail!("unsupported vault version: {value}"),
        }
    }
}
impl VaultVersion {
    pub fn number(self) -> u32 {
        match self {
            Self::V2 => 2,
            Self::V3 => 3,
            Self::ProvisionalHardwareV4 => 4,
            Self::V5 => 5,
        }
    }
}

#[derive(Serialize)]
struct V2Ref<'a> {
    items: Vec<V2ItemRef<'a>>,
}
#[derive(Serialize)]
struct V2ItemRef<'a> {
    id: &'a str,
    label: &'a str,
    attributes: &'a HashMap<String, String>,
    secrets: &'a HashMap<String, Zeroizing<String>>,
    created: i64,
    modified: i64,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct V2 {
    items: Vec<V2Item>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct V2Item {
    id: String,
    label: String,
    attributes: HashMap<String, String>,
    secrets: HashMap<String, Zeroizing<String>>,
    created: i64,
    modified: i64,
}

#[derive(Serialize)]
struct V3Ref<'a> {
    items: Vec<V3ItemRef<'a>>,
}
#[derive(Serialize)]
struct V3ItemRef<'a> {
    #[serde(flatten)]
    item: V2ItemRef<'a>,
    content_types: &'a HashMap<String, String>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct V3 {
    items: Vec<V3Item>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct V3Item {
    id: String,
    label: String,
    attributes: HashMap<String, String>,
    secrets: HashMap<String, Zeroizing<String>>,
    created: i64,
    modified: i64,
    content_types: HashMap<String, String>,
}
fn v2_ref(i: &VaultItemData) -> V2ItemRef<'_> {
    V2ItemRef {
        id: &i.id,
        label: &i.label,
        attributes: &i.attributes,
        secrets: &i.secrets,
        created: i.created,
        modified: i.modified,
    }
}
pub fn required_version(data: &VaultData) -> VaultVersion {
    if data
        .items
        .iter()
        .any(|i| i.content_types.values().any(|v| v != "text/plain"))
    {
        VaultVersion::V3
    } else {
        VaultVersion::V2
    }
}
fn validate(data: &VaultData) -> anyhow::Result<()> {
    anyhow::ensure!(
        data.items
            .iter()
            .all(|i| i.content_types.keys().all(|k| i.secrets.contains_key(k))),
        "content type has no corresponding secret"
    );
    Ok(())
}
pub fn encode(data: &VaultData, version: VaultVersion) -> anyhow::Result<Zeroizing<Vec<u8>>> {
    validate(data)?;
    anyhow::ensure!(
        version.number() >= required_version(data).number(),
        "vault contents cannot be represented by requested format"
    );
    let bytes = match version {
        VaultVersion::V2 => serde_json::to_vec(&V2Ref {
            items: data.items.iter().map(v2_ref).collect(),
        })?,
        VaultVersion::V3 | VaultVersion::ProvisionalHardwareV4 | VaultVersion::V5 => {
            serde_json::to_vec(&V3Ref {
                items: data
                    .items
                    .iter()
                    .map(|i| V3ItemRef {
                        item: v2_ref(i),
                        content_types: &i.content_types,
                    })
                    .collect(),
            })?
        }
    };
    Ok(Zeroizing::new(bytes))
}
pub fn decode(bytes: &[u8], version: VaultVersion) -> anyhow::Result<VaultData> {
    let data = match version {
        VaultVersion::V2 => {
            let wire: V2 = serde_json::from_slice(bytes)?;
            VaultData {
                items: wire
                    .items
                    .into_iter()
                    .map(|i| VaultItemData {
                        id: i.id,
                        label: i.label,
                        attributes: i.attributes,
                        secrets: i.secrets,
                        created: i.created,
                        modified: i.modified,
                        content_types: HashMap::new(),
                    })
                    .collect(),
            }
        }
        VaultVersion::V3 | VaultVersion::ProvisionalHardwareV4 | VaultVersion::V5 => {
            let wire: V3 = serde_json::from_slice(bytes)?;
            VaultData {
                items: wire
                    .items
                    .into_iter()
                    .map(|i| VaultItemData {
                        id: i.id,
                        label: i.label,
                        attributes: i.attributes,
                        secrets: i.secrets,
                        created: i.created,
                        modified: i.modified,
                        content_types: i.content_types,
                    })
                    .collect(),
            }
        }
    };
    validate(&data)?;
    Ok(data)
}
/// Bind newer formats to their version so changing the header cannot trick an
/// older reader into dropping metadata. V2 MAC bytes remain exactly compatible.
pub(crate) fn mac_input<'a>(
    version: VaultVersion,
    entries: &[WrappingEntry],
    ciphertext: &'a [u8],
) -> anyhow::Result<std::borrow::Cow<'a, [u8]>> {
    if version == VaultVersion::V2 {
        return Ok(std::borrow::Cow::Borrowed(ciphertext));
    }
    let mut input = format!("rosec-vault-v{}\0", version.number()).into_bytes();
    if version == VaultVersion::V5 {
        // V5 authenticates the ordered wrapper list (including FIDO2 handles,
        // salts and labels) alongside the payload. Its compact JSON encoding
        // and field order are part of this format's wire contract.
        serde_json::to_writer(&mut input, entries)?;
        input.push(0); // raw NUL cannot occur in JSON
    }
    input.extend_from_slice(ciphertext);
    Ok(std::borrow::Cow::Owned(input))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn v5_mac_encoding_is_stable() {
        let wrappers = br#"[{"id":"i","label":"key","hardware":{"credential_id":[42],"salt":[0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0]},"kdf":{"salt":"s","iterations":1},"wrapped_vault_key":"w","wrapped_key_hmac":"h"}]"#;
        let entries: Vec<WrappingEntry> = serde_json::from_slice(wrappers).unwrap();
        let expected = [b"rosec-vault-v5\0".as_slice(), wrappers, b"\0payload"].concat();
        assert_eq!(
            mac_input(VaultVersion::V5, &entries, b"payload").unwrap(),
            expected
        );
    }

    #[test]
    fn v2_codec_is_explicit_and_refuses_lossy_writes() {
        let old = br#"{"items":[{"id":"i","label":"l","attributes":{},"secrets":{"secret":"AA=="},"created":1,"modified":2}]}"#;
        let mut data = decode(old, VaultVersion::V2).unwrap();
        assert_eq!(encode(&data, VaultVersion::V2).unwrap().as_slice(), old);
        data.items[0]
            .content_types
            .insert("secret".into(), "text/plain".into());
        assert_eq!(required_version(&data), VaultVersion::V2);
        data.items[0]
            .content_types
            .insert("secret".into(), "application/octet-stream".into());
        assert!(encode(&data, VaultVersion::V2).is_err());
        let v3 = encode(&data, VaultVersion::V3).unwrap();
        assert!(decode(&v3, VaultVersion::V2).is_err());
        assert_eq!(
            decode(&v3, VaultVersion::V3).unwrap().items[0].content_types["secret"],
            "application/octet-stream"
        );
        assert!(VaultVersion::try_from(6).is_err());
    }
}
