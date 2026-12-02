//! Keep a configured provider visible to collections while its enrollment storage recovers.
use rosec_core::{
    Attributes, ItemAttributes, ItemMeta, Provider, ProviderError, ProviderStatus, SecretBytes,
    UnlockInput, config::ProviderEntry,
};

pub(crate) struct DeferredProvider {
    id: String,
    name: String,
    kind: String,
}

impl DeferredProvider {
    pub(crate) fn new(entry: &ProviderEntry) -> Self {
        Self {
            id: entry.id.clone(),
            name: entry
                .options
                .get("name")
                .and_then(|v| v.as_str())
                .unwrap_or(&entry.id)
                .into(),
            kind: entry.kind.clone(),
        }
    }
}

#[async_trait::async_trait]
impl Provider for DeferredProvider {
    fn id(&self) -> &str {
        &self.id
    }
    fn name(&self) -> &str {
        &self.name
    }
    fn kind(&self) -> &str {
        &self.kind
    }

    async fn status(&self) -> Result<ProviderStatus, ProviderError> {
        Ok(ProviderStatus {
            locked: true,
            cached: false,
            offline_cache: false,
            last_sync: None,
            last_cache_write: None,
        })
    }

    fn status_message(&self) -> Option<&'static str> {
        Some("waiting for enrollment storage")
    }

    async fn unlock(&self, _: UnlockInput) -> Result<(), ProviderError> {
        Err(ProviderError::Unavailable(
            "Enrollment storage is unavailable; rosecd will retry automatically.".into(),
        ))
    }
    async fn lock(&self) -> Result<(), ProviderError> {
        Ok(())
    }
    async fn list_items(&self) -> Result<Vec<ItemMeta>, ProviderError> {
        Err(ProviderError::Locked)
    }
    async fn search(&self, _: &Attributes) -> Result<Vec<ItemMeta>, ProviderError> {
        Err(ProviderError::Locked)
    }
    async fn get_item_attributes(&self, _: &str) -> Result<ItemAttributes, ProviderError> {
        Err(ProviderError::Locked)
    }
    async fn get_secret_attr(&self, _: &str, _: &str) -> Result<SecretBytes, ProviderError> {
        Err(ProviderError::Locked)
    }
}
