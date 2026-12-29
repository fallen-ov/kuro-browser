use crate::storage::SyncPayload;
use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM};
use ring::pbkdf2;
use ring::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Serialize};
use std::num::NonZeroU32;
use std::time::Duration;

const PBKDF2_ITERS: u32 = 100_000;

#[derive(Serialize, Deserialize, Clone)]
pub struct EncryptedVault {
    pub v: u32,
    pub alg: String,
    pub salt: String,
    pub nonce: String,
    pub ct: String,
}

#[derive(Serialize, Deserialize, Clone)]
pub struct SyncConfig {
    pub provider: String, // "supabase" | "custom"
    pub endpoint: String, // Supabase project URL (https://xxx.supabase.co) or custom HTTP URL
    pub token: String,    // Supabase anon/service key or custom Bearer token
    pub vault_id: String, // Unique vault identifier (e.g. "kuro-main")
    pub passphrase: String,
}

#[derive(Serialize, Clone)]
pub struct SyncResult {
    pub ok: bool,
    pub merged_bookmarks: usize,
    pub merged_notes: usize,
    pub merged_history: usize,
    pub synced_at: i64,
    pub message: String,
}

fn derive_key(passphrase: &str, salt: &[u8]) -> [u8; 32] {
    let mut key = [0u8; 32];
    pbkdf2::derive(
        pbkdf2::PBKDF2_HMAC_SHA256,
        NonZeroU32::new(PBKDF2_ITERS).expect("non-zero iters"),
        salt,
        passphrase.as_bytes(),
        &mut key,
    );
    key
}

pub fn encrypt_payload(payload: &SyncPayload, passphrase: &str) -> Result<EncryptedVault, String> {
    if passphrase.len() < 4 {
        return Err("Парольная фраза шифрования должна быть не короче 4 символов".into());
    }
    let plaintext = serde_json::to_vec(payload).map_err(|e| e.to_string())?;
    let rng = SystemRandom::new();
    let mut salt = [0u8; 16];
    let mut nonce_bytes = [0u8; 12];
    rng.fill(&mut salt).map_err(|_| "RNG salt error")?;
    rng.fill(&mut nonce_bytes).map_err(|_| "RNG nonce error")?;

    let key_bytes = derive_key(passphrase, &salt);
    let unbound = UnboundKey::new(&AES_256_GCM, &key_bytes).map_err(|_| "AEAD key error")?;
    let key = LessSafeKey::new(unbound);
    let nonce = Nonce::assume_unique_for_key(nonce_bytes);

    let mut in_out = plaintext;
    key.seal_in_place_append_tag(nonce, Aad::empty(), &mut in_out)
        .map_err(|_| "Ошибка шифрования AES-256-GCM")?;

    Ok(EncryptedVault {
        v: 1,
        alg: "AES-256-GCM+PBKDF2-SHA256".to_string(),
        salt: STANDARD.encode(salt),
        nonce: STANDARD.encode(nonce_bytes),
        ct: STANDARD.encode(in_out),
    })
}

pub fn decrypt_payload(vault: &EncryptedVault, passphrase: &str) -> Result<SyncPayload, String> {
    let salt = STANDARD
        .decode(&vault.salt)
        .map_err(|_| "Некорректный формат salt")?;
    let nonce_vec = STANDARD
        .decode(&vault.nonce)
        .map_err(|_| "Некорректный формат nonce")?;
    let nonce_arr: [u8; 12] = nonce_vec
        .try_into()
        .map_err(|_| "Некорректная длина nonce")?;
    let mut ct = STANDARD
        .decode(&vault.ct)
        .map_err(|_| "Некорректный формат шифротекста")?;

    let key_bytes = derive_key(passphrase, &salt);
    let unbound = UnboundKey::new(&AES_256_GCM, &key_bytes).map_err(|_| "AEAD key error")?;
    let key = LessSafeKey::new(unbound);
    let nonce = Nonce::assume_unique_for_key(nonce_arr);

    let plaintext = key
        .open_in_place(nonce, Aad::empty(), &mut ct)
        .map_err(|_| "Не удалось расшифровать: неверная парольная фраза или повреждённые данные")?;

    serde_json::from_slice::<SyncPayload>(plaintext)
        .map_err(|e| format!("Ошибка разбора данных синхронизации: {}", e))
}

pub struct CloudSyncClient {
    client: reqwest::Client,
}

impl CloudSyncClient {
    pub fn new() -> Self {
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(25))
            .user_agent("KuroBrowser/1.0")
            .build()
            .expect("sync reqwest client");
        Self { client }
    }

    pub async fn pull_remote(&self, cfg: &SyncConfig) -> Result<Option<SyncPayload>, String> {
        let endpoint = cfg.endpoint.trim().trim_end_matches('/');
        let vault_id = cfg.vault_id.trim();
        if endpoint.is_empty() || vault_id.is_empty() {
            return Err("Укажите URL сервера синхронизации и ID хранилища".into());
        }

        let vault_opt: Option<EncryptedVault> = if cfg.provider == "supabase" {
            let encoded_id: String =
                url::form_urlencoded::byte_serialize(vault_id.as_bytes()).collect();
            let url = format!(
                "{}/rest/v1/kuro_sync_vaults?vault_id=eq.{}&select=payload",
                endpoint, encoded_id
            );
            let resp = self
                .client
                .get(&url)
                .header("apikey", cfg.token.trim())
                .header("Authorization", format!("Bearer {}", cfg.token.trim()))
                .send()
                .await
                .map_err(|e| format!("Сетевая ошибка Supabase: {}", e))?;
            if !resp.status().is_success() {
                return Err(format!("Supabase GET HTTP {}", resp.status().as_u16()));
            }
            let rows: Vec<serde_json::Value> = resp
                .json()
                .await
                .map_err(|e| format!("Ошибка JSON Supabase: {}", e))?;
            if let Some(first) = rows.first() {
                let raw_payload = &first["payload"];
                if raw_payload.is_string() {
                    let s = raw_payload.as_str().unwrap_or("");
                    Some(
                        serde_json::from_str::<EncryptedVault>(s)
                            .map_err(|e| format!("Некорректный формат vault: {}", e))?,
                    )
                } else {
                    Some(
                        serde_json::from_value::<EncryptedVault>(raw_payload.clone())
                            .map_err(|e| format!("Некорректный формат vault: {}", e))?,
                    )
                }
            } else {
                None
            }
        } else {
            let encoded_id: String =
                url::form_urlencoded::byte_serialize(vault_id.as_bytes()).collect();
            let url = format!("{}/{}", endpoint, encoded_id);
            let mut req = self.client.get(&url);
            if !cfg.token.trim().is_empty() {
                req = req.header("Authorization", format!("Bearer {}", cfg.token.trim()));
            }
            let resp = req
                .send()
                .await
                .map_err(|e| format!("Сетевая ошибка Sync API: {}", e))?;
            if resp.status().as_u16() == 404 {
                None
            } else if !resp.status().is_success() {
                return Err(format!("Sync GET HTTP {}", resp.status().as_u16()));
            } else {
                let val: serde_json::Value = resp.json().await.map_err(|e| e.to_string())?;
                let inner = if val.get("payload").is_some() {
                    val["payload"].clone()
                } else {
                    val
                };
                Some(
                    serde_json::from_value::<EncryptedVault>(inner)
                        .map_err(|e| format!("Некорректный формат vault: {}", e))?,
                )
            }
        };

        match vault_opt {
            Some(v) => Ok(Some(decrypt_payload(&v, &cfg.passphrase)?)),
            None => Ok(None),
        }
    }

    pub async fn push_remote(&self, cfg: &SyncConfig, payload: &SyncPayload) -> Result<(), String> {
        let endpoint = cfg.endpoint.trim().trim_end_matches('/');
        let vault_id = cfg.vault_id.trim();
        if endpoint.is_empty() || vault_id.is_empty() {
            return Err("Укажите URL сервера синхронизации и ID хранилища".into());
        }

        let encrypted = encrypt_payload(payload, &cfg.passphrase)?;

        if cfg.provider == "supabase" {
            let url = format!("{}/rest/v1/kuro_sync_vaults", endpoint);
            let body = serde_json::json!({
                "vault_id": vault_id,
                "payload": encrypted,
                "updated_at": payload.exported_at
            });
            let resp = self
                .client
                .post(&url)
                .header("apikey", cfg.token.trim())
                .header("Authorization", format!("Bearer {}", cfg.token.trim()))
                .header("Prefer", "resolution=merge-duplicates")
                .json(&body)
                .send()
                .await
                .map_err(|e| format!("Сетевая ошибка Supabase: {}", e))?;
            if !resp.status().is_success() {
                return Err(format!("Supabase POST HTTP {}", resp.status().as_u16()));
            }
        } else {
            let encoded_id: String =
                url::form_urlencoded::byte_serialize(vault_id.as_bytes()).collect();
            let url = format!("{}/{}", endpoint, encoded_id);
            let body = serde_json::json!({
                "vault_id": vault_id,
                "payload": encrypted,
                "updated_at": payload.exported_at
            });
            let mut req = self.client.put(&url).json(&body);
            if !cfg.token.trim().is_empty() {
                req = req.header("Authorization", format!("Bearer {}", cfg.token.trim()));
            }
            let resp = req
                .send()
                .await
                .map_err(|e| format!("Сетевая ошибка Sync API: {}", e))?;
            if !resp.status().is_success() {
                return Err(format!("Sync PUT HTTP {}", resp.status().as_u16()));
            }
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::{BookmarkItem, NoteItem};
    use std::collections::HashMap;

    #[test]
    fn aes_256_gcm_vault_roundtrip_and_wrong_passphrase() {
        let mut settings = HashMap::new();
        settings.insert("wallpaper".into(), "street".into());
        let payload = SyncPayload {
            version: 1,
            exported_at: 1700000000,
            bookmarks: vec![BookmarkItem {
                id: 1,
                url: "https://github.com".into(),
                title: "GitHub".into(),
                favicon: String::new(),
                created_at: 1700000000,
            }],
            notes: vec![NoteItem {
                id: 1,
                text: "Secret Kuro Note".into(),
                created_at: 1700000000,
            }],
            history: vec![],
            settings,
        };

        let vault = encrypt_payload(&payload, "kuro-pass-2026").unwrap();
        assert_eq!(vault.alg, "AES-256-GCM+PBKDF2-SHA256");

        let decrypted = decrypt_payload(&vault, "kuro-pass-2026").unwrap();
        assert_eq!(decrypted.bookmarks.len(), 1);
        assert_eq!(decrypted.notes[0].text, "Secret Kuro Note");
        assert_eq!(
            decrypted.settings.get("wallpaper").map(String::as_str),
            Some("street")
        );

        assert!(decrypt_payload(&vault, "wrong-pass").is_err());
    }
}
