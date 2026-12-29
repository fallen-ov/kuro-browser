use crate::security::AiConfig;
use crate::storage::AiMessage;
use serde::{Deserialize, Serialize};
use std::time::Duration;

#[derive(Serialize, Deserialize, Clone, Default)]
pub struct TabContext {
    pub url: String,
    pub title: String,
    pub text: String,
}

pub struct AiChatClient {
    client: reqwest::Client,
}

impl AiChatClient {
    pub fn new() -> Self {
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(45))
            .user_agent("KuroBrowser/1.0")
            .build()
            .expect("ai reqwest client");
        Self { client }
    }

    pub async fn send_chat(
        &self,
        cfg: &AiConfig,
        history: &[AiMessage],
        user_message: &str,
        page_ctx: Option<&TabContext>,
    ) -> Result<String, String> {
        if cfg.api_key.trim().is_empty() {
            return Err(
                "Не задан AI API ключ. Добавьте ключ Gemini или OpenAI в панели «Защита» или «AI»."
                    .into(),
            );
        }

        let system_prompt = "Ты встроенный AI-ассистент браузера Kuro. Отвечай чётко, лаконично и по делу на русском языке (или на языке пользователя). Если прикреплён контекст текущей веб-страницы, опирайся прежде всего на него.";

        let enriched_user = if let Some(ctx) = page_ctx {
            let excerpt: String = ctx.text.chars().take(11000).collect();
            format!(
                "[Контекст открытой вкладки]\nЗаголовок: {}\nURL: {}\nТекст страницы:\n{}\n\n[Запрос пользователя]\n{}",
                ctx.title, ctx.url, excerpt, user_message
            )
        } else {
            user_message.to_string()
        };

        let provider = cfg.provider.to_lowercase();
        if provider == "openai" || !cfg.base_url.trim().is_empty() {
            self.call_openai_compat(cfg, system_prompt, history, &enriched_user)
                .await
        } else {
            self.call_gemini(cfg, system_prompt, history, &enriched_user)
                .await
        }
    }

    async fn call_openai_compat(
        &self,
        cfg: &AiConfig,
        system_prompt: &str,
        history: &[AiMessage],
        user_prompt: &str,
    ) -> Result<String, String> {
        let base = if cfg.base_url.trim().is_empty() {
            "https://api.openai.com/v1"
        } else {
            cfg.base_url.trim().trim_end_matches('/')
        };
        let model = if cfg.model.trim().is_empty() {
            "gpt-4o-mini"
        } else {
            cfg.model.trim()
        };

        let mut messages = vec![serde_json::json!({
            "role": "system",
            "content": system_prompt
        })];

        let tail_start = history.len().saturating_sub(12);
        for m in &history[tail_start..] {
            messages.push(serde_json::json!({
                "role": if m.role == "assistant" { "assistant" } else { "user" },
                "content": m.content
            }));
        }
        messages.push(serde_json::json!({
            "role": "user",
            "content": user_prompt
        }));

        let body = serde_json::json!({
            "model": model,
            "messages": messages,
            "temperature": 0.4,
            "max_tokens": 2048
        });

        let resp = self
            .client
            .post(format!("{}/chat/completions", base))
            .header("Authorization", format!("Bearer {}", cfg.api_key.trim()))
            .json(&body)
            .send()
            .await
            .map_err(|e| format!("Сетевая ошибка AI: {}", e))?;

        let status = resp.status();
        let val: serde_json::Value = resp
            .json()
            .await
            .map_err(|e| format!("Ошибка ответа AI (HTTP {}): {}", status, e))?;

        if !status.is_success() {
            let err_msg = val["error"]["message"]
                .as_str()
                .unwrap_or("Не удалось получить ответ от OpenAI-совместимого API");
            return Err(format!("AI HTTP {}: {}", status.as_u16(), err_msg));
        }

        val["choices"][0]["message"]["content"]
            .as_str()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .ok_or_else(|| "Пустой ответ от AI-модели".into())
    }

    async fn send_gemini_once(
        &self,
        model: &str,
        api_key: &str,
        body: &serde_json::Value,
    ) -> Result<String, (u16, String)> {
        if model.is_empty()
            || model.len() > 80
            || !model
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        {
            return Err((400, "Некорректное имя модели Gemini".into()));
        }
        let endpoint = format!(
            "https://generativelanguage.googleapis.com/v1beta/models/{}:generateContent",
            model
        );

        let resp = self
            .client
            .post(endpoint)
            .header("x-goog-api-key", api_key)
            .json(body)
            .send()
            .await
            .map_err(|e| (0, format!("Сетевая ошибка Gemini: {}", e)))?;

        let status = resp.status();
        let val: serde_json::Value = resp
            .json()
            .await
            .map_err(|e| (status.as_u16(), format!("Ошибка ответа Gemini (HTTP {}): {}", status, e)))?;

        if !status.is_success() {
            let err_msg = val["error"]["message"]
                .as_str()
                .unwrap_or("Не удалось получить ответ от Gemini API");
            return Err((
                status.as_u16(),
                format!("Gemini HTTP {}: {}", status.as_u16(), err_msg),
            ));
        }

        val["candidates"][0]["content"]["parts"][0]["text"]
            .as_str()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .ok_or_else(|| (status.as_u16(), "Пустой ответ от Gemini".into()))
    }

    async fn call_gemini(
        &self,
        cfg: &AiConfig,
        system_prompt: &str,
        history: &[AiMessage],
        user_prompt: &str,
    ) -> Result<String, String> {
        const FALLBACK_MODEL: &str = "gemini-2.5-flash";
        let model = if cfg.model.trim().is_empty() {
            FALLBACK_MODEL
        } else {
            cfg.model.trim()
        };

        let mut contents = Vec::new();
        let tail_start = history.len().saturating_sub(12);
        for m in &history[tail_start..] {
            contents.push(serde_json::json!({
                "role": if m.role == "assistant" { "model" } else { "user" },
                "parts": [{ "text": m.content }]
            }));
        }
        contents.push(serde_json::json!({
            "role": "user",
            "parts": [{ "text": user_prompt }]
        }));

        let body = serde_json::json!({
            "systemInstruction": { "parts": [{ "text": system_prompt }] },
            "contents": contents,
            "generationConfig": {
                "temperature": 0.4,
                "maxOutputTokens": 2048
            }
        });

        let api_key = cfg.api_key.trim();
        match self.send_gemini_once(model, api_key, &body).await {
            Ok(text) => Ok(text),
            Err((code, msg)) => {
                // Auto-fallback to gemini-2.5-flash if user typed a deprecated/unavailable model name
                if model != FALLBACK_MODEL && (code == 404 || code == 400) {
                    if let Ok(fallback_text) =
                        self.send_gemini_once(FALLBACK_MODEL, api_key, &body).await
                    {
                        return Ok(fallback_text);
                    }
                }
                Err(msg)
            }
        }
    }
}
