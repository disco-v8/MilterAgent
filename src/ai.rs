//! Shared Chat HTTP and process-lifetime admission. No mail result is cached here.
//! reqwest supplies HTTPS/JSON; Tokio supplies deadlines and asynchronous notification.

use reqwest::header::{AUTHORIZATION, HeaderValue};
use serde_json::{Value, json};
use std::{
    collections::HashMap,
    fmt,
    future::{Future, poll_fn},
    io,
    pin::Pin,
    sync::{Arc, Mutex, OnceLock},
    task::{Context, Poll},
    time::Duration,
};
use tokio::{
    sync::{Notify, broadcast},
    time::{Instant, sleep_until},
};

pub const CONFIG_KEYS: [&str; 8] = [
    "AI_enabled",
    "AI_provider",
    "AI_model",
    "AI_credential",
    "AI_timeout_ms",
    "AI_max_concurrent_requests",
    "AI_max_text_kib",
    "AI_prompt_file",
];
const MAX_RESPONSE_BYTES: usize = 64 * 1024;
const MAX_OUTPUT_TOKENS: usize = 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Classification {
    Safe,
    Spam,
    Virus,
    Warn,
}

impl Classification {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Safe => "safe",
            Self::Spam => "spam",
            Self::Virus => "virus",
            Self::Warn => "warn",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AiFailure {
    Disabled,
    Configuration,
    MissingInput,
    Timeout,
    Transport,
    Http(u16),
    InvalidResponse,
    ResponseTooLarge,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AiResult {
    Classified(Classification),
    Unavailable(AiFailure),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Provider {
    OpenAi,
    Gemini,
}

impl Provider {
    fn endpoint(self) -> &'static str {
        match self {
            Self::OpenAi => "https://api.openai.com/v1/chat/completions",
            Self::Gemini => {
                "https://generativelanguage.googleapis.com/v1beta/openai/chat/completions"
            }
        }
    }
}

#[derive(Clone)]
pub struct AiSettings {
    pub provider: Provider,
    pub model: String,
    credential: HeaderValue,
    pub prompt: Arc<str>,
    pub timeout: Duration,
    pub max_text_bytes: usize,
    endpoint: String,
}

// Config is Debug elsewhere; neither the prompt nor credentials may be exposed by it.
impl fmt::Debug for AiSettings {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AiSettings")
            .field("provider", &self.provider)
            .field("timeout", &self.timeout)
            .field("max_text_bytes", &self.max_text_bytes)
            .finish_non_exhaustive()
    }
}

#[derive(Clone, Debug)]
pub struct AiConfig {
    pub settings: Option<Arc<AiSettings>>,
    pub max_concurrent_requests: Option<usize>,
    pub unavailable: AiFailure,
}

impl Default for AiConfig {
    fn default() -> Self {
        Self {
            settings: None,
            max_concurrent_requests: Some(2),
            unavailable: AiFailure::Disabled,
        }
    }
}

#[derive(Default)]
pub struct AiOptions {
    values: HashMap<String, String>,
}

impl AiOptions {
    pub fn set(&mut self, key: &str, value: &str) {
        self.values.insert(key.to_string(), value.to_string());
    }

    pub fn finish(self) -> AiConfig {
        let mut config = AiConfig::default();
        let parsed = (|| -> Result<bool, String> {
            let enabled_value = self
                .values
                .get("AI_enabled")
                .map(|s| s.to_ascii_lowercase());
            let enabled = match enabled_value.as_deref() {
                None | Some("no" | "false" | "0") => false,
                Some("yes" | "true" | "1") => true,
                _ => return Err("invalid AI_enabled".into()),
            };
            let number = |key: &str, default: u64| -> Result<u64, String> {
                self.values.get(key).map_or(Ok(default), |value| {
                    value.parse().map_err(|_| format!("invalid {key}"))
                })
            };
            let limit = self
                .values
                .get("AI_max_concurrent_requests")
                .map_or(Ok(2usize), |value| value.parse::<usize>())
                .map_err(|_| "invalid AI_max_concurrent_requests")?;
            config.max_concurrent_requests = Some(limit);
            let millis = number("AI_timeout_ms", 10000)?;
            if millis == 0
                || Instant::now()
                    .checked_add(Duration::from_millis(millis))
                    .is_none()
            {
                return Err("invalid AI_timeout_ms".into());
            }
            let kib = number("AI_max_text_kib", 64)?;
            if !matches!(kib, 16 | 32 | 64 | 128 | 256) {
                return Err("invalid AI_max_text_kib".into());
            }
            let provider = match self.values.get("AI_provider").map(String::as_str) {
                Some("openai") => Some(Provider::OpenAi),
                Some("gemini") => Some(Provider::Gemini),
                None => None,
                _ => return Err("invalid AI_provider".into()),
            };
            for key in ["AI_model", "AI_credential", "AI_prompt_file"] {
                if self.values.get(key).is_some_and(String::is_empty) {
                    return Err(format!("invalid {key}"));
                }
            }
            if let Some(reference) = self.values.get("AI_credential") {
                let valid = reference
                    .strip_prefix("env:")
                    .is_some_and(|name| !name.is_empty())
                    || reference
                        .strip_prefix("file:")
                        .is_some_and(|path| std::path::Path::new(path).is_absolute());
                if !valid {
                    return Err(
                        "AI_credential must reference env: or an absolute file: path".into(),
                    );
                }
            }
            if !enabled {
                return Ok(false);
            }
            let required = |key: &str| -> Result<&str, String> {
                self.values
                    .get(key)
                    .filter(|value| !value.is_empty())
                    .map(String::as_str)
                    .ok_or_else(|| format!("missing {key}"))
            };
            let provider = provider.ok_or("missing AI_provider")?;
            let model = required("AI_model")?.to_string();
            let prompt = std::fs::read_to_string(required("AI_prompt_file")?)
                .map_err(|_| "AI_prompt_file is unreadable or not UTF-8")?;
            if prompt.trim().is_empty() {
                return Err("AI_prompt_file is empty".into());
            }
            let reference = required("AI_credential")?;
            let credential = if let Some(name) = reference.strip_prefix("env:") {
                std::env::var(name).map_err(|_| "AI_credential environment reference failed")?
            } else if let Some(path) = reference.strip_prefix("file:") {
                if !std::path::Path::new(path).is_absolute() {
                    return Err("AI_credential file path must be absolute".into());
                }
                std::fs::read_to_string(path).map_err(|_| "AI_credential file reference failed")?
            } else {
                return Err("AI_credential must use env: or file:".into());
            };
            // A file's final newline is not part of a bearer token; prompts are never trimmed.
            let token = credential.trim();
            if token.is_empty() {
                return Err("AI_credential is empty".into());
            }
            let mut credential = HeaderValue::from_str(&format!("Bearer {token}"))
                .map_err(|_| "AI_credential cannot be used as an HTTP header")?;
            credential.set_sensitive(true);
            config.settings = Some(Arc::new(AiSettings {
                provider,
                model,
                credential,
                prompt: prompt.into(),
                timeout: Duration::from_millis(millis),
                max_text_bytes: kib as usize * 1024,
                endpoint: provider.endpoint().into(),
            }));
            Ok(true)
        })();
        match parsed {
            Ok(true) => {}
            Ok(false) => config.unavailable = AiFailure::Disabled,
            Err(reason) => {
                config.settings = None;
                config.unavailable = AiFailure::Configuration;
                // Do not publish a substituted global limit after an invalid configuration.
                config.max_concurrent_requests = None;
                crate::printdaytimeln!(crate::init::LOG_INFO, "[ai] unavailable reason={}", reason);
            }
        }
        config
    }
}

struct GateState {
    limit: usize,
    active: usize,
}

pub struct AiService {
    state: Mutex<GateState>,
    changed: Notify,
    // This caches an HTTP client only, never a message result or an API error.
    client: OnceLock<reqwest::Client>,
}

struct AiLease(Arc<AiService>);

impl Drop for AiLease {
    fn drop(&mut self) {
        let mut state = self.0.state.lock().unwrap_or_else(|error| {
            crate::printdaytimeln!(
                crate::init::LOG_INFO,
                "[ai] gate recovery reason=poisoned state during release"
            );
            error.into_inner()
        });
        if let Some(active) = state.active.checked_sub(1) {
            state.active = active;
        } else {
            crate::printdaytimeln!(
                crate::init::LOG_INFO,
                "[ai] gate invariant failure reason=release without active request"
            );
        }
        drop(state);
        self.0.changed.notify_waiters();
    }
}

impl AiService {
    pub fn new(limit: usize) -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(GateState { limit, active: 0 }),
            changed: Notify::new(),
            client: OnceLock::new(),
        })
    }

    #[cfg(test)]
    pub(crate) fn test_config(endpoint: String, timeout: Duration) -> AiConfig {
        let mut credential = HeaderValue::from_static("Bearer synthetic-test-key");
        credential.set_sensitive(true);
        AiConfig {
            settings: Some(Arc::new(AiSettings {
                provider: Provider::OpenAi,
                model: "synthetic-model".into(),
                credential,
                prompt: "  synthetic prompt\n日本語\n".into(),
                timeout,
                max_text_bytes: 65536,
                endpoint,
            })),
            ..AiConfig::default()
        }
    }

    pub fn update_limit(&self, limit: usize) -> io::Result<()> {
        self.state
            .lock()
            .map_err(|_| io::Error::other("AI gate state poisoned"))?
            .limit = limit;
        self.changed.notify_waiters();
        Ok(())
    }

    async fn acquire(self: &Arc<Self>) -> io::Result<AiLease> {
        loop {
            // notify_waiters also reaches futures created before their first poll.
            let notified = self.changed.notified();
            {
                let mut state = self
                    .state
                    .lock()
                    .map_err(|_| io::Error::other("AI gate state poisoned"))?;
                if state.limit == 0 || state.active < state.limit {
                    state.active = state
                        .active
                        .checked_add(1)
                        .ok_or_else(|| io::Error::other("AI gate counter overflow"))?;
                    return Ok(AiLease(Arc::clone(self)));
                }
            }
            notified.await;
        }
    }

    fn http_client(&self) -> Result<&reqwest::Client, AiFailure> {
        if self.client.get().is_none() {
            let client = reqwest::Client::builder()
                .http1_only()
                .redirect(reqwest::redirect::Policy::none())
                .connect_timeout(Duration::from_secs(3))
                .build()
                .map_err(|_| AiFailure::Transport)?;
            let _ = self.client.set(client);
        }
        self.client.get().ok_or(AiFailure::Transport)
    }

    pub async fn classify(
        self: &Arc<Self>,
        settings: &AiSettings,
        input: &str,
        shutdown: &mut broadcast::Receiver<()>,
    ) -> io::Result<AiResult> {
        let deadline = Instant::now()
            .checked_add(settings.timeout)
            .ok_or_else(|| io::Error::other("invalid AI deadline"))?;
        let operation = async {
            let _lease = self.acquire().await?;
            let result = self.request(settings, input, deadline).await;
            Ok::<_, io::Error>(match result {
                Ok(classification) => AiResult::Classified(classification),
                Err(reason) => AiResult::Unavailable(reason),
            })
        };
        tokio::select! {
            biased;
            _ = shutdown.recv() => Err(io::Error::new(io::ErrorKind::Interrupted, "AI connection shutdown")),
            result = deadline_first(deadline, operation) => {
                match result {
                    Ok(Err(error)) => Err(error),
                    Ok(Ok(result)) if Instant::now() < deadline => Ok(result),
                    _ => Ok(AiResult::Unavailable(AiFailure::Timeout)),
                }
            }
        }
    }

    async fn request(
        &self,
        settings: &AiSettings,
        input: &str,
        deadline: Instant,
    ) -> Result<Classification, AiFailure> {
        if Instant::now() >= deadline {
            return Err(AiFailure::Timeout);
        }
        let mut body = json!({
            "model": settings.model,
            "messages": [
                {"role": "system", "content": &*settings.prompt},
                {"role": "user", "content": input}
            ],
            "stream": false,
            "n": 1
        });
        match settings.provider {
            Provider::OpenAi => {
                body["store"] = json!(false);
                body["max_completion_tokens"] = json!(MAX_OUTPUT_TOKENS);
            }
            Provider::Gemini => body["max_tokens"] = json!(MAX_OUTPUT_TOKENS),
        }
        let mut request = self
            .http_client()?
            .post(&settings.endpoint)
            .header(AUTHORIZATION, settings.credential.clone())
            .json(&body)
            .build()
            .map_err(|_| AiFailure::Transport)?;
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(AiFailure::Timeout);
        }
        // reqwest also checks this remaining budget before advancing its connection future.
        // The outer guard still owns admission time and checks every MilterAgent-driven poll.
        *request.timeout_mut() = Some(remaining);
        let mut response = self
            .http_client()?
            .execute(request)
            .await
            .map_err(|_| AiFailure::Transport)?;
        if !response.status().is_success() {
            return Err(AiFailure::Http(response.status().as_u16()));
        }
        let mut bytes = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(|_| AiFailure::Transport)? {
            if chunk.len() > MAX_RESPONSE_BYTES.saturating_sub(bytes.len()) {
                return Err(AiFailure::ResponseTooLarge);
            }
            bytes.extend_from_slice(&chunk);
        }
        let result = validate_response(&bytes)?;
        if Instant::now() >= deadline {
            return Err(AiFailure::Timeout);
        }
        Ok(result)
    }
}

fn poll_before_deadline<F: Future>(
    now: Instant,
    deadline: Instant,
    operation: Pin<&mut F>,
    cx: &mut Context<'_>,
) -> Poll<Result<F::Output, AiFailure>> {
    if now >= deadline {
        return Poll::Ready(Err(AiFailure::Timeout));
    }
    operation.poll(cx).map(Ok)
}

async fn deadline_first<F: Future>(
    deadline: Instant,
    operation: F,
) -> Result<F::Output, AiFailure> {
    let mut operation = Box::pin(operation);
    let mut timer = Box::pin(sleep_until(deadline));
    poll_fn(|cx| {
        // Tokio Timeout polls its value first; an expired operation must not be resumed.
        if timer.as_mut().poll(cx).is_ready() {
            return Poll::Ready(Err(AiFailure::Timeout));
        }
        match poll_before_deadline(Instant::now(), deadline, operation.as_mut(), cx) {
            Poll::Ready(Ok(_)) if Instant::now() >= deadline => {
                Poll::Ready(Err(AiFailure::Timeout))
            }
            result => result,
        }
    })
    .await
}

fn validate_response(bytes: &[u8]) -> Result<Classification, AiFailure> {
    let value: Value = serde_json::from_slice(bytes).map_err(|_| AiFailure::InvalidResponse)?;
    if !value["error"].is_null() {
        return Err(AiFailure::InvalidResponse);
    }
    let choices = value["choices"]
        .as_array()
        .filter(|choices| choices.len() == 1)
        .ok_or(AiFailure::InvalidResponse)?;
    let choice = &choices[0];
    let message = &choice["message"];
    if choice["finish_reason"] != "stop"
        || message["role"] != "assistant"
        || !message["refusal"].is_null()
        || !message["function_call"].is_null()
        || !(message["tool_calls"].is_null()
            || message["tool_calls"].as_array().is_some_and(Vec::is_empty))
    {
        return Err(AiFailure::InvalidResponse);
    }

    match message["content"].as_str() {
        Some("safe") => Ok(Classification::Safe),
        Some("spam") => Ok(Classification::Spam),
        Some("virus") => Ok(Classification::Virus),
        Some("warn") => Ok(Classification::Warn),
        _ => Err(AiFailure::InvalidResponse),
    }
}

#[cfg(test)]
#[path = "ai_tests.rs"]
mod tests;
