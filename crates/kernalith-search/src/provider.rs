use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ModelTier {
    /// Local Apple Silicon MLX / Ollama server ($0 cost)
    Local,
    /// Frontier / free-tier remote API (called only when local gets stuck >= 3 steps)
    Escalation,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LlmConfig {
    pub local_base_url: String,
    pub local_model: String,
    pub escalation_base_url: Option<String>,
    pub escalation_model: Option<String>,
    pub escalation_api_key: Option<String>,
    pub max_budget_usd: f64,
}

impl Default for LlmConfig {
    fn default() -> Self {
        Self {
            local_base_url: std::env::var("KERNALITH_LOCAL_URL")
                .unwrap_or_else(|_| "http://127.0.0.1:11434/v1".to_string()),
            local_model: std::env::var("KERNALITH_LOCAL_MODEL")
                .unwrap_or_else(|_| "qwen2.5-coder:7b".to_string()),
            escalation_base_url: std::env::var("KERNALITH_API_URL").ok(),
            escalation_model: std::env::var("KERNALITH_API_MODEL").ok(),
            escalation_api_key: std::env::var("KERNALITH_API_KEY").ok(),
            max_budget_usd: 1.00,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LlmResponse {
    pub tier: ModelTier,
    pub model: String,
    pub content: String,
    pub prompt_tokens: u64,
    pub completion_tokens: u64,
    pub estimated_cost_usd: f64,
}

#[derive(Serialize)]
struct ChatMessage<'a> {
    role: &'a str,
    content: &'a str,
}

#[derive(Serialize)]
struct ChatRequest<'a> {
    model: &'a str,
    temperature: f32,
    max_tokens: u32,
    messages: Vec<ChatMessage<'a>>,
}

#[derive(Deserialize)]
struct ChatCompletion {
    choices: Vec<ChatChoice>,
    usage: Option<ChatUsage>,
}

#[derive(Deserialize)]
struct ChatChoice {
    message: ChatChoiceMessage,
}

#[derive(Deserialize)]
struct ChatChoiceMessage {
    #[serde(default)]
    content: Option<String>,
}

#[derive(Deserialize)]
struct ChatUsage {
    prompt_tokens: Option<u64>,
    completion_tokens: Option<u64>,
}

/// OpenAI-compatible hybrid router: prioritizes $0 local Apple Silicon MLX / Ollama,
/// escalating to remote frontier APIs only on hard stuck proof nodes within strict $ caps.
pub struct LlmClient {
    http: reqwest::blocking::Client,
    config: LlmConfig,
    spent_usd: f64,
}

impl LlmClient {
    pub fn new(config: LlmConfig) -> Self {
        let http = reqwest::blocking::Client::builder()
            .timeout(std::time::Duration::from_secs(120))
            .build()
            .unwrap_or_else(|_| reqwest::blocking::Client::new());
        Self {
            http,
            config,
            spent_usd: 0.0,
        }
    }

    pub fn spent_usd(&self) -> f64 {
        self.spent_usd
    }

    pub fn complete(&mut self, tier: ModelTier, system: &str, user: &str) -> Result<LlmResponse> {
        self.complete_with_temp(tier, system, user, 0.2)
    }

    pub fn complete_with_temp(
        &mut self,
        tier: ModelTier,
        system: &str,
        user: &str,
        temperature: f32,
    ) -> Result<LlmResponse> {
        let effective_tier = match tier {
            ModelTier::Escalation
                if self.config.escalation_base_url.is_none()
                    || self.config.escalation_model.is_none() =>
            {
                ModelTier::Local
            }
            other => other,
        };

        let (base_url, model, api_key) = match effective_tier {
            ModelTier::Local => (
                self.config.local_base_url.clone(),
                self.config.local_model.clone(),
                None,
            ),
            ModelTier::Escalation => {
                if self.spent_usd >= self.config.max_budget_usd {
                    bail!(
                        "Budget guard triggered: spent ${:.4} >= max ${:.4}",
                        self.spent_usd,
                        self.config.max_budget_usd
                    );
                }
                let url = self
                    .config
                    .escalation_base_url
                    .clone()
                    .context("KERNALITH_API_URL not set for escalation tier")?;
                let mdl = self
                    .config
                    .escalation_model
                    .clone()
                    .context("KERNALITH_API_MODEL not set for escalation tier")?;
                (url, mdl, self.config.escalation_api_key.clone())
            }
        };

        let max_tokens: u32 = std::env::var("KERNALITH_MAX_TOKENS")
            .ok()
            .and_then(|s| s.parse().ok())
            .unwrap_or(1200);
        let endpoint = format!("{}/chat/completions", base_url.trim_end_matches('/'));
        let req_body = ChatRequest {
            model: &model,
            temperature,
            max_tokens,
            messages: vec![
                ChatMessage {
                    role: "system",
                    content: system,
                },
                ChatMessage {
                    role: "user",
                    content: user,
                },
            ],
        };

        let mut req = self.http.post(&endpoint).json(&req_body);
        if let Some(key) = api_key {
            req = req.bearer_auth(key);
        }

        let http_resp = req
            .send()
            .with_context(|| format!("Failed to reach LLM endpoint {endpoint}"))?;
        let status = http_resp.status();
        if !status.is_success() {
            let err_body = http_resp.text().unwrap_or_default();
            let snippet: String = err_body.chars().take(400).collect();
            bail!("LLM endpoint {endpoint} returned HTTP {status}: {snippet}");
        }
        let resp: ChatCompletion = http_resp
            .json()
            .context("Failed to decode chat completion JSON")?;

        let content = resp
            .choices
            .into_iter()
            .next()
            .and_then(|c| c.message.content)
            .unwrap_or_default();

        let prompt_tokens = resp.usage.as_ref().and_then(|u| u.prompt_tokens).unwrap_or(0);
        let completion_tokens = resp
            .usage
            .as_ref()
            .and_then(|u| u.completion_tokens)
            .unwrap_or(0);

        let estimated_cost_usd = match effective_tier {
            ModelTier::Local => 0.0,
            ModelTier::Escalation => {
                // Conservative upper-bound estimate ($3/1M input, $15/1M output)
                (prompt_tokens as f64 * 3.0 + completion_tokens as f64 * 15.0) / 1_000_000.0
            }
        };
        self.spent_usd += estimated_cost_usd;

        Ok(LlmResponse {
            tier: effective_tier,
            model,
            content,
            prompt_tokens,
            completion_tokens,
            estimated_cost_usd,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chat_completion_deserializes_null_content_gracefully() {
        let raw = r#"{"choices":[{"message":{"content":null}}],"usage":{"prompt_tokens":10,"completion_tokens":0}}"#;
        let parsed: ChatCompletion = serde_json::from_str(raw).expect("valid JSON");
        let content = parsed
            .choices
            .into_iter()
            .next()
            .and_then(|c| c.message.content)
            .unwrap_or_default();
        assert!(content.is_empty());
    }
}
