//! A run's LLM targets (#1014): which provider the host egress proxy gets a broker lease for, and which models the
//! guest may ask it for. Names only, never a key. The identity profile grants them, a Submit may narrow them, and the
//! executor turns each into one broker-sourced LLM route.

use std::{fmt, str::FromStr};

/// The most models one target's allow-list names.
pub const MAX_LLM_MODELS: usize = 64;

/// The longest model id.
pub const MAX_LLM_MODEL_LEN: usize = 128;

/// A provider the host egress proxy serves a broker-sourced route for. Only these: a target is never a free-form host,
/// so a run cannot point a broker key at an upstream of its choosing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum LlmProvider {
    /// `api.anthropic.com`, guest prefix `/anthropic`.
    Anthropic,
    /// `api.openai.com`, guest prefix `/openai`.
    OpenAi,
    /// `generativelanguage.googleapis.com`, guest prefix `/gemini`.
    Gemini,
    /// `openrouter.ai`, guest prefix `/openrouter/api`.
    OpenRouter,
}

impl LlmProvider {
    /// Every provider, in a fixed order.
    pub const ALL: [Self; 4] = [Self::Anthropic, Self::OpenAi, Self::Gemini, Self::OpenRouter];

    /// The name a profile, a Submit and the wire use.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Anthropic => "anthropic",
            Self::OpenAi => "openai",
            Self::Gemini => "gemini",
            Self::OpenRouter => "openrouter",
        }
    }

    /// The broker target the lease is minted for, which is also the pinned upstream host.
    #[must_use]
    pub const fn broker_target(self) -> &'static str {
        match self {
            Self::Anthropic => "api.anthropic.com",
            Self::OpenAi => "api.openai.com",
            Self::Gemini => "generativelanguage.googleapis.com",
            Self::OpenRouter => "openrouter.ai",
        }
    }

    /// The guest-facing route prefix on the proxy's LLM listener. The proxy replaces it with [`Self::upstream`], so the
    /// two carry the same path: the guest's `OPENROUTER_BASE_URL` ends in `/openrouter/api/v1`, and the broker's
    /// `openrouter.ai` rule names `https://openrouter.ai/api` as its upstream.
    #[must_use]
    pub const fn prefix(self) -> &'static str {
        match self {
            Self::Anthropic => "/anthropic",
            Self::OpenAi => "/openai",
            Self::Gemini => "/gemini",
            Self::OpenRouter => "/openrouter/api",
        }
    }

    /// The pinned upstream base the prefix maps to, when the broker's lease names none.
    #[must_use]
    pub const fn upstream(self) -> &'static str {
        match self {
            Self::Anthropic => "https://api.anthropic.com",
            Self::OpenAi => "https://api.openai.com",
            Self::Gemini => "https://generativelanguage.googleapis.com",
            Self::OpenRouter => "https://openrouter.ai/api",
        }
    }

    /// The first path segment of [`Self::prefix`] (`openrouter` for `/openrouter/api`).
    #[must_use]
    pub fn segment(self) -> &'static str {
        self.prefix().split('/').nth(1).unwrap_or_default()
    }

    /// Whether the proxy can enforce a model allow-list for this provider. Gemini names the model in the path, not
    /// in a JSON `model` field, so a list for it is refused rather than left unenforced.
    #[must_use]
    pub const fn enforces_models(self) -> bool {
        !matches!(self, Self::Gemini)
    }

    /// The provider whose guest prefix is `prefix`.
    #[must_use]
    pub fn from_prefix(prefix: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|p| p.prefix() == prefix)
    }
}

impl fmt::Display for LlmProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

impl FromStr for LlmProvider {
    type Err = LlmTargetError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::ALL
            .into_iter()
            .find(|p| p.name() == s)
            .ok_or(LlmTargetError::UnknownProvider)
    }
}

/// One LLM target: a provider and the models the guest may ask for. An empty list means any model the broker key
/// serves.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LlmTarget {
    /// The provider.
    pub provider: LlmProvider,
    /// The model allow-list, sorted and without duplicates.
    pub models: Vec<String>,
}

/// Why an LLM target was refused. The text never repeats the offending value.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum LlmTargetError {
    /// Not one of the known providers.
    #[error("an LLM target's provider must be one of anthropic, openai, gemini, openrouter")]
    UnknownProvider,
    /// A model id breaks the grammar.
    #[error(
        "a model id must be 1 to {MAX_LLM_MODEL_LEN} visible ASCII characters with no ',' or '=', and a target names \
         at most {MAX_LLM_MODELS}"
    )]
    InvalidModel,
    /// A model list for a provider whose model the proxy cannot check.
    #[error("the proxy cannot enforce a model allow-list for gemini (the model is in the path); name gemini alone")]
    ModelsNotEnforceable,
    /// Two targets name one provider.
    #[error("each provider may appear in at most one LLM target")]
    DuplicateProvider,
}

impl LlmTarget {
    /// A target from its parts, checked: a known provider, model ids in the grammar, no list where it cannot be
    /// enforced. The models come back sorted and deduplicated.
    ///
    /// # Errors
    /// The [`LlmTargetError`] naming the rule.
    pub fn new(provider: &str, models: &[String]) -> Result<Self, LlmTargetError> {
        let provider = provider.parse::<LlmProvider>()?;
        if models.len() > MAX_LLM_MODELS || !models.iter().all(|m| model_ok(m)) {
            return Err(LlmTargetError::InvalidModel);
        }
        if !models.is_empty() && !provider.enforces_models() {
            return Err(LlmTargetError::ModelsNotEnforceable);
        }
        let mut models = models.to_vec();
        models.sort();
        models.dedup();
        Ok(Self { provider, models })
    }

    /// Check a list of targets: each valid, and one per provider.
    ///
    /// # Errors
    /// The first rule a target breaks.
    pub fn check_unique(targets: &[Self]) -> Result<(), LlmTargetError> {
        let mut seen = Vec::with_capacity(targets.len());
        for target in targets {
            if seen.contains(&target.provider) {
                return Err(LlmTargetError::DuplicateProvider);
            }
            seen.push(target.provider);
        }
        Ok(())
    }
}

/// `PROVIDER` or `PROVIDER=MODEL[,MODEL...]`, the `--llm-target` grammar.
impl FromStr for LlmTarget {
    type Err = LlmTargetError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.split_once('=') {
            None => Self::new(s, &[]),
            Some((provider, models)) => {
                let models: Vec<String> = models.split(',').map(str::to_owned).collect();
                Self::new(provider, &models)
            }
        }
    }
}

fn model_ok(model: &str) -> bool {
    !model.is_empty()
        && model.len() <= MAX_LLM_MODEL_LEN
        && model.bytes().all(|b| b.is_ascii_graphic() && b != b',' && b != b'=')
}

#[cfg(test)]
mod grammar {
    use super::*;

    #[test]
    fn llm_target_should_parse_provider_alone_and_with_sorted_unique_models() {
        assert_eq!(
            "openrouter".parse::<LlmTarget>(),
            Ok(LlmTarget {
                provider: LlmProvider::OpenRouter,
                models: Vec::new()
            })
        );
        assert_eq!(
            "anthropic=claude-b,claude-a,claude-b".parse::<LlmTarget>(),
            Ok(LlmTarget {
                provider: LlmProvider::Anthropic,
                models: vec!["claude-a".to_owned(), "claude-b".to_owned()]
            })
        );
    }

    #[test]
    fn llm_target_should_refuse_unknown_provider_bad_model_and_gemini_models() {
        assert_eq!(
            "evil.example".parse::<LlmTarget>(),
            Err(LlmTargetError::UnknownProvider)
        );
        assert_eq!(
            "openrouter.ai".parse::<LlmTarget>(),
            Err(LlmTargetError::UnknownProvider)
        );
        assert_eq!("openai=".parse::<LlmTarget>(), Err(LlmTargetError::InvalidModel));
        assert_eq!("openai=a b".parse::<LlmTarget>(), Err(LlmTargetError::InvalidModel));
        assert_eq!("openai=a,,b".parse::<LlmTarget>(), Err(LlmTargetError::InvalidModel));
        assert_eq!(
            "gemini=gemini-pro".parse::<LlmTarget>(),
            Err(LlmTargetError::ModelsNotEnforceable)
        );
        let too_many: Vec<String> = (0..=MAX_LLM_MODELS).map(|i| format!("m{i}")).collect();
        assert_eq!(LlmTarget::new("openai", &too_many), Err(LlmTargetError::InvalidModel));
    }

    #[test]
    fn llm_target_should_refuse_two_targets_for_one_provider() {
        let a = "openai".parse::<LlmTarget>().expect("valid");
        let b = "openai=gpt".parse::<LlmTarget>().expect("valid");
        assert_eq!(LlmTarget::check_unique(&[a, b]), Err(LlmTargetError::DuplicateProvider));
    }

    #[test]
    fn llm_provider_should_map_prefix_back_to_provider() {
        for provider in LlmProvider::ALL {
            assert_eq!(LlmProvider::from_prefix(provider.prefix()), Some(provider));
        }
        assert_eq!(LlmProvider::from_prefix("/forge"), None);
        assert_eq!(LlmProvider::OpenRouter.segment(), "openrouter");
    }

    /// The proxy joins the upstream base and the path after the prefix, so both must end in the same path: the
    /// guest's `/openrouter/api/v1/chat/completions` reaches `https://openrouter.ai/api/v1/chat/completions`.
    #[test]
    fn llm_provider_should_pair_prefix_and_upstream_with_the_same_path() {
        for provider in LlmProvider::ALL {
            let upstream_path = provider
                .upstream()
                .strip_prefix("https://")
                .and_then(|rest| rest.find('/').map(|i| &rest[i..]))
                .unwrap_or_default();
            let prefix_path = &provider.prefix()[1 + provider.segment().len()..];
            assert_eq!(upstream_path, prefix_path, "{provider}");
            assert!(provider.upstream().contains(provider.broker_target()), "{provider}");
        }
    }
}
