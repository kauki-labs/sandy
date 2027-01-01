//! The per-run egress proxy's pure core: CONNECT parsing, the allow-list
//! match, and the address filter. See `docs/decisions/egress-proxy.md`.
//!
//! The core does no I/O. The binary owns sockets, resolution, and timeouts.

mod allow;
pub mod credential;
mod decide;
mod filter;
pub mod forge;
mod head;
pub mod llm;
mod verdict;

pub use allow::{Policy, PolicyError};
pub use decide::{ResolveError, Resolver, decide};
pub use filter::filter_addrs;
pub use head::{HeadRead, Host, MAX_HEAD, Target, classify_host, parse_head, read_head};
pub use llm::{
    ALLOW_LEGACY_HOST_SECRETS_ENV, ANTHROPIC_OAUTH_BETA, CLAUDE_OAUTH_SECRET_NAME, CLAUDE_OAUTH_TOKEN_FILE_ENV,
    CLAUDE_OAUTH_TOKENS_DIR_ENV, LLM_GATEWAY_SECRET_NAME, LLM_GATEWAY_TOKEN_FILE_ENV, LLM_GATEWAY_URL_ENV,
    LlmAuthHeader, LlmProxy, LlmProxyError, LlmRoute, LlmRouteConfig, LlmSourceRoute, OPERATOR_SECRETS_DIR_ENV,
    RouteSource, WELL_KNOWN_LLM_ROUTES, WellKnownLlmRoute, legacy_host_secrets_allowed,
    load_claude_oauth_route_from_settings, load_llm_routes_from_dir, load_llm_routes_from_env,
    load_llm_routes_from_get, load_llm_routes_from_settings, load_secret_file, merge_claude_oauth_route,
    validate_llm_routes_from_env,
};
pub use verdict::{Status, Verdict};
