//! Remote mode: the CLI reaches the hosted broker (`/v1/*`) over mutual TLS instead of the local control socket.
//!
//! [`Transport::resolve`] picks local or remote from the flags and environment. Remote needs the broker URL, its
//! pinned certificate fingerprint and a client identity ([`identity`]); a missing pin is an error, never "trust
//! anything". [`client::RemoteClient`] is the HTTP client every broker route is built on.

pub mod client;
mod dispatch;
pub mod identity;
mod jobs;
pub mod stream;

use std::{ffi::OsString, path::PathBuf};

pub use client::{RemoteClient, Reply};
pub use dispatch::dispatch;
pub use identity::{IdentityError, IdentitySource, Limits};
use sandy_conn::Fingerprint;

/// The remote-mode flags. Each also reads an environment variable when its flag is absent (`--identity-cmd` does
/// not: a command line is not something to leave in the environment).
#[derive(Clone, Default, clap::Args)]
pub struct RemoteFlags {
    /// Reach the hosted broker at this `https://host[:port]` URL over mutual TLS, instead of the local socket
    /// (env `SANDY_BROKER_URL`). Needs `--broker-fingerprint` and one of `--identity-cmd`/`--identity-dir`.
    #[arg(long, value_name = "URL", global = true)]
    pub broker: Option<String>,
    /// The broker certificate's SHA-256 fingerprint, 64 hex characters (env `SANDY_BROKER_FINGERPRINT`).
    #[arg(long, value_name = "HEX", global = true)]
    pub broker_fingerprint: Option<String>,
    /// A directory holding the client `cert.pem` chain and a `key.pem` only you can read (env `SANDY_IDENTITY_DIR`).
    #[arg(long, value_name = "DIR", global = true)]
    pub identity_dir: Option<PathBuf>,
    /// A command that prints `{"cert": PEM chain, "key": PEM, "not_after": RFC 3339}` on stdout. Split like a shell
    /// would but run without one; the key stays in memory.
    #[arg(long, value_name = "CMD", global = true)]
    pub identity_cmd: Option<String>,
}

impl std::fmt::Debug for RemoteFlags {
    /// Never the command line: an argument may carry a credential.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RemoteFlags")
            .field("broker", &self.broker)
            .field("identity_cmd", &self.identity_cmd.as_ref().map(|_| ".."))
            .finish_non_exhaustive()
    }
}

impl RemoteFlags {
    /// Fill each flag the command line left out from its environment variable, read through `env`. An empty value
    /// counts as unset.
    #[must_use]
    pub fn with_env(mut self, env: impl Fn(&str) -> Option<OsString>) -> Self {
        let get = |name: &str| env(name).filter(|v| !v.is_empty());
        if self.broker.is_none() {
            // Lossy, not dropped: bytes that are not UTF-8 fail the URL parse, they must not fall back to local.
            self.broker = get("SANDY_BROKER_URL").map(|v| v.to_string_lossy().into_owned());
        }
        if self.broker_fingerprint.is_none() {
            self.broker_fingerprint = get("SANDY_BROKER_FINGERPRINT").map(|v| v.to_string_lossy().into_owned());
        }
        if self.identity_dir.is_none() {
            self.identity_dir = get("SANDY_IDENTITY_DIR").map(PathBuf::from);
        }
        self
    }

    /// Whether any remote flag is set.
    #[must_use]
    pub fn any(&self) -> bool {
        self.broker.is_some()
            || self.broker_fingerprint.is_some()
            || self.identity_dir.is_some()
            || self.identity_cmd.is_some()
    }
}

/// Why the remote configuration was refused.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum ConfigError {
    /// Remote flags and `$SANDY_SOCK` both select a transport.
    #[error("remote flags (--broker and friends) and $SANDY_SOCK both pick a transport; unset one")]
    BothTransports,
    /// Some remote flag is set but the URL is not.
    #[error("--broker (or SANDY_BROKER_URL) is required when any remote flag is set")]
    NoBroker,
    /// The pin is missing.
    #[error("--broker-fingerprint (or SANDY_BROKER_FINGERPRINT) is required: the broker certificate must be pinned")]
    NoFingerprint,
    /// The pin is not 64 hex characters.
    #[error("the broker fingerprint is not 64 hex characters")]
    BadFingerprint,
    /// No identity source, or two.
    #[error("give exactly one of --identity-cmd and --identity-dir")]
    IdentitySource,
    /// The broker URL is refused.
    #[error("the broker URL is refused: {0}")]
    BadUrl(&'static str),
}

/// The broker's address, from a URL that is `https`, has no userinfo, path, query or fragment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BrokerUrl {
    /// Host name or IP literal, without brackets.
    pub host: String,
    /// TCP port, 443 when the URL names none.
    pub port: u16,
}

impl BrokerUrl {
    /// `host:port` as a Host header names it: an IPv6 literal keeps its brackets.
    #[must_use]
    pub fn authority(&self) -> String {
        if self.host.contains(':') {
            format!("[{}]:{}", self.host, self.port)
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }

    /// Parse and check `raw`. The refusals do not echo the URL: it may carry a password in its userinfo.
    ///
    /// # Errors
    /// [`ConfigError::BadUrl`] for a non-`https` scheme, userinfo, a path other than `/`, a query or fragment, no
    /// host, or text that is not a URL.
    pub fn parse(raw: &str) -> Result<Self, ConfigError> {
        let bad = ConfigError::BadUrl;
        if raw.contains('#') {
            return Err(bad("a fragment is not allowed"));
        }
        let uri: hyper::Uri = raw.parse().map_err(|_| bad("not a valid URL"))?;
        if uri.scheme_str() != Some("https") {
            return Err(bad("the scheme must be https"));
        }
        let authority = uri.authority().ok_or_else(|| bad("no host"))?;
        if authority.as_str().contains('@') {
            return Err(bad("userinfo is not allowed"));
        }
        if uri.query().is_some() || !matches!(uri.path(), "" | "/") {
            return Err(bad("a path or query is not allowed"));
        }
        // `http::Uri` leaves a port that is not a number as "no port": a typo must not become 443.
        let text = authority.as_str();
        let port = match text.rfind(':').filter(|&i| !text[i..].contains(']')) {
            None => 443,
            Some(_) => authority.port_u16().ok_or_else(|| bad("the port is not a number"))?,
        };
        let host = authority.host().trim_start_matches('[').trim_end_matches(']');
        if host.is_empty() {
            return Err(bad("no host"));
        }
        Ok(Self {
            host: host.to_owned(),
            port,
        })
    }
}

/// A complete, checked remote configuration.
#[derive(Debug, Clone)]
pub struct RemoteConfig {
    /// Where the broker listens.
    pub url: BrokerUrl,
    /// The pinned broker certificate.
    pub fingerprint: Fingerprint,
    /// Where the client identity comes from.
    pub identity: IdentitySource,
}

/// How this invocation reaches sandyd.
#[derive(Debug, Clone)]
pub enum Transport {
    /// The local control socket, exactly as without remote mode.
    Local,
    /// The hosted broker over mutual TLS.
    Remote(RemoteConfig),
}

impl Transport {
    /// Choose the transport. No remote flag or variable gives [`Transport::Local`]. `local_sock` is `$SANDY_SOCK`:
    /// when it is set as well, the choice is ambiguous and refused.
    ///
    /// # Errors
    /// [`ConfigError`] as its variants say.
    pub fn resolve(flags: &RemoteFlags, local_sock: Option<&std::ffi::OsStr>) -> Result<Self, ConfigError> {
        if !flags.any() {
            return Ok(Self::Local);
        }
        if local_sock.is_some_and(|s| !s.is_empty()) {
            return Err(ConfigError::BothTransports);
        }
        let url = BrokerUrl::parse(flags.broker.as_deref().ok_or(ConfigError::NoBroker)?)?;
        let fingerprint = Fingerprint::from_hex(flags.broker_fingerprint.as_deref().ok_or(ConfigError::NoFingerprint)?)
            .map_err(|_| ConfigError::BadFingerprint)?;
        let identity = match (&flags.identity_cmd, &flags.identity_dir) {
            (Some(cmd), None) => IdentitySource::Command(cmd.clone()),
            (None, Some(dir)) => IdentitySource::Dir(dir.clone()),
            _ => return Err(ConfigError::IdentitySource),
        };
        Ok(Self::Remote(RemoteConfig {
            url,
            fingerprint,
            identity,
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn flags(broker: &str) -> RemoteFlags {
        RemoteFlags {
            broker: Some(broker.to_owned()),
            broker_fingerprint: Some("ab".repeat(32)),
            identity_dir: Some(PathBuf::from("/id")),
            identity_cmd: None,
        }
    }

    #[test]
    fn a_url_keeps_its_host_and_defaults_the_port() -> anyhow::Result<()> {
        assert_eq!(
            BrokerUrl::parse("https://broker.example")?,
            BrokerUrl {
                host: "broker.example".to_owned(),
                port: 443
            }
        );
        assert_eq!(
            BrokerUrl::parse("https://broker.example:8443/")?,
            BrokerUrl {
                host: "broker.example".to_owned(),
                port: 8443
            }
        );
        assert_eq!(
            BrokerUrl::parse("https://[::1]:9")?,
            BrokerUrl {
                host: "::1".to_owned(),
                port: 9
            }
        );
        Ok(())
    }

    #[test]
    fn a_url_that_is_not_plain_https_is_refused() -> anyhow::Result<()> {
        for bad in [
            "http://h",
            "h:443",
            "//h",
            "https://",
            "https://u@h",
            "https://u:p@h",
            "https://h/x",
            "https://h?q=1",
            "https://h/#f",
            "https://h:notaport",
            "https://h:99999",
            "",
        ] {
            assert!(matches!(BrokerUrl::parse(bad), Err(ConfigError::BadUrl(_))), "{bad}");
        }
        Ok(())
    }

    #[test]
    fn the_authority_keeps_brackets_on_an_ipv6_host() -> anyhow::Result<()> {
        assert_eq!(BrokerUrl::parse("https://[::1]:9")?.authority(), "[::1]:9");
        assert_eq!(BrokerUrl::parse("https://h.example")?.authority(), "h.example:443");
        Ok(())
    }

    #[test]
    fn no_flag_and_no_variable_is_the_local_transport() -> anyhow::Result<()> {
        assert!(matches!(
            Transport::resolve(&RemoteFlags::default(), Some("/run/sandyd.sock".as_ref())),
            Ok(Transport::Local)
        ));
        Ok(())
    }

    #[test]
    fn a_complete_remote_configuration_is_remote_and_needs_no_local_socket() -> anyhow::Result<()> {
        let t = Transport::resolve(&flags("https://h:1"), None)?;
        assert!(matches!(t, Transport::Remote(_)));
        // An empty $SANDY_SOCK is unset.
        assert!(Transport::resolve(&flags("https://h:1"), Some("".as_ref())).is_ok());
        Ok(())
    }

    #[test]
    fn remote_flags_and_a_local_socket_are_ambiguous() -> anyhow::Result<()> {
        assert_eq!(
            Transport::resolve(&flags("https://h:1"), Some("/s".as_ref())).err(),
            Some(ConfigError::BothTransports)
        );
        Ok(())
    }

    #[test]
    fn the_pin_and_exactly_one_identity_source_are_required() -> anyhow::Result<()> {
        let mut f = flags("https://h");
        f.broker_fingerprint = None;
        assert_eq!(Transport::resolve(&f, None).err(), Some(ConfigError::NoFingerprint));
        let mut f = flags("https://h");
        f.broker_fingerprint = Some("zz".repeat(32));
        assert_eq!(Transport::resolve(&f, None).err(), Some(ConfigError::BadFingerprint));
        let mut f = flags("https://h");
        f.identity_dir = None;
        assert_eq!(Transport::resolve(&f, None).err(), Some(ConfigError::IdentitySource));
        let mut f = flags("https://h");
        f.identity_cmd = Some("issue".to_owned());
        assert_eq!(Transport::resolve(&f, None).err(), Some(ConfigError::IdentitySource));
        let mut f = flags("https://h");
        f.broker = None;
        assert_eq!(Transport::resolve(&f, None).err(), Some(ConfigError::NoBroker));
        Ok(())
    }

    #[test]
    fn the_environment_fills_only_what_the_command_line_left_out() -> anyhow::Result<()> {
        let env = |name: &str| match name {
            "SANDY_BROKER_URL" => Some(OsString::from("https://from-env")),
            "SANDY_BROKER_FINGERPRINT" => Some(OsString::from("")),
            "SANDY_IDENTITY_DIR" => Some(OsString::from("/env-id")),
            _ => None,
        };
        let merged = RemoteFlags {
            broker: Some("https://from-flag".to_owned()),
            ..RemoteFlags::default()
        }
        .with_env(env);
        assert_eq!(merged.broker.as_deref(), Some("https://from-flag"));
        assert_eq!(merged.broker_fingerprint, None, "an empty variable is unset");
        assert_eq!(merged.identity_dir, Some(PathBuf::from("/env-id")));
        assert_eq!(merged.identity_cmd, None, "no variable carries the command");
        Ok(())
    }

    /// Lossy, not dropped: a value that is not text must fail the URL check, never read as "no remote".
    #[cfg(unix)]
    #[test]
    fn a_broker_url_that_is_not_text_is_kept_so_it_is_refused() {
        use std::os::unix::ffi::OsStringExt as _;
        let env = |name: &str| (name == "SANDY_BROKER_URL").then(|| OsString::from_vec(vec![0x68, 0xff, 0xfe]));
        let flags = RemoteFlags::default().with_env(env);
        assert!(flags.any());
        assert!(matches!(Transport::resolve(&flags, None), Err(ConfigError::BadUrl(_))));
    }
}
