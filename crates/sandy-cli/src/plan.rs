//! The `--input`/`--out`/`--secret`/`--env`/`--allow` grammar `run` and `daemon submit` share (tier-1, pure).
//!
//! Each parser turns one raw option string into an owned value and refuses a malformed token as
//! [`sandy::PlanError::Invalid`] (process band 2): a plan is never partial.
//!
//! - `--input HOST:NAME` → a [`sandy::Input`]; the host file/dir `HOST` appears read-only at `/run/sandy/inputs/NAME`
//!   in-guest.
//! - `--out DEST` → a catch-all [`sandy::Output`]; everything under `/run/sandy/outputs` is collected to the host path
//!   `DEST` at teardown. `--out NAME:DEST` collects just `/run/sandy/outputs/NAME`.
//! - `--secret NAME=@PATH` → a [`sandy::SecretRef`] whose bytes come from the host file `PATH`
//!   ([`sandy::SecretSource::File`]). The leading `@` marks a file source and is required.
//! - `--env KEY=VALUE` → a `(KEY, VALUE)` pair. Env is never a secret channel (INV-1).
//! - `--allow HOST:PORT` → one [`sandy::EgressRule`], sent as the job's egress policy.

use std::path::PathBuf;

use sandy::{EgressRule, Input, Output, PlanError, SecretRef, SecretSource};

/// Parse one `--input` token into an [`Input`]. Split on the last `:`, so the host
/// path is unrestricted; the trailing field is either:
///
/// - `NAME` (a single path element) — the input appears read-only at `/run/sandy/inputs/NAME` in-guest, as before.
/// - `/guest/path` (leading `/`) — the input is surfaced at that absolute guest path via a guest-side symlink; it is
///   staged under an internal name `in<index>` the job never needs to know.
///
/// `index` disambiguates the auto-assigned staging name across inputs.
/// `pub` for the same reason [`parse_env`] is: `sandy daemon submit`
/// (manifest-parity #496) reuses this validation from the `sandy` bin crate,
/// which only sees this library crate's `pub` surface, not `pub(crate)`.
pub fn parse_input(raw: &str, index: usize) -> Result<Input, PlanError> {
    parse_input_with(raw, index, resolve_input_host)
}

/// [`parse_input`] for remote mode: the host path names a file on the broker host, so it is kept exactly as typed
/// (no symlink resolution against the CLI host's filesystem).
pub fn parse_input_unresolved(raw: &str, index: usize) -> Result<Input, PlanError> {
    parse_input_with(raw, index, |host| PathBuf::from(host))
}

fn parse_input_with(raw: &str, index: usize, host_path: fn(&str) -> PathBuf) -> Result<Input, PlanError> {
    let invalid = || PlanError::Invalid(format!("--input `{raw}` must be HOST:NAME or HOST:/guest/path"));
    let (host, spec) = raw.rsplit_once(':').ok_or_else(invalid)?;
    if host.is_empty() || spec.is_empty() {
        return Err(invalid());
    }
    if spec.starts_with('/') {
        validate_guest_path(spec).ok_or_else(|| {
            PlanError::Invalid(format!(
                "--input `{raw}`: guest path `{spec}` must be absolute with no `.`/`..` component"
            ))
        })?;
        return Ok(Input {
            root: None,
            host: host_path(host),
            name: format!("in{index}"),
            guest_path: Some(PathBuf::from(spec)),
        });
    }
    if spec.contains('/') || spec == "." || spec == ".." {
        return Err(invalid());
    }
    Ok(Input {
        root: None,
        host: host_path(host),
        name: spec.to_string(),
        guest_path: None,
    })
}

/// A path that names a file on the broker host must be absolute and hold no `..` (broker-api decision 4); it is
/// never joined to the CLI's working directory.
///
/// # Errors
/// [`PlanError::Invalid`] naming the path.
pub fn require_broker_path(path: &std::path::Path) -> Result<(), PlanError> {
    use std::path::Component;
    if path.is_absolute() && !path.components().any(|c| matches!(c, Component::ParentDir)) {
        Ok(())
    } else {
        Err(PlanError::Invalid(format!(
            "{}: a broker path must be absolute with no `..` component",
            path.display()
        )))
    }
}

/// The host path of an input as the stage opens it. The stage refuses a symlink there (#618): it cannot tell a link the
/// user typed from one swapped in after a caller checked the path. So a link typed on the command line, such as a nix
/// `result`, is resolved here, once, by the user's own command. A path that is not a link, or whose link does not
/// resolve, is returned as given (the stage then refuses a dangling link by name).
fn resolve_input_host(host: &str) -> PathBuf {
    // `components` drops a trailing `/` and `/.`, which would make the check below follow the link.
    let path: PathBuf = PathBuf::from(host).components().collect();
    match std::fs::symlink_metadata(&path) {
        Ok(meta) if meta.file_type().is_symlink() => std::fs::canonicalize(&path).unwrap_or(path),
        _ => path,
    }
}

/// An input guest path is absolute and has no `.`/`..`/empty component (so the
/// guest symlink target is well-defined and cannot climb out). Returns `None`
/// when it is not usable.
fn validate_guest_path(path: &str) -> Option<()> {
    // Tab/newline would corrupt the tab-separated inputs manifest the guest reads.
    if path.chars().any(|c| c.is_control()) {
        return None;
    }
    let rest = path.strip_prefix('/')?;
    if rest.is_empty() {
        return None; // bare `/`
    }
    for part in rest.split('/') {
        if part.is_empty() || part == "." || part == ".." {
            return None;
        }
    }
    Some(())
}

/// Reject two inputs resolving to the same staging name (a user `NAME` colliding
/// with an auto-assigned `in<index>`), which would overwrite one in the share.
/// `pub` for the same reason [`parse_env`] is: `sandy daemon submit`
/// (manifest-parity #496) reuses this validation from the `sandy` bin crate.
pub fn reject_duplicate_input_names(inputs: &[Input]) -> Result<(), PlanError> {
    let mut seen = std::collections::HashSet::new();
    for input in inputs {
        if !seen.insert(input.name.as_str()) {
            return Err(PlanError::Invalid(format!(
                "two inputs resolve to the same name `{}` in the inputs share",
                input.name
            )));
        }
    }
    Ok(())
}

/// Parse one `--out` token into an [`Output`]. Two forms:
/// - `--out NAME:DEST` (named) — when the part before the first `:` is a single path element (non-empty, no `/`, not
///   `.`/`..`) and `DEST` is non-empty: the guest writes under `/run/sandy/outputs/NAME`, collected to `DEST`.
/// - `--out DEST` (catch-all) — anything else: the whole `/run/sandy/outputs` tree is collected to the host path
///   `DEST`. A `DEST` that itself contains a `:` must be path-like (contain `/`, e.g. `./out:dir`) so it is not read as
///   a name.
///
/// `pub` for the same reason [`parse_env`] is: `sandy daemon submit`
/// (manifest-parity #496) reuses this validation from the `sandy` bin crate.
pub fn parse_output(raw: &str) -> Result<Output, PlanError> {
    let invalid = || PlanError::Invalid(format!("--out `{raw}` must be DEST or NAME:DEST"));
    if raw.is_empty() {
        return Err(invalid());
    }
    if let Some((name, dest)) = raw.split_once(':')
        && is_single_component(name)
        && !dest.is_empty()
    {
        return Ok(Output {
            root: None,
            name: Some(name.to_string()),
            dest: PathBuf::from(dest),
        });
    }
    // Catch-all: the whole token is the destination.
    Ok(Output {
        root: None,
        name: None,
        dest: PathBuf::from(raw),
    })
}

/// Whether `s` is a single safe path component: non-empty, no `/`, not `.`/`..`.
fn is_single_component(s: &str) -> bool {
    !s.is_empty() && s != "." && s != ".." && !s.contains('/')
}

/// Parse one `--secret NAME=@PATH` token into a file-sourced [`SecretRef`].
/// `pub` for the same reason [`parse_env`] is: `sandy daemon submit`
/// (manifest-parity #496) reuses this validation from the `sandy` bin crate.
pub fn parse_secret(raw: &str) -> Result<SecretRef, PlanError> {
    let invalid = || PlanError::Invalid(format!("--secret `{raw}` must be NAME=@PATH"));
    let (name, value) = raw.split_once('=').ok_or_else(invalid)?;
    let path = value.strip_prefix('@').ok_or_else(invalid)?;
    if name.is_empty() || path.is_empty() {
        return Err(invalid());
    }
    Ok(SecretRef {
        root: None,
        name: name.to_string(),
        source: SecretSource::File(PathBuf::from(path)),
    })
}

/// Parse one `--env KEY=VALUE` token into a `(key, value)` pair. `pub` so the
/// `sandy` binary's `daemon submit --flake` (manifest-parity #480) reuses
/// this validation instead of a second copy — the bin crate only sees this
/// library crate's `pub` surface, not `pub(crate)`.
pub fn parse_env(raw: &str) -> Result<(String, String), PlanError> {
    let (key, value) = raw
        .split_once('=')
        .ok_or_else(|| PlanError::Invalid(format!("--env `{raw}` must be KEY=VALUE")))?;
    if key.is_empty() {
        return Err(PlanError::Invalid(format!("--env `{raw}` has an empty key")));
    }
    Ok((key.to_string(), value.to_string()))
}

/// Parse one `--allow HOST:PORT` token into an [`EgressRule`].
///
/// The port must be a decimal `u16` (1..=65535); host must be non-empty. A
/// missing `:`, empty host, or non-numeric / out-of-range port yields
/// [`PlanError::Invalid`] — the allow-list is never a partial plan.
pub(crate) fn parse_allow(raw: &str) -> Result<EgressRule, PlanError> {
    let invalid = || PlanError::Invalid(format!("--allow `{raw}` must be HOST:PORT"));
    // `rsplit_once` keeps a colon-bearing host (e.g. an IPv6 literal) intact: only
    // the final `:PORT` is split off, and the port must parse as a `u16`.
    let (host, port) = raw.rsplit_once(':').ok_or_else(invalid)?;
    if host.is_empty() {
        return Err(invalid());
    }
    let port: u16 = port.parse().map_err(|_| invalid())?;
    if port == 0 {
        // Port 0 fits a u16 but is not a routable TCP dport — reject it rather
        // than compile a dead `tcp dport 0 accept` rule that permits nothing.
        return Err(invalid());
    }
    Ok(EgressRule {
        host: host.to_string(),
        port,
    })
}

/// The egress policy `sandy daemon submit --allow` sends (A1, #483): no `--allow` is no policy, one or more is a
/// policy of exactly those rules in order, each parsed and bounded the way `sandy run --allow` parses it. A policy
/// with no rules (a deny-all proxy) is not expressible here; the daemon accepts one from other clients.
///
/// # Errors
///
/// [`PlanError::Invalid`] for the first malformed `HOST:PORT`.
pub fn egress_policy(allow: &[String]) -> Result<Option<sandy_control_proto::EgressPolicy>, PlanError> {
    if allow.is_empty() {
        return Ok(None);
    }
    let rules = allow
        .iter()
        .map(|raw| {
            parse_allow(raw).map(|rule| sandy_control_proto::EgressRule {
                host: rule.host,
                port: u32::from(rule.port),
            })
        })
        .collect::<Result<Vec<_>, _>>()?;
    Ok(Some(sandy_control_proto::EgressPolicy { rules }))
}

#[cfg(test)]
mod tests {
    use sandy::{PlanError, SecretSource};

    use super::{
        egress_policy, parse_allow, parse_env, parse_input, parse_input_unresolved, parse_output, parse_secret,
        require_broker_path,
    };

    /// Remote mode: the path names a file on the broker host, so a link of the same name on the CLI host is not
    /// followed.
    #[test]
    fn a_remote_input_path_is_not_resolved_on_the_cli_host() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let real = dir.path().join("real.txt");
        std::fs::write(&real, b"x")?;
        let link = dir.path().join("result");
        std::os::unix::fs::symlink(&real, &link)?;

        let input = parse_input_unresolved(&format!("{}:data", link.display()), 0)?;

        assert_eq!(input.host, link);
        Ok(())
    }

    #[test]
    fn a_broker_path_is_absolute_without_dot_dot() -> anyhow::Result<()> {
        require_broker_path(std::path::Path::new("/srv/jobs/data"))?;
        for bad in ["data", "./data", "/srv/../etc/passwd", "../x"] {
            assert!(
                matches!(
                    require_broker_path(std::path::Path::new(bad)),
                    Err(PlanError::Invalid(_))
                ),
                "{bad}"
            );
        }
        Ok(())
    }

    /// #618: the stage refuses an input that is a symlink, so `--input` resolves a link the user typed (a nix
    /// `result`, say) itself, once, before the path reaches the stage.
    #[test]
    fn a_symlinked_input_path_is_resolved_before_it_reaches_the_stage() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let real = dir.path().join("real.txt");
        std::fs::write(&real, b"x")?;
        let link = dir.path().join("result");
        std::os::unix::fs::symlink(&real, &link)?;

        let input = parse_input(&format!("{}:data", link.display()), 0)?;

        assert_eq!(input.host, std::fs::canonicalize(&real)?);
        Ok(())
    }

    /// #618 (review): `result/` typed with a trailing slash names the link too, and the stage refuses it, so it is
    /// resolved the same way.
    #[test]
    fn a_symlinked_input_path_with_a_trailing_slash_is_resolved() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let real = dir.path().join("real");
        std::fs::create_dir(&real)?;
        let link = dir.path().join("result");
        std::os::unix::fs::symlink(&real, &link)?;

        let input = parse_input(&format!("{}/:data", link.display()), 0)?;

        assert_eq!(input.host, std::fs::canonicalize(&real)?);
        Ok(())
    }

    /// A path that is not a link, or does not exist, is left as given.
    #[test]
    fn a_plain_or_missing_input_path_is_left_as_given() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let plain = dir.path().join("plain.txt");
        std::fs::write(&plain, b"x")?;

        assert_eq!(parse_input(&format!("{}:a", plain.display()), 0)?.host, plain);
        assert_eq!(
            parse_input("/no/such/path:b", 1)?.host,
            std::path::PathBuf::from("/no/such/path")
        );
        Ok(())
    }

    /// `--allow github.com:443` is one rule.
    #[test]
    fn allow_host_port_parses_one_egress_rule() -> anyhow::Result<()> {
        let rule = parse_allow("github.com:443")?;
        assert_eq!(rule.host, "github.com");
        assert_eq!(rule.port, 443);
        Ok(())
    }

    /// Each malformed `--allow` token is rejected as an invalid plan (band 2), never folded into a partial allow-list.
    #[test]
    fn malformed_allow_is_invalid_plan() {
        for token in [
            "no-colon",
            ":443",
            "github.com:",
            "github.com:nope",
            "github.com:70000",
            "host:0",
        ] {
            assert!(
                matches!(parse_allow(token), Err(PlanError::Invalid(_))),
                "a malformed --allow `{token}` must yield PlanError::Invalid"
            );
        }
    }

    /// `--secret NAME=@PATH` is a file-sourced [`SecretRef`].
    #[test]
    fn secret_file_source_parses() -> anyhow::Result<()> {
        let secret = parse_secret("TOK=@/run/tok")?;
        assert_eq!(secret.name, "TOK");
        match &secret.source {
            SecretSource::File(path) => assert_eq!(path.to_string_lossy(), "/run/tok"),
            other => panic!("expected a file source, got {other:?}"),
        }
        Ok(())
    }

    /// `--input HOST:NAME` is an [`Input`] with the split host path and the trailing name.
    #[test]
    fn input_host_name_parses() -> anyhow::Result<()> {
        let input = parse_input("/host/data:data", 0)?;
        assert_eq!(input.host.to_string_lossy(), "/host/data");
        assert_eq!(input.name, "data");
        Ok(())
    }

    /// Adversarial: an `--input` with no `:`, an empty side, or a name that is not a single path component is rejected
    /// as an invalid plan (band 2).
    #[test]
    fn malformed_input_is_invalid_plan() {
        for raw in ["no-colon", "/h:", ":name", "/h:a/b", "/h:..", "/h:."] {
            assert!(
                matches!(parse_input(raw, 0), Err(PlanError::Invalid(_))),
                "a malformed --input {raw:?} must yield PlanError::Invalid"
            );
        }
    }

    /// `--input HOST:/guest/path` is an input staged under an internal `in<index>` name and carrying the absolute
    /// guest path.
    #[test]
    fn input_guest_path_parses() -> anyhow::Result<()> {
        let input = parse_input("/host/data:/workspace", 0)?;
        assert_eq!(input.host.to_string_lossy(), "/host/data");
        assert_eq!(input.name, "in0");
        assert_eq!(input.guest_path.as_deref(), Some(std::path::Path::new("/workspace")));
        Ok(())
    }

    /// Adversarial: a guest path that is bare `/` or has a `.`/`..`/empty component is rejected (the symlink target
    /// must be well-defined and cannot climb out).
    #[test]
    fn bad_guest_path_is_invalid_plan() {
        for raw in ["/h:/", "/h:/a/../b", "/h://x", "/h:/a/."] {
            assert!(
                matches!(parse_input(raw, 0), Err(PlanError::Invalid(_))),
                "a bad --input guest path {raw:?} must be rejected"
            );
        }
    }

    /// Adversarial: two inputs resolving to the same staging name are rejected, including a user name colliding with
    /// an auto-assigned `in<index>`.
    #[test]
    fn duplicate_input_names_are_invalid_plan() -> anyhow::Result<()> {
        for raws in [["/a:data", "/b:data"], ["/a:/p", "/b:in0"]] {
            let inputs = raws
                .iter()
                .enumerate()
                .map(|(i, raw)| parse_input(raw, i))
                .collect::<Result<Vec<_>, _>>()?;
            assert!(
                matches!(super::reject_duplicate_input_names(&inputs), Err(PlanError::Invalid(_))),
                "colliding input names must be rejected"
            );
        }
        Ok(())
    }

    /// `--out NAME:DEST` is a named [`Output`]; `--out DEST` (no name) a catch-all (`name = None`).
    #[test]
    fn output_named_and_catch_all_parse() -> anyhow::Result<()> {
        // Named: a simple name before the first colon.
        let named = parse_output("result:/host/out")?;
        assert_eq!(named.name.as_deref(), Some("result"));
        assert_eq!(named.dest.to_string_lossy(), "/host/out");

        // Catch-all: no colon.
        let catch = parse_output("/host/out")?;
        assert_eq!(catch.name, None);
        assert_eq!(catch.dest.to_string_lossy(), "/host/out");

        // Catch-all: a path-like dest with a colon (the left side has a `/`, so it is not a name).
        let path_colon = parse_output("./out:dir")?;
        assert_eq!(path_colon.name, None);
        assert_eq!(path_colon.dest.to_string_lossy(), "./out:dir");

        // A non-simple name before the colon falls back to catch-all, never named.
        let not_a_name = parse_output("a/b:/dest")?;
        assert_eq!(not_a_name.name, None);
        assert_eq!(not_a_name.dest.to_string_lossy(), "a/b:/dest");
        Ok(())
    }

    /// Adversarial: an empty `--out` is rejected as an invalid plan (band 2).
    #[test]
    fn empty_output_is_invalid_plan() {
        assert!(matches!(parse_output(""), Err(PlanError::Invalid(_))));
    }

    /// `--env KEY=VALUE` is a `(key, value)` pair; a missing `=` or an empty key is refused.
    #[test]
    fn env_pair_parses() -> anyhow::Result<()> {
        assert_eq!(parse_env("K=V")?, ("K".to_string(), "V".to_string()));
        assert!(matches!(parse_env("NOEQUALS"), Err(PlanError::Invalid(_))));
        assert!(matches!(parse_env("=V"), Err(PlanError::Invalid(_))));
        Ok(())
    }

    /// A `--secret` missing the `=@` file marker is rejected as an invalid plan.
    #[test]
    fn malformed_secret_is_invalid_plan() {
        assert!(
            matches!(parse_secret("TOKEN-with-no-source"), Err(PlanError::Invalid(_))),
            "a malformed --secret must yield PlanError::Invalid"
        );
    }

    /// A1 (#483): the policy `daemon submit` sends has exactly the rules of its `--allow` values, in order, one table
    /// row per shape.
    #[test]
    fn the_egress_policy_has_the_allow_values_as_rules_in_order() -> anyhow::Result<()> {
        type Row = (&'static str, &'static [&'static str], &'static [(&'static str, u32)]);
        let rows: [Row; 4] = [
            ("one", &["example.com:443"], &[("example.com", 443)]),
            (
                "two",
                &["example.com:443", "10.0.0.5:8080"],
                &[("example.com", 443), ("10.0.0.5", 8080)],
            ),
            ("ipv6 literal", &["[::1]:8443"], &[("[::1]", 8443)]),
            ("max port", &["example.com:65535"], &[("example.com", 65535)]),
        ];
        for (name, raw, expected) in rows {
            let allow: Vec<String> = raw.iter().map(|s| (*s).to_owned()).collect();
            let policy = egress_policy(&allow)?.ok_or_else(|| anyhow::anyhow!("{name}: a policy"))?;
            let sent: Vec<(String, u32)> = policy.rules.into_iter().map(|r| (r.host, r.port)).collect();
            let expected: Vec<(String, u32)> = expected.iter().map(|(h, p)| ((*h).to_owned(), *p)).collect();
            assert_eq!(sent, expected, "{name}");
        }
        Ok(())
    }

    /// No `--allow` is no policy, and a malformed one is refused whole, never a partial policy.
    #[test]
    fn no_allow_is_no_policy_and_a_malformed_one_is_refused() -> anyhow::Result<()> {
        assert_eq!(egress_policy(&[])?, None);
        for bad in ["nocolon", ":443", "example.com:0", "example.com:65536", "example.com:x"] {
            let allow = vec!["example.com:443".to_owned(), bad.to_owned()];
            assert!(egress_policy(&allow).is_err(), "{bad}");
        }
        Ok(())
    }
}
