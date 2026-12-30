//! The effective egress allow-list of a run (Block 6 of the proxy credential injection package, decision 2 of
//! `docs/decisions/operator-egress-policy-and-telemetry.md`). A job that names a profile with an `egress_preset` gets
//! that preset, narrowed to the request's rules when the request names a subset; a rule outside the preset is refused.
//! A job with no profile, or a profile with no preset, keeps the free-form `--allow` it always had (D8, INV-7).
//!
//! Pure: it reads no file and writes no row. A caller runs it before it writes anything, and a refusal leaves no
//! trace. The reply text names the setting, never a host or port from the request.

use sandy::{AllowList, EgressPresets, EgressRule, IdentityProfile};

/// Why the effective allow-list could not be computed. The text never carries a host from the request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum EgressRefusal {
    /// A requested rule is not an entry of the profile's preset.
    #[error("egress: a requested rule is outside the profile's `egress_preset`; a profile run may only narrow it")]
    OutsidePreset,
    /// The profile names a preset the registry does not hold. Startup checks this, so reaching it is a bug; the run
    /// fails closed instead of falling back to a free-form list.
    #[error("egress: the profile's `egress_preset` is not in `SANDY_EGRESS_PRESETS`")]
    UnknownPreset,
}

/// The allow-list a run gets: `None` is no policy, as for any job without one.
///
/// # Errors
///
/// [`EgressRefusal`] when `profile` names a preset and `requested` holds a rule outside it, or the preset is missing.
pub fn effective_allow(
    profile: Option<&IdentityProfile>,
    presets: &EgressPresets,
    requested: Option<&AllowList>,
) -> Result<Option<AllowList>, EgressRefusal> {
    let Some(preset_name) = profile.and_then(IdentityProfile::egress_preset) else {
        // No profile, or a profile with no preset: the free-form list is unchanged (D8, INV-7).
        return Ok(requested.cloned());
    };
    let preset = presets.get(preset_name).ok_or(EgressRefusal::UnknownPreset)?;
    let Some(requested) = requested else {
        return Ok(Some(AllowList {
            rules: preset.rules().to_vec(),
        }));
    };
    // Each requested rule must equal a preset entry; the result holds the preset's own entries, once each, in
    // request order. One rule outside the preset refuses the whole request.
    let mut rules: Vec<EgressRule> = Vec::with_capacity(requested.rules.len());
    for rule in &requested.rules {
        let entry = preset.entry_for(rule).ok_or(EgressRefusal::OutsidePreset)?;
        if !rules.contains(entry) {
            rules.push(entry.clone());
        }
    }
    Ok(Some(AllowList { rules }))
}

#[cfg(test)]
mod tests {
    use anyhow::Context;
    use sandy::IdentityProfiles;

    use super::*;

    const PRESETS: &str = r#"{"presets":[
        {"name":"forge","allow":["github.com:443","api.github.com:443"]},
        {"name":"crates","allow":["index.crates.io:443"]}
    ]}"#;

    const PROFILES: &str = r#"{"profiles":[
        {"name":"harness","credential":"c","targets":["o/r"],"capabilities":["read_code"],"egress_preset":"forge"},
        {"name":"plain","credential":"c","targets":["o/r"],"capabilities":["read_code"]},
        {"name":"ghost","credential":"c","targets":["o/r"],"capabilities":["read_code"],"egress_preset":"gone"}
    ]}"#;

    fn list(rules: &[(&str, u16)]) -> AllowList {
        AllowList {
            rules: rules
                .iter()
                .map(|(host, port)| EgressRule {
                    host: (*host).to_owned(),
                    port: *port,
                })
                .collect(),
        }
    }

    fn compute(
        profile: Option<&str>,
        requested: Option<&AllowList>,
    ) -> anyhow::Result<Result<Option<AllowList>, EgressRefusal>> {
        let presets = EgressPresets::parse(PRESETS).context("presets")?;
        let profiles = IdentityProfiles::parse_unenforced(PROFILES).context("profiles")?;
        let profile = profile
            .map(|name| profiles.resolve(name))
            .transpose()
            .context("resolve")?;
        Ok(effective_allow(profile, &presets, requested))
    }

    #[test]
    fn a_profile_with_a_preset_and_no_request_gets_the_preset() -> anyhow::Result<()> {
        let got = compute(Some("harness"), None)?;
        assert_eq!(got, Ok(Some(list(&[("github.com", 443), ("api.github.com", 443)]))));
        Ok(())
    }

    #[test]
    fn a_request_naming_a_subset_narrows_the_preset() -> anyhow::Result<()> {
        let got = compute(Some("harness"), Some(&list(&[("API.github.com.", 443)])))?;
        assert_eq!(got, Ok(Some(list(&[("api.github.com", 443)]))));
        // Order follows the request, a repeated rule is kept once.
        let got = compute(
            Some("harness"),
            Some(&list(&[
                ("api.github.com", 443),
                ("github.com", 443),
                ("api.github.com", 443),
            ])),
        )?;
        assert_eq!(got, Ok(Some(list(&[("api.github.com", 443), ("github.com", 443)]))));
        Ok(())
    }

    #[test]
    fn a_request_naming_the_whole_preset_gets_the_whole_preset() -> anyhow::Result<()> {
        let all = list(&[("github.com", 443), ("api.github.com", 443)]);
        assert_eq!(compute(Some("harness"), Some(&all))?, Ok(Some(all)));
        Ok(())
    }

    #[test]
    fn an_empty_request_narrows_to_deny_all() -> anyhow::Result<()> {
        let none = AllowList::default();
        assert_eq!(compute(Some("harness"), Some(&none))?, Ok(Some(none)));
        Ok(())
    }

    #[test]
    fn a_job_without_a_profile_keeps_its_free_form_allow_list() -> anyhow::Result<()> {
        let free = list(&[("evil.example", 443), ("10.0.0.0/8", 22)]);
        assert_eq!(compute(None, Some(&free))?, Ok(Some(free)));
        assert_eq!(compute(None, None)?, Ok(None));
        Ok(())
    }

    #[test]
    fn a_profile_without_a_preset_keeps_its_free_form_allow_list() -> anyhow::Result<()> {
        let free = list(&[("evil.example", 443)]);
        assert_eq!(compute(Some("plain"), Some(&free))?, Ok(Some(free)));
        assert_eq!(compute(Some("plain"), None)?, Ok(None));
        Ok(())
    }

    #[test]
    fn a_host_outside_the_preset_is_refused_whatever_its_position_and_the_text_holds_no_value() -> anyhow::Result<()> {
        let outside = [
            list(&[("evil.example", 443)]),
            list(&[("github.com", 443), ("evil.example", 443)]),
            list(&[("evil.example", 443), ("github.com", 443)]),
            // Right host, wrong port.
            list(&[("github.com", 22)]),
            // A network wider than, or inside, an entry is a new destination.
            list(&[("0.0.0.0/0", 443)]),
            list(&[("140.82.0.0/16", 443)]),
            // Another preset's entry.
            list(&[("index.crates.io", 443)]),
        ];
        for request in outside {
            let got = compute(Some("harness"), Some(&request))?;
            let err = got.err().context("must refuse")?;
            assert_eq!(err, EgressRefusal::OutsidePreset, "{request:?}");
            let text = err.to_string();
            assert!(text.contains("egress_preset"), "{text}");
            for rule in &request.rules {
                assert!(!text.contains(&rule.host), "{text}");
            }
        }
        Ok(())
    }

    #[test]
    fn a_profile_naming_a_missing_preset_fails_closed() -> anyhow::Result<()> {
        for request in [None, Some(list(&[("evil.example", 443)]))] {
            let got = compute(Some("ghost"), request.as_ref())?;
            assert_eq!(got, Err(EgressRefusal::UnknownPreset));
        }
        Ok(())
    }
}
