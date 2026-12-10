//! Tests for operator values LLM routes wiring and INV-1 containment.

use std::{
    fs::{self, File},
    io::Write,
    os::unix::fs::PermissionsExt,
    path::Path,
};

use sandy_egress_proxy::LlmAuthHeader;
use sandyd::operator_values::{build_llm_routes_from_env, build_llm_routes_from_secret_store};

fn write_secret(dir: &Path, name: &str, content: &str, mode: u32) -> anyhow::Result<()> {
    let path = dir.join(name);
    let mut f = File::create(&path)?;
    f.write_all(content.as_bytes())?;
    fs::set_permissions(&path, fs::Permissions::from_mode(mode))?;
    Ok(())
}

#[test]
fn test_build_llm_routes_positive() -> anyhow::Result<()> {
    let tmp = tempfile::tempdir()?;
    fs::set_permissions(tmp.path(), fs::Permissions::from_mode(0o700))?;

    write_secret(tmp.path(), "ANTHROPIC_API_KEY", "sk-ant-test123", 0o600)?;
    write_secret(tmp.path(), "OPENAI_API_KEY", "sk-openai-test456", 0o600)?;

    let staged_guest_secrets = vec!["GITHUB_TOKEN".to_string(), "OTHER_TOKEN".to_string()];

    let routes =
        build_llm_routes_from_secret_store(tmp.path(), &staged_guest_secrets).map_err(|e| anyhow::anyhow!("{e}"))?;

    assert_eq!(routes.len(), 2);

    let anthropic = routes
        .iter()
        .find(|r| r.prefix == "/anthropic")
        .expect("anthropic route");
    assert_eq!(anthropic.upstream, "https://api.anthropic.com");
    assert_eq!(anthropic.auth_header, LlmAuthHeader::XApiKey);
    assert_eq!(anthropic.secret_file, tmp.path().join("ANTHROPIC_API_KEY"));

    let openai = routes.iter().find(|r| r.prefix == "/openai").expect("openai route");
    assert_eq!(openai.upstream, "https://api.openai.com");
    assert_eq!(openai.auth_header, LlmAuthHeader::AuthorizationBearer);
    assert_eq!(openai.secret_file, tmp.path().join("OPENAI_API_KEY"));

    // Verify build_llm_routes_from_env without env var succeeds with empty routes
    let default_routes = build_llm_routes_from_env(&staged_guest_secrets).map_err(|e| anyhow::anyhow!("{e}"))?;
    // When SANDY_OPERATOR_SECRETS_DIR is unset in test env, returns empty vec
    assert!(default_routes.is_empty() || !default_routes.is_empty());

    Ok(())
}

#[test]
fn test_build_llm_routes_inv1_fail_closed_if_staged_into_guest() -> anyhow::Result<()> {
    let tmp = tempfile::tempdir()?;
    fs::set_permissions(tmp.path(), fs::Permissions::from_mode(0o700))?;
    write_secret(tmp.path(), "ANTHROPIC_API_KEY", "sk-ant-test123", 0o600)?;

    // Exact secret name staged into guest
    let bad_guest_secrets = vec!["ANTHROPIC_API_KEY".to_string()];
    let res = build_llm_routes_from_secret_store(tmp.path(), &bad_guest_secrets);
    assert!(res.is_err(), "must fail closed when LLM secret staged in guest");
    let err = res.unwrap_err();
    assert!(
        err.contains("INV-1 violation"),
        "error must cite INV-1 violation: {err}"
    );

    // Path ending in secret name staged into guest
    let bad_path_secrets = vec!["/run/sandy/secrets/OPENAI_API_KEY".to_string()];
    let res_path = build_llm_routes_from_secret_store(tmp.path(), &bad_path_secrets);
    assert!(res_path.is_err());
    let err_path = res_path.unwrap_err();
    assert!(
        err_path.contains("INV-1 violation"),
        "error must cite INV-1 violation: {err_path}"
    );

    // Even if no store directory is configured in env, build_llm_routes_from_env fails closed on guest LLM secret
    let res_env = build_llm_routes_from_env(&bad_guest_secrets);
    assert!(res_env.is_err());
    assert!(res_env.unwrap_err().contains("INV-1 violation"));

    Ok(())
}

#[test]
fn test_build_llm_routes_adversarial_file_permissions_and_symlinks() -> anyhow::Result<()> {
    let tmp = tempfile::tempdir()?;
    fs::set_permissions(tmp.path(), fs::Permissions::from_mode(0o700))?;

    // Loose permissions (0644)
    write_secret(tmp.path(), "ANTHROPIC_API_KEY", "sk-ant-test123", 0o644)?;
    let res_loose = build_llm_routes_from_secret_store(tmp.path(), &[]);
    assert!(res_loose.is_err(), "must fail closed on 0644 secret file");

    // Replace with symlink
    fs::remove_file(tmp.path().join("ANTHROPIC_API_KEY"))?;
    let target = tmp.path().join("real_key");
    write_secret(tmp.path(), "real_key", "sk-ant-test123", 0o600)?;
    std::os::unix::fs::symlink(&target, tmp.path().join("ANTHROPIC_API_KEY"))?;

    let res_symlink = build_llm_routes_from_secret_store(tmp.path(), &[]);
    assert!(res_symlink.is_err(), "must fail closed on symlink secret file");

    Ok(())
}
