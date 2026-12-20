# Reusable NixOS guest module for ACP coding-agent microVMs.
#
# Composes cleanly with `mkGuest` (`nix/lib/guest.nix`):
#   mkGuest {
#     system = "x86_64-linux";
#     hypervisor = "qemu";
#     extraModules = [ (mkAcpModule { harnesses = [ my-claude-agent-acp ]; }) ];
#   }
#
# Guarantees:
# - Refresh-safe GitHub token consumption (`/run/sandy/secrets/GITHUB_TOKEN`) via
#   `git-credential-sandy-gh` and a `gh` PATH wrapper that re-reads the file on each call.
# - Standard CLI toolchain (`git`, `curl`, `jq`, `ripgrep`, `cacert`, `bashInteractive`)
#   plus caller-supplied ACP harness packages (`harnesses`) and `extraPackages`.
# - Never bakes LLM API keys or XMPP credentials into the image (INV-1); at launch,
#   `sandy-agent egress-relay --llm-vsock-port` dynamically exports `ANTHROPIC_BASE_URL`,
#   `OPENAI_BASE_URL`, `GEMINI_API_BASE`, `GOOGLE_GEMINI_BASE_URL`, and `OPENROUTER_BASE_URL` (pointing to
#   `127.0.0.1:3129`) plus non-secret placeholder keys to route LLM calls through the
#   host transparent reverse proxy.
{
  harnesses ? [ ],
  extraPackages ? [ ],
}:
{ pkgs, ... }:
let
  tokenFile = "/run/sandy/secrets/GITHUB_TOKEN";
  gitHelper = pkgs.writeShellScriptBin "git-credential-sandy-gh" ''
    [ "$1" = get ] || exit 0
    [ -r ${tokenFile} ] || exit 0
    printf 'username=x-access-token\npassword=%s\n' "$(cat ${tokenFile})"
  '';
  ghWrapper = pkgs.writeShellScriptBin "gh" ''
    if [ -r ${tokenFile} ]; then
      GH_TOKEN="$(cat ${tokenFile})"
      export GH_TOKEN
    fi
    exec ${pkgs.gh}/bin/gh "$@"
  '';
in
{
  programs.git = {
    enable = true;
    config.credential."https://github.com".helper = "sandy-gh";
  };

  environment.variables = {
    SSL_CERT_FILE = "${pkgs.cacert}/etc/ssl/certs/ca-bundle.crt";
  };

  environment.systemPackages = [
    gitHelper
    ghWrapper
    pkgs.bashInteractive
    pkgs.cacert
    pkgs.curl
    pkgs.jq
    pkgs.ripgrep
  ]
  ++ harnesses
  ++ extraPackages;

  systemd.services.sandy-comms-relay = {
    description = "sandy comms-mcp guest-to-host vsock relay";
    wantedBy = [ "multi-user.target" ];
    after = [ "network.target" ];
    serviceConfig = {
      ExecStart = "${pkgs.sandy-agent}/bin/sandy-agent comms-relay --listen 127.0.0.1:5004 --vsock-port 5004";
      Restart = "always";
      RestartSec = "1s";
    };
  };
}
