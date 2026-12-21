# Container image for sandyd and sandy-broker (Block 4, INV-4, INV-9).
#
# Packages sandyd and sandy-broker into a minimal non-root OCI image running as
# UID/GID 65532:65532 with ca-certificates and /tmp.
{
  pkgs,
  sandy,
}:
let
  binaries = pkgs.runCommand "sandyd-binaries" { } ''
    mkdir -p $out/bin
    cp -p ${sandy}/bin/sandyd $out/bin/sandyd
    cp -p ${sandy}/bin/sandy-broker $out/bin/sandy-broker
  '';
in
pkgs.dockerTools.buildLayeredImage {
  name = "sandyd";
  tag = "latest";
  contents = [
    pkgs.cacert
    binaries
  ];
  fakeRootCommands = ''
    mkdir -pm 1777 tmp
  '';
  config = {
    User = "65532:65532";
    Env = [
      "SSL_CERT_FILE=${pkgs.cacert}/etc/ssl/certs/ca-bundle.crt"
    ];
    Labels = {
      "org.opencontainers.image.source" = "https://github.com/kauki-labs/sandy";
      "org.opencontainers.image.description" = "sandyd control plane and sandy-broker API sidecar";
    };
  };
}
