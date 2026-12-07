#!/usr/bin/env bash
# Install the pinned scanner versions on a CI runner. Binary downloads are
# checked against SHA-256 values copied from each release's checksums file
# on 2026-12-07. Usage: install_tools.sh trivy syft semgrep bandit gosec
set -euo pipefail
TRIVY=0.77.0 TRIVY_SHA=c9504e6ff8184b91e8e7266c84ad8538f76347f1e5488e07cb083855883cd9a6
SYFT=1.57.2  SYFT_SHA=ad92bd3ec1b94a3df01d4d0aec199afa9c42b72e86da436ff5f837914d32706b
SEMGREP=1.188.0 BANDIT=1.9.4 GOSEC=v2.30.0
bin="$HOME/.local/bin"; mkdir -p "$bin"; tmp="$(mktemp -d)"

fetch() {  # url sha256 member
  curl -fsSL -o "$tmp/a.tgz" "$1"
  echo "$2  $tmp/a.tgz" | sha256sum -c -
  tar -xzf "$tmp/a.tgz" -C "$tmp" "$3" && install -m 0755 "$tmp/$3" "$bin/$3"
}
for t in "$@"; do
  case "$t" in
    trivy) fetch "https://github.com/aquasecurity/trivy/releases/download/v$TRIVY/trivy_${TRIVY}_Linux-64bit.tar.gz" "$TRIVY_SHA" trivy ;;
    syft)  fetch "https://github.com/anchore/syft/releases/download/v$SYFT/syft_${SYFT}_linux_amd64.tar.gz" "$SYFT_SHA" syft ;;
    semgrep|bandit)
      [ -d "$HOME/.scanvenv" ] || python3 -m venv "$HOME/.scanvenv"
      "$HOME/.scanvenv/bin/pip" install -q "$( [ "$t" = semgrep ] && echo "semgrep==$SEMGREP" || echo "bandit==$BANDIT" )"
      ln -sf "$HOME/.scanvenv/bin/$t" "$bin/$t" ;;
    gosec) GOBIN="$bin" go install "github.com/securego/gosec/v2/cmd/gosec@$GOSEC" ;;
  esac
done
echo "$bin" >> "${GITHUB_PATH:-/dev/null}"
