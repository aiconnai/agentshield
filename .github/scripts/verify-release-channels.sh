#!/usr/bin/env bash
# Verify AgentShield release channels, separating the 5 automated release
# channels from the 2 manual channels (Homebrew and crates.io).
#
# Usage:
#   .github/scripts/verify-release-channels.sh --mode automated v1.3.2
#   .github/scripts/verify-release-channels.sh --mode manual v1.3.2
#   .github/scripts/verify-release-channels.sh v1.3.2 --mode all

set -euo pipefail

TAG=""
MODE="all"

while [[ "$#" -gt 0 ]]; do
  case "$1" in
    --mode)
      if [[ "$#" -lt 2 ]]; then
        echo "Error: --mode requires a value (automated, manual, or all)" >&2
        exit 2
      fi
      MODE="$2"
      shift 2
      ;;
    -h|--help)
      echo "Usage: $0 [--mode automated|manual|all] v<version>"
      exit 0
      ;;
    *)
      if [[ -z "$TAG" ]]; then
        TAG="$1"
        shift
      else
        echo "Unknown argument: $1" >&2
        exit 2
      fi
      ;;
  esac
done

if [[ -z "$TAG" ]]; then
  echo "Usage: $0 [--mode automated|manual|all] v<version>" >&2
  exit 2
fi

VERSION="${TAG#v}"
if [[ "$TAG" == "$VERSION" ]]; then
  echo "Error: expected release tag starting with 'v', got '$TAG'" >&2
  exit 2
fi
if ! printf '%s' "$VERSION" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+$'; then
  echo "Error: expected semantic version vX.Y.Z, got '$TAG'" >&2
  exit 2
fi

check_automated() {
  echo "==> Checking 5 automated channels for ${TAG}..."

  # 1. GitHub Release (10 assets: 5 archives + 5 .sha256 files)
  echo "  [1/5] GitHub Release ${TAG}"
  asset_count="$(gh release view "$TAG" --repo aiconnai/agentshield --json assets --jq '.assets | length')"
  if [[ "$asset_count" -lt 10 ]]; then
    echo "FAIL: GitHub Release ${TAG} has ${asset_count} assets (expected >= 10)" >&2
    return 1
  fi

  # 2. GHCR Docker multi-arch manifest
  echo "  [2/5] GHCR ghcr.io/aiconnai/agentshield:${VERSION}"
  manifest="$(docker buildx imagetools inspect "ghcr.io/aiconnai/agentshield:${VERSION}")"
  printf '%s\n' "$manifest" | grep -Fq "linux/amd64"
  printf '%s\n' "$manifest" | grep -Fq "linux/arm64"

  # 3. PyPI aiconnai-agentshield==VERSION
  echo "  [3/5] PyPI aiconnai-agentshield==${VERSION}"
  pypi_url="https://pypi.org/pypi/aiconnai-agentshield/${VERSION}/json"
  curl -fsSL "$pypi_url" | jq -e '(.urls | length) >= 1' >/dev/null

  # 4. VS Code Marketplace aiconnai-vs.agentshield
  echo "  [4/5] VS Code Marketplace aiconnai-vs.agentshield ${VERSION}"
  vscode_query='{"filters":[{"criteria":[{"filterType":7,"value":"aiconnai-vs.agentshield"}]}],"flags":513}'
  vscode_url="https://marketplace.visualstudio.com/_apis/public/gallery/extensionquery"
  curl -fsSL -X POST -H "Content-Type: application/json" -H "Accept: application/json;api-version=3.0-preview.1" -d "$vscode_query" "$vscode_url" | jq -e --arg v "$VERSION" '.results[0].extensions[0].versions[0].version == $v' >/dev/null

  # 5. GitHub Pages universal installer
  echo "  [5/5] GitHub Pages install.sh DEFAULT_VERSION=\"${TAG}\""
  pages_url="https://aiconnai.github.io/agentshield/install.sh"
  curl -fsSL "$pages_url" | grep -Fxq "DEFAULT_VERSION=\"${TAG}\""

  echo "PASS: all 5 automated release channels verified for ${TAG}"
}

check_manual() {
  echo "==> Checking 2 manual channels for ${TAG}..."

  # 1. crates.io (manual cargo publish)
  echo "  [1/2] crates.io agent-shield ${VERSION}"
  crates_url="https://crates.io/api/v1/crates/agent-shield/${VERSION}"
  curl -fsSL -A "agentshield-release-verifier/1.0" "$crates_url" | jq -e --arg v "$VERSION" '.version.num == $v' >/dev/null

  # 2. Homebrew tap aiconnai/homebrew-tap (manual formula update)
  echo "  [2/2] Homebrew aiconnai/homebrew-tap Formula/agentshield.rb"
  brew_url="https://raw.githubusercontent.com/aiconnai/homebrew-tap/main/Formula/agentshield.rb"
  curl -fsSL "$brew_url" | grep -Fq "releases/download/${TAG}/agentshield-${TAG}-"

  echo "PASS: both manual release channels verified for ${TAG}"
}

case "$MODE" in
  automated)
    check_automated
    ;;
  manual)
    check_manual
    ;;
  all)
    check_automated
    check_manual
    ;;
  *)
    echo "Error: --mode must be one of automated, manual, all (got '$MODE')" >&2
    exit 2
    ;;
esac
