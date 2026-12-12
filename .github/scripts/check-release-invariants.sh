#!/usr/bin/env bash
set -euo pipefail

tag="${1:-${GITHUB_REF_NAME:-}}"
if [[ -z "$tag" ]]; then
  echo "Usage: $0 v<version>"
  echo "GITHUB_REF_NAME may be used instead of an explicit argument."
  exit 2
fi

version="${tag#v}"
if [[ "$tag" == "$version" ]]; then
  echo "Release tag must start with 'v'; got '$tag'"
  exit 1
fi

cargo_version="$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -1)"
if [[ -z "$cargo_version" ]]; then
  echo "Could not read package version from Cargo.toml"
  exit 1
fi

if [[ "$version" != "$cargo_version" ]]; then
  echo "Release tag $tag does not match Cargo.toml version $cargo_version"
  exit 1
fi

release_notes="docs/releases/${version}.md"
if [[ ! -f "$release_notes" ]]; then
  echo "Missing release notes file: $release_notes"
  exit 1
fi

if ! grep -Fq "$version" README.md; then
  echo "README.md does not mention release version $version"
  exit 1
fi

docker_image="ghcr.io/aiconnai/agentshield"
docker_tag="${docker_image}:${version}"
if ! grep -Fq "$docker_tag" "$release_notes"; then
  echo "$release_notes does not document Docker tag $docker_tag"
  exit 1
fi

release_workflow=".github/workflows/release.yml"
docker_workflow=".github/workflows/docker.yml"

if ! grep -Fq 'REGISTRY: ghcr.io' "$docker_workflow"; then
  echo "Docker workflow must publish to the ghcr.io registry"
  exit 1
fi

# shellcheck disable=SC2016 # Match the literal GitHub Actions expression.
if ! grep -Fq 'IMAGE_NAME: ${{ github.repository }}' "$docker_workflow"; then
  echo "Docker workflow must publish the repository image as ${docker_image}"
  exit 1
fi

if ! grep -Fq 'uses: docker/metadata-action@' "$docker_workflow"; then
  echo "Docker workflow must derive canonical image tags with docker/metadata-action"
  exit 1
fi

if ! grep -Fq 'type=semver,pattern={{version}}' "$docker_workflow"; then
  echo "Docker workflow must publish ${docker_image}:<version> without the leading v"
  exit 1
fi

if ! grep -Fq 'type=raw,value=latest' "$docker_workflow"; then
  echo "Docker workflow must publish ${docker_image}:latest"
  exit 1
fi

if grep -Fq 'docker/build-push-action@' "$release_workflow"; then
  echo "Release workflow must not duplicate Docker publishing"
  exit 1
fi

if ! grep -Fq -- "--features full" .github/workflows/release.yml; then
  echo "Release workflow must build binaries with --features full"
  exit 1
fi

if ! grep -Fq -- "--features full" Dockerfile; then
  echo "Dockerfile must build the image with --features full"
  exit 1
fi

if ! grep -Fq "wrap" README.md; then
  echo "README.md must document wrap support for full-feature builds"
  exit 1
fi

changelog_header="## [${version}]"
if ! grep -Fq "$changelog_header" CHANGELOG.md; then
  echo "CHANGELOG.md does not contain entry $changelog_header"
  exit 1
fi

if ! grep -Fq 'name = "aiconnai-agentshield"' pyproject.toml; then
  echo "pyproject.toml package name must be aiconnai-agentshield"
  exit 1
fi

if ! grep -Fq "__version__ = \"${version}\"" python/agentshield/__init__.py; then
  echo "python/agentshield/__init__.py does not match version ${version}"
  exit 1
fi

if ! grep -Fq "assert agentshield.__version__ == \"${version}\"" python/tests/test_agentshield.py; then
  echo "python/tests/test_agentshield.py does not assert version ${version}"
  exit 1
fi

if ! grep -Fq "\"version\": \"${version}\"" vscode/package.json; then
  echo "vscode/package.json does not match version ${version}"
  exit 1
fi

published_version="$(sed -nE 's/^DEFAULT_VERSION="v([0-9]+\.[0-9]+\.[0-9]+)"$/\1/p' install.sh)"
if [[ ! "$published_version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
  echo "install.sh must declare one published fallback version"
  exit 1
fi

if ! grep -Fxq "DEFAULT_VERSION=\"v${published_version}\"" docs/install.sh; then
  echo "docs/install.sh DEFAULT_VERSION does not match the published fallback v${published_version}"
  exit 1
fi

if ! grep -Fq -- "--tag v${published_version}" docs/site.js; then
  echo "docs/site.js cargo install snippet does not match v${published_version}"
  exit 1
fi

for doc in README.md docs/site.js; do
  if ! grep -Fq "ghcr.io/aiconnai/agentshield:${published_version}" "$doc"; then
    echo "$doc Docker snippet does not match ${published_version}"
    exit 1
  fi
done

if ! grep -Fq "| Current version in \`Cargo.toml\` | \`${version}\` |" docs/harness/SPEC.md; then
  echo "docs/harness/SPEC.md does not match version ${version}"
  exit 1
fi

# shellcheck disable=SC2016 # Match the literal GitHub Actions expression.
if ! grep -Fq 'VERSION: ${{ steps.version.outputs.version }}' action.yml \
  || ! grep -Fq 'footer_version = f" {version}" if version else ""' action.yml \
  || ! grep -Fq '{footer_version}</sub>' action.yml; then
  echo "action.yml PR comment footer must derive version dynamically from steps.version.outputs.version"
  exit 1
fi

formula="Formula/agentshield.rb"
# Homebrew infers the version from the archive URL. An explicit version
# duplicates that information and fails brew audit.
if grep -Eq '^[[:space:]]+version[[:space:]]' "$formula"; then
  echo "$formula must let Homebrew infer the version from the archive URLs"
  exit 1
fi

formula_desc="$(sed -nE 's/^  desc "([^"]+)"$/\1/p' "$formula")"
if [[ -z "$formula_desc" || ${#formula_desc} -ge 80 ]]; then
  echo "$formula needs a description shorter than 80 characters"
  exit 1
fi

formula_version="$(sed -nE 's|^ +url ".*/releases/download/v([0-9]+\.[0-9]+\.[0-9]+)/.*"$|\1|p' "$formula" | sort -u)"
if [[ ! "$formula_version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
  echo "$formula must reference one published version across all archive URLs"
  exit 1
fi

if ! grep -Fq "agentshield ${formula_version}" "$formula"; then
  echo "$formula test block does not assert agentshield ${formula_version}"
  exit 1
fi

formula_prefix="https://github.com/aiconnai/agentshield/releases/download/v${formula_version}/agentshield-v${formula_version}-"
for target in aarch64-apple-darwin x86_64-apple-darwin aarch64-unknown-linux-gnu x86_64-unknown-linux-gnu; do
  if ! grep -Fq "url \"${formula_prefix}${target}.tar.gz\"" "$formula"; then
    echo "$formula is missing the v${formula_version} archive URL for $target"
    exit 1
  fi
done
if [[ "$(grep -Ec '^[[:space:]]+url ' "$formula" || true)" -ne 4 ]] ||
   [[ "$(grep -Ec '^[[:space:]]+sha256 "[a-f0-9]{64}"$' "$formula" || true)" -ne 4 ]]; then
  echo "$formula must contain exactly four archive URLs and four SHA-256 checksums"
  exit 1
fi

if [[ "$formula_version" != "$version" ]]; then
  echo "Homebrew remains pinned to v${formula_version}. Update it after the v${version} release checksums are available."
fi

for doc in README.md docs/site.js docs/mcp-security-scanner.md; do
  if grep -Fq "aiconnai/agentshield@main" "$doc"; then
    echo "$doc must pin the Action to a release tag, not @main"
    exit 1
  fi
  if ! grep -Fq "aiconnai/agentshield@v${published_version}" "$doc"; then
    echo "$doc does not pin the Action to the published version v${published_version}"
    exit 1
  fi
done

echo "Release invariants passed for $tag"
