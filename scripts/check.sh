#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
case "${1:-all}" in
  fmt) cargo fmt --check ;;
  lint) cargo clippy --all-features --all-targets --locked -- -D warnings ;;
  test) cargo test --all-features --locked --color never -- --format pretty ;;
  all) for stage in fmt lint test; do bash scripts/check.sh "$stage"; done ;;
  *) echo "Usage: bash scripts/check.sh [fmt|lint|test]" >&2; exit 2 ;;
esac
