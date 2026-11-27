#!/usr/bin/env bash
# Local replica of the CI checks DevOps will add under .github/workflows/.
set -euo pipefail
cd "$(dirname "$0")/.."
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test --all
