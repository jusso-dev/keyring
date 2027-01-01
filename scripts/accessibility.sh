#!/bin/sh
# The ignored integration test owns the mock servers and closes them on exit.
set -eu
cd "$(dirname "$0")/.."
command -v pdftotext >/dev/null
npx -y -p playwright@1.66.1 -p axe-core@4.14.1 -c \
  'cargo test --locked --test integration browser_accessibility::browser_accessibility -- --ignored --exact --nocapture'
