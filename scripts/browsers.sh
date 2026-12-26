#!/bin/sh
# Tries what the page scripts do in Chromium, WebKit (Safari's engine) and
# Firefox. Start the demo first, in another terminal:
#
#   KEYRING_DEMO_SHARING=1 cargo test --test screenshots -- --ignored --nocapture
#
# then pass the cookie line it prints:
#
#   KEYRING_DEMO_COOKIE=keyring_session=... scripts/browsers.sh
#
# Needs Node and Playwright's browsers (`npx -y playwright@1.65.0 install
# chromium webkit firefox`). KEYRING_BROWSERS="webkit" tries only that one. If
# Firefox can't find its profile folder on a Mac, set CFFIXED_USER_HOME to an
# empty folder.
set -eu
cd "$(dirname "$0")/.."
npx -y -p playwright@1.65.0 -c 'node scripts/browsers.mjs'
