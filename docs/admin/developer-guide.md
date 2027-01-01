# Keyring developer guide

This guide explains how the Keyring repository is laid out, how to build and test it locally, how Keyring's automated security and documentation checks work, how to add a new route, setting or audit action, how to run the local end-to-end demo and screenshot suite, and how to build the PDF and Word documentation pack.

Architecture and threat details are in [docs/architecture.md](../architecture.md) and [docs/design-overview.md](../design-overview.md). Deployment is in [docs/deploy.md](../deploy.md) and day-to-day operations are in [administrator SOPs](admin-sops.md).

## Document control

| Item | Value |
|---|---|
| Version | 1.0 |
| Date | 21-11-2026 |
| Owner | Keyring maintainer |
| Audience | Developers changing Keyring Rust code, templates, Bicep templates or documentation |
| Source | `docs/admin/developer-guide.md` in `jusso-dev/keyring`; rebuilt with `python3 tools/docs/build-admin-docs.py` |

## Contents

1. [Repository layout](#1-repository-layout)
2. [Toolchain and local checks](#2-toolchain-and-local-checks)
3. [Architecture and invariants](#3-architecture-and-invariants)
4. [Adding a route, audit action or setting](#4-adding-a-route-audit-action-or-setting)
5. [Running the local end-to-end demo and Playwright screenshots](#5-running-the-local-end-to-end-demo-and-playwright-screenshots)
6. [Bicep and Terraform templates, and container build](#6-bicep-and-terraform-templates-and-container-build)
7. [Continuous integration and release provenance](#7-continuous-integration-and-release-provenance)
8. [Building the PDF and Word documentation suite](#8-building-the-pdf-and-word-documentation-suite)

---

## 1. Repository layout

| Path | Contents |
|---|---|
| `src/lib.rs`, `src/main.rs`, `src/serve.rs` | Application wiring, `AppState`, graceful HTTP/1 server with connection cap, header read timeout and connection age limits |
| `src/config.rs` | Startup configuration parsed from environment variables; fails closed on invalid values or unresolved Key Vault references |
| `src/auth/` | Entra ID OIDC sign-in with PKCE, state and nonce (`oidc.rs`), in-memory sessions (`session.rs`), AES-256-GCM sealed cookies (`crypto.rs`, `cookies.rs`), federated managed identity token client (`assertion.rs`), Conditional Access step-up (`step_up.rs`), and Event Grid JWT verification (`eventgrid.rs`) |
| `src/azure/` | Plain REST clients over `reqwest` + `rustls` using the signed-in person's OBO token: `token.rs`, `client.rs`, `paging.rs`, `vaults.rs`, `secrets.rs`, `certs.rs`, `keys.rs`, `soft_delete.rs`, `audit.rs`, `audit_across.rs`, `audit_keyring.rs`, `used_by.rs`, `access_review.rs`, `authz.rs`, `defender.rs`, `pim.rs`, `share.rs`, `graph.rs`, `fanout.rs`. `write_lock.rs` holds an item while it is changed, between copies of Keyring with the managed identity's token |
| `src/audit/` | Structured `AuditEvent` schema v1 (`mod.rs`) and async Logs Ingestion API batch sink (`sink.rs`) |
| `src/notify/` | Azure Communication Services email sender (`sender.rs`), shared redacting `Notice` renderer (`mod.rs`), expiry webhook handler (`expiry.rs`), health notices (`health.rs`), access requests (`access.rs`), activity emails (`activity.rs`) and share emails (`share.rs`) |
| `src/environments.rs` | Pure multi-environment grouping, promotion ordering, parity matrix, CSV export and in-memory duplicate-value detection |
| `src/routes/` | Axum handlers and middleware: `secrets/`, `certs/`, `keys/`, `items.rs` (shared list filters/metadata), `environments.rs`, `vaults.rs`, `expiry.rs`, `age.rs`, `vault_health.rs`, `search.rs`, `audit.rs`, `access.rs`, `access_review.rs`, `pim.rs`, `share.rs`, `reason.rs`, `step_up.rs`, `origin.rs`, `headers.rs`, `health.rs` |
| `src/secret.rs`, `src/secret_types.rs`, `src/password_policy.rs`, `src/reveal_limit.rs`, `src/owner.rs`, `src/description.rs` | Zeroising `Secret` wrapper, structured secret JSON codec, password complexity checker, reveal limit rules and well-known tag helpers |
| `templates/` | Askama HTML templates compiled directly into the Rust binary (auto-escaped) |
| `static/` | Hand-written CSS (`style.css`) following `design.md` tokens, plus small browser scripts (`app.js`, `behaviors.js`, `filter.js`, `pins.js`, `tags.js`, `share.js`); no npm or bundler in the product |
| `tests/` | End-to-end integration tests running against full mock Azure servers in `tests/support/`: `tests/integration/` (consolidated integration crate), isolated log/audit/demo binaries (`audit_events.rs`, `no_secrets_in_logs.rs`, `screenshots.rs`, etc.), and `tests/js/*.test.mjs` (Node script tests) |
| `infra/` | Bicep templates for App Service, Container Apps, an Azure VM, private networking, Event Grid expiry alerts, Azure Monitor access alerts, Azure Policy and Microsoft Sentinel content, and Terraform modules and stacks for the same three hosts |
| `docs/` | Markdown sources, draw.io diagrams, walkthrough guides, admin SOPs, design chapters, security pack and enterprise comparison guide. The PDF and Word editions are made from them on demand and never committed |
| `tools/docs/` | Shared Pandoc + WeasyPrint + Word document builders (`build-doc.sh`, `build-admin-docs.py`, `build-guides.py`) |
| `website/` | Docusaurus documentation site published to GitHub Pages (never included in the Rust binary or Docker image) |

---

## 2. Toolchain and local checks

Install Rust via [rustup](https://rustup.rs). `rust-toolchain.toml` pins the exact Rust release, and `Cargo.toml` the edition (`2024`).

Run every check CI runs before opening a pull request:

```sh
cargo fmt --all --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
npm ci --ignore-scripts   # for the two oracle checks only
node --test tests/js/*.test.mjs
npm run lint:oracles
npm run test:oracles
cargo deny --locked check
cargo audit --deny warnings
python3 tools/sentinel/package.py --check
python3 tools/sentinel/validate.py
```

CI also checks the Bicep, the Terraform and the container: see section 6.

The entire test suite runs offline against mock Entra ID, Resource Graph, ARM, Key Vault, Log Analytics, Logs Ingestion, Microsoft Graph, ACS and Event Grid servers in `tests/support/`. No Azure subscription is needed.

To run one integration test suite quickly while iterating:

```sh
cargo test --test integration environments::
cargo test --test audit_events
cargo test --test integration accessibility::
cargo test --test no_secrets_in_logs
cargo test --test integration docs::
```

On a Mac, leave half a minute between two full runs. One run opens most of the local ports there are, and macOS keeps each for 30 seconds after it is closed, so a second fails here and there with `Can't assign requested address` or a 502 from a stand-in.

---

## 3. Architecture and invariants

Keyring enforces its core rules in automated tests so regressions fail CI immediately:

| Invariant | Enforced by |
|---|---|
| Zero `unsafe` Rust code | `unsafe_code = "forbid"` in `Cargo.toml` `[lints.rust]` |
| Every POST route writes an audit event (or has a documented exemption) | `tests/audit_events.rs` parses `src/routes/mod.rs` and posts forged CSRF tokens to every audited route, asserting one `refused` event and zero Key Vault calls |
| Secret values, tokens, private keys, query strings and Azure error messages never appear in logs | `tests/no_secrets_in_logs.rs`, `tests/secrets_reveal_log.rs`, `tests/reason_log.rs` capture every log line at `TRACE` in text and JSON |
| No key export, decrypt, sign or unwrap calls exist | `tests/integration/keys.rs` checks every route and client call |
| WCAG AA accessibility on rendered HTML | `tests/integration/accessibility.rs` verifies one `h1` per page, labels for every control, valid `aria-describedby` / `aria-labelledby`, named table captions, `autocapitalize="off"` on identifiers, and focused error summaries |
| One-line table rows and plain audit labels | `tests/integration/one_line_rows.rs` checks cell classes against long real-tenant UPNs and descriptions |
| Documentation matches code | `tests/integration/docs.rs` checks that every `KEYRING_*` setting is in `README.md`, `.env.example`, and `docs/design/12-appendices.md`, every `Action` and `Refusal` is in `docs/deploy.md`, every bold UI label in `docs/guides/` appears in `templates/`, all relative links exist, and `README.md` has no hype words or em dashes |
| Docs point at real `src/` files | CI step in `.github/workflows/ci.yml` verifies every backticked source path under `src/` in docs exists on disk |
| Dependencies stay small and permissively licensed | `deny.toml` allows only crates.io permissive licences and bans `openssl`, `native-tls` and `aws-lc-rs` |

---

## 4. Adding a route, audit action or setting

### 4.1 Adding a POST route and audit action

1. Add one line to `define_actions!` in `src/audit/mod.rs` (the variant, its dotted name and its label), and classify it in `holds_secret_material()`, which the compiler insists on. A test then asks for its event type in `infra/sentinel/parsers/vimAuditEventKeyring.kql`.
2. Wire the route in `src/routes/mod.rs` with `audited(Action::..., handler)`.
3. If the route is not nested under `/v/{vault}`, update `Target::from_route` in `src/routes/reason.rs` so the reason gate places the request.
4. Document the dotted action name in `docs/deploy.md` (under **Audit event fields**) and `docs/design/12-appendices.md` (Appendix B).
5. Run `cargo test --test audit_events && cargo test --test integration -- docs:: one_line_rows::`.

### 4.2 Adding a `KEYRING_*` setting

1. Parse and validate the variable in `src/config.rs` (`Config::from_lookup`). Reject invalid or empty-where-required values at startup rather than silently disabling a control.
2. Add it to `NAMES` in `src/settings.rs`, `.env.example`, `README.md` (Configuration tables), `docs/design/12-appendices.md` (Appendix A), `docs/deploy.md`, and the Bicep templates and Terraform stacks for App Service, Container Apps and the VM.
3. Run `cargo test --test integration docs::`.

---

## 5. Running the local end-to-end demo and Playwright screenshots

`tests/screenshots.rs` launches the real Keyring binary server on `http://127.0.0.1:3999` backed by realistic mock Azure vaults (`kv-payments-dev`, `kv-payments-test`, `kv-payments-prod`, `kv-platform-dev`, `kv-identity-test`), Audit logs, Keyring activity rows, PIM roles and a pre-authenticated session cookie. The interactive vault clock uses the current time for new writes. For an incident walkthrough, open `db-connection-string` in `kv-payments-prod`. Compare the latest version with the seeded change and the application ID in **Who used it** and **Used by in the last 30 days**. Roll back without revealing a value and verify the new current version. The audit fixtures are static and do not ingest your demo actions or execute full Log Analytics queries. Restart the demo to reset all changes.

Start the local server in one terminal:

```sh
cargo test --test screenshots -- --ignored --nocapture
```

It prints:

```text
Keyring demo at http://127.0.0.1:3999
KEYRING_DEMO_COOKIE=keyring_session=<id>
```

Open `http://127.0.0.1:3999`, set the printed cookie (or use `curl -b "$KEYRING_DEMO_COOKIE"`), or capture fresh screenshots with Playwright:

```sh
KEYRING_DEMO_COOKIE=keyring_session=<id> scripts/screenshots.sh
KEYRING_SHOTS=guides KEYRING_DEMO_COOKIE=keyring_session=<id> scripts/screenshots.sh
```

The Playwright script writes desktop and mobile screenshots into `docs/images/screenshots/` and walkthrough screenshots into `docs/images/guides/`.

After a change to a page script or the stylesheet, try the demo in the browser engines too. It takes a few seconds, and Safari differs from the others in ways that `tests/js` can't show:

```sh
KEYRING_DEMO_COOKIE=keyring_session=<id> scripts/browsers.sh
```

It filters a list, shows, copies and hides a value, goes Back by every way, pins, adds and removes tags, uses the generator and the menus, waits for the idle notice, signs in and out through a stand-in for Entra on another site, and then opens every kind of page at a phone's width and a desktop's, looking for script errors, blocked files, sideways scrolling and controls too small to touch. CI doesn't run it. Start the demo with `KEYRING_SHARING=true` to try the share picker as well. It takes any other setting the same way, such as `KEYRING_REQUIRE_REASON=all`.

---

## 6. Bicep and Terraform templates, and container build

Validate every Bicep template and parameter file locally with the Azure CLI:

```sh
( cd infra
for f in */*.bicep; do
  az bicep build --file "$f" --stdout > /dev/null
done
# Each example, next to its template as the docs say to copy it.
for f in */*.example.bicepparam; do
  copy="${f%.example.bicepparam}.bicepparam"
  [ -e "$copy" ] && { echo "$copy is yours: not checked"; continue; }
  cp "$f" "$copy" && az bicep build-params --file "$copy" --stdout > /dev/null
  rm "$copy"
done )
```

A build says only that a template is well formed. Check what the deployment templates refuse, such as an address range that is too wide, and what their safe setups come out as. Bicep works them out on your machine: there is no sign-in and nothing is deployed.

```sh
python3 tools/bicep/check.py
```

The Terraform modules and stacks have the same kind of tests, as plans against mocked providers:

```sh
# or any other module or stack
( cd infra/terraform/stacks/app-service && terraform init -backend=false && terraform test )
```

Build and run the hardened distroless container locally:

```sh
docker build -t keyring:local .
docker run --rm -p 3000:3000 --env-file .env \
  --read-only --cap-drop ALL --security-opt no-new-privileges keyring:local
```

Verify `/healthz` returns `ok` with `Cache-Control: no-store`.

---

## 7. Continuous integration and release provenance

- `.github/workflows/ci.yml` runs seven jobs on every pull request, every push to `main`, and weekly: `rust` (doc path check, `fmt`, `clippy`, `test`, Node JS tests), `oracles` (`npm run lint:oracles` and `npm run test:oracles` gap check on `static/app.js`), `supply-chain` (`cargo deny`, `cargo audit`, CycloneDX crate SBOM), `bicep` (all templates and feature combinations, and `tools/bicep/check.py`), `terraform` (formatting, validation and the plan tests), `sentinel` (Sentinel analytics rule validation), and `docker` (toolchain match check, distroless image build and hardening check).
- `scripts/ci-local.sh` runs every step of `.github/workflows/ci.yml` that can run locally (plus a `gitleaks` secret scan configured by `.gitleaks.toml`) against a clean detached checkout of `HEAD` (or a specified commit), using an isolated temporary `CARGO_TARGET_DIR` and cleaning up temporary images and directories on exit. Run it before pushing to `main` whenever GitHub Actions is not gating the remote:

  ```sh
  scripts/ci-local.sh
  ```

  Steps from `.github/workflows/ci.yml` that are CI-only, optional locally, or differ on macOS:
  - CI-only: GitHub Actions `actions/upload-artifact` uploads and the weekly `schedule` trigger.
  - Optional local tools (run when installed, otherwise reported as skipped): `cargo-cyclonedx` (`supply-chain` crate SBOM) and `syft` (`docker` image SBOM).
  - Platform and tool versions: runs on the local host (`darwin/arm64` and the local container engine's native architecture) rather than GitHub's pinned `ubuntu-24.04` (`linux/amd64`), Node `22.23.4`, `cargo-deny 0.20.2`, `cargo-audit 0.22.2`, `bicep v0.49.2`, and `terraform 1.11.4`.

- `.github/workflows/docs.yml` builds and publishes the Docusaurus site in `website/` to GitHub Pages.
- Check the result of `.github/workflows/release.yml` for each `vX.Y.Z` tag. A successful publishing run attests the `linux/amd64` image digest. With publishing disabled or on manual runs the attestation covers the OCI archive. Check the SBOM and [verify the delivered artefact](../../SECURITY.md#verifying-an-image). Build provenance alone does not sign the executable.

---

## 8. Building the PDF and Word documentation suite

All formal PDF and editable Word DOCX documents in `docs/` are built from Markdown using Pandoc 3, Python 3 and WeasyPrint (`brew install pandoc weasyprint`), using print styles and system fonts. For the web interface, see `design.md`. The app embeds the Geist and Inter Latin variable fonts and their SIL Open Font Licences in the binary.

```sh
# 1. Solution Design Document (docs/Keyring-Design-Document.pdf & .docx)
docs/design/build.sh

# 2. Security Architecture & Controls (docs/Keyring-Security.pdf & .docx)
tools/docs/build-doc.sh docs/security Keyring-Security

# 3. Enterprise Comparison & Migration Guide (docs/Keyring-Enterprise-Comparison.pdf & .docx)
tools/docs/build-doc.sh docs/comparison Keyring-Enterprise-Comparison

# 4. Deployment Guide, Administrator SOPs and Developer Guide
python3 tools/docs/build-admin-docs.py

# 5. User Walkthrough Guides (combined + individual per-walkthrough packs)
python3 tools/docs/build-guides.py
```

Every builder sets `SOURCE_DATE_EPOCH` and deterministic zip timestamps so unchanged inputs produce reproducible artefacts. Generated PDF and DOCX deliverables are ignored by git and built on demand.
