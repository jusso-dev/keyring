# Verification evidence

Summary of what has been tested, on which commit, what passed, and what remains unproven before a release or first client deployment.

## Test baseline

| Item | Value |
| --- | --- |
| Date | 29-12-2026 |
| Application commit tested | Live Azure E2E on `5ea2c82`; full local CI gate verified on `883572a9` and each batch thereafter |
| Toolchain | Rust `1.100.1`, Bicep `0.49.2`, Terraform `1.17.2`, Azure CLI, Node, `gitleaks`, `syft`, local Docker (`colima`) / ACR `linux/amd64` |

## Automated and stand-in verification

All suites below run against local stand-ins (`tests/support/`) and static checks with no cloud dependencies, executed on a clean detached checkout via `scripts/ci-local.sh` before each push to `main`:

| Suite / check | Scope | Result |
| --- | --- | --- |
| Docs source-file check | Every backticked path under `src/` in `README.md`, `SECURITY.md`, and `docs/` exists on disk | Pass |
| `cargo fmt --all --check` & `cargo clippy --locked --all-targets -- -D warnings` | Formatting and lints across all targets (`RUSTFLAGS=-D warnings`) | Pass |
| `cargo test --locked -- --test-threads=6` (2,080 tests) | Unit, integration, property, concurrency, fault-injection (slow/down Azure mid-request, 429 retry, 5xx rollback, write-lock conflicts between two editors), upgrade/restart behavior, access requests, bulk changes, reports, roles, OIDC/OBO, no-secrets-in-logs, audit truth, PKCS#12/PEM, password policy, sharing | Pass (0 failures) |
| Browser script tests (`tests/js/`) | 91 JS unit/DOM checks across reveal, copy, clipboard clear, filter, select-all, pins, tags, idle notice | Pass (91/91) |
| Reveal & clipboard oracle (`@tanstack/oracles`) | `npm run lint:oracles` and mutation gap check across `static/app.js` | Pass (0 gaps across 451 mutants) |
| Bicep builds & evaluation (`tools/bicep/check.py`) | All `.bicep` / `.bicepparam` templates, feature combinations (`audit-ci`, `notify-ci`, `cvm-ci`, `keyring-ci`, `sentinel/all-ci`), and 88 deployment parameter combinations across App Service, Container Apps, and VM | Pass (88/88) |
| Terraform checks (`infra/terraform/`) | `terraform fmt -check`, `terraform init -backend=false -lockfile=readonly`, `terraform validate`, `terraform test` across 4 modules and 3 stacks | Pass |
| Sentinel packaging (`tools/sentinel/package.py --check && tools/sentinel/validate.py`) | Parser, hunting queries, workbook, and rules packaging and schema validation | Pass |
| Supply chain & secret scans | `cargo deny --locked check`, `cargo audit --deny warnings`, `gitleaks dir --config .gitleaks.toml .` | Pass (0 vulnerabilities, 0 real secrets) |
| Container build, hardening & smoke test | Toolchain match, BuildKit distroless build (6 MB), non-root `65532:65532`, OCI labels, no `/bin/sh`, `--read-only --cap-drop ALL --security-opt no-new-privileges` smoke test (`/healthz` = `ok`, `/` = `303`), `syft` CycloneDX SBOM | Pass |

Steps in `.github/workflows/ci.yml` that are CI-only, optional locally, or differ on macOS:
- CI-only: GitHub Actions `actions/upload-artifact` uploads and the weekly `schedule` trigger.
- Optional local tools (run by `scripts/ci-local.sh` when installed, skipped otherwise): `cargo-cyclonedx` (`supply-chain` crate SBOM, not installed on this Mac) and `syft` (`docker` image SBOM, installed and verified here).
- Host architecture and tool versions (`darwin/arm64` / native container architecture, Node `26.13.1`, `cargo-deny 0.22.0`, `terraform 1.17.2`) vs pinned GitHub Actions `ubuntu-24.04` (`linux/amd64`), Node `22.23.4`, `cargo-deny 0.20.2`, `cargo-audit 0.22.2`, `bicep v0.49.2`, `terraform 1.11.4`.

## Live Azure end-to-end verification (29-12-2026)

Executed against a throwaway resource group, throwaway Entra app registration, throwaway RBAC Key Vault, and throwaway Log Analytics workspace in `australiaeast`, then completely torn down afterwards:

| Target | Verified live | Result |
| --- | --- | --- |
| ACR `linux/amd64` build | Built `HEAD` (`5ea2c82`) `Dockerfile` into private ACR via `az acr run` with `DOCKER_BUILDKIT=1` (finding: plain `az acr build` fails without BuildKit; documented in [deploy.md](deploy.md)) | Pass |
| Container Apps (`infra/container-apps/main.bicep`) | Two-step deploy (`configOnly=true` then `false`), idempotent re-deploy, `AcrPull` + federated managed identity (`useFederatedCredential=true`, zero client secret), config vault RBAC + `keyring-config-audit` diagnostics, `allowedIpRanges` (`/32` allowed with `200`, external VM NAT IP blocked with `403`), HTTPS headers (`CSP`, `HSTS`, `X-Frame-Options`, `Cache-Control: no-store`) | Pass |
| Real Entra sign-in + MFA + OBO Key Vault flow | Headless Chromium sign-in -> AADSTS50076 MFA step-up prompt -> TOTP completion -> `/vaults` via Resource Graph -> secret create, masked reveal + Show, update v2, rollback to v1 (verified value), soft delete, recover, purge (`KEYRING_ALLOW_PURGE=true`), Vault health, Expiry, My access, Access, Across-vaults Audit, Executive reports, Sign out | Pass |
| Audit sink (`KeyringAudit_CL`) | `Direct` DCR with no separate DCE; 42 real events ingested with `ActorObjectId`, `ActorUpn`, `ActorTenantId`, `ClientIp` (`trustedProxyHops=1`), `KvRequestId`, `WriterIdentityClientId`, zero secret values; `/healthz/audit` reported `status=ok`, `failed_attempts=0`, `dropped_queue_full=0`, `dropped_rejected=0`, `dropped_at_shutdown=0`; `/v/<vault>/audit/keyring` displayed events as the signed-in user | Pass |
| Azure VM (`infra/vm/main.bicep`) | Deployed stock Azure Linux 3.0 Gen2 Trusted Launch VM (`Standard_D2as_v5`), private NIC (no public IP), NAT Gateway outbound, restrictive NSG (`allowedProxySourcePrefix` + `AzureLoadBalancer` on 3000, deny `*`), cloud-init `/etc/keyring/keyring.env` (`0640 root:keyring`), `iptables` port 3000; then manually installed the static `linux/amd64` binary, `fetch-config-secrets.sh`, `keyring.service`, and `journald-keyring.conf` (Packer Compute Gallery capture not run). Verified IMDS secret fetch into tmpfs `/run/keyring/secrets.env` (`0600`), zero Linux capabilities (`CapEff=0`, `NoNewPrivs=1`), `systemd-analyze security` `1.3 OK`, `/healthz` `200 ok`, live OIDC discovery `/auth/start` `303`, IMDS tokens for Azure Monitor and Entra FIC, `ExecStopPost` secret removal on stop and clean restart recovery | Partial pass (stock OS + manual install; Packer image capture unproven) |

## Real-user and adversarial round 1 (29-12-2026, local stand-ins)

Exercised the running product in headless Chromium and direct HTTP against local stand-in Azure mocks:

- **Found and fixed:**
  1. `KEYRING_AUDIT_REQUIRED=true` did not gate loosening a reveal limit (`keyring-reveal` on secrets or certificates) or permanent purge (`secret.purge`, `certificate.purge`, `key.purge`) while the audit sink was degraded; both now fail closed with 503 `Auditing is unavailable` before mutating Key Vault (and before any Key Vault call on purge; `audit_required_refuses_loosening_and_purge_while_degraded`).
  2. Pasting a secret value with leading/trailing spaces or a trailing line break saved silently with no feedback and no indicator on the reveal page; Keyring now keeps them without stripping and flags leading/trailing whitespace on Create, Set a new value, Set across environments, and Reveal (skipping multi-line typed fields such as SSH private keys and notes, allowing a single trailing newline on multi-line plain secrets, and omitting notices on `copy-only` secrets; `edge_whitespace_is_flagged_on_save_and_reveal_without_stripping`, `edge_whitespace_is_noted_on_set_across_environments_results`).
- **Held under live probing:**
  - Cross-site POSTs (evil `Origin`, prefix-trick `Origin`, `Origin: null`, missing `Origin`/`Referer`, `Sec-Fetch-Site: cross-site`, forged CSRF token, `GET` on mutating endpoints) all refused (`403`/`303`).
  - Open-redirect payloads (`//evil`, `/\evil`, `javascript:`, CRLF, `/%2f/`) refused; tampered `/auth/callback` state/error payloads refused (`400`) without XSS or log injection.
  - Session cookie replay after sign-out redirected (`303`) to `/auth/sign-in?reason=expired`; 3-tab browser sign-out cleared the edit tab to `/auth/signed-out` and wiped the revealed value from the reveal tab DOM.
  - Hostile `<script>` / `<img onerror>`, CSV formula (`=HYPERLINK`, `+cmd`, `@SUM`, semicolon-separated formulas), and fake JSON/ANSI log payloads in secret descriptions, tags, and executive report branding parameters were escaped/guarded across all HTML views, all CSV/JSON exports, and JSON logs.
  - Secret values never leaked into logs, validation-error pages, conflict pages, import previews, search results, or executive reports, and reveal/export/form-error responses carried `Cache-Control: no-store`.

## Real-user and adversarial round 2 (29-12-2026, local stand-ins)

Run in headless Chromium against the running product and stand-in Azure, with the stand-in made slow or made to refuse part-way, and the emails read back and rendered at phone width.

- **Found and fixed:**
  1. A certificate's page offered no way to upload its replacement: an operator had to go to the list and type the same name, and a slip made a second certificate. The page has **Upload a new version** (`a_certificate_leads_to_the_upload_of_its_next_version`).
  2. That upload form started with **Enabled** and private key download ticked whatever the certificate had, so replacing one whose key couldn't leave Key Vault would let it out unless the warning on the next page was read. Opened from a certificate, it starts as that certificate is, and keeps the name and settings through **Start again** and a file that is too big (`the_next_version_starts_as_the_certificate_is`).
  3. With sharing on, the access request email sent the owner to the Azure portal and said that Keyring couldn't grant access, though **Share** gives exactly the role asked for, with an end date. A request for one secret's read role links to it (`a_request_that_keyring_can_grant_leads_to_share`, `an_owner_is_led_to_share_what_was_asked_for`).
  4. Keyring's emails had no viewport, so a phone showed them shrunk from a 980 px page. They render at the phone's width.
  5. Nothing said what a second subscription needs ([SOP 1](admin/admin-sops.md)).
- **Held:**
  - Every page and download that shows vault data answered `Cache-Control: no-store`.
  - Sharing with yourself was refused; the reveal-limit tag couldn't be changed by a bulk tag change; copy, rollback, upload and set-across keep the stricter limit; certificate create refuses a name that is there.
  - Azure's next-page links are followed only on the same host, and redirects aren't followed at all.
  - The only `POST` routes without an audit event are previews, their cancel buttons and the vault picker, none of which changes anything in Azure.
  - A slow bulk disable with one unclear answer and one refusal: the second press did nothing, the results put the unknown and refused rows first with what to do, and reloading the results was refused.
- **Not fixed:**
  - A bulk change of the owner, notify list or description says that it replaces it, not what was there. Key Vault keeps no earlier tags, so a mistake can't be read back. The list shows owners before anything is ticked. Changing this would reverse a choice made with the owner tags (#277). Fixed in round 3, which keeps that choice.
  - The **Used by** panel couldn't be walked: the demo stand-in holds no events for it. Its queries have their own tests.

## Real-user and adversarial round 3 (29-12-2026, local stand-ins)

Walked in a browser as three people: an operator with 40 items about to expire who is signed out part-way, an owner who only has the email, and an auditor asking who saw a value. Then the stand-in Azure was made to answer with wrong things.

- **Found and fixed:**
  1. A bulk change of owner, notify list or description didn't say what it replaced, and nothing could read it back. The review names each value and both pages offer them as a CSV (`what_a_bulk_change_replaces_is_named_and_kept`, `each_kind_of_change_keeps_what_was_there`). Downloaded in Chromium, WebKit and Firefox from the review page.
  2. **Set a new value** filled in the old expiry date, even when it was tomorrow, and said nothing, so a rotated secret still ran out. The form and the message after saving now say when the date is near (`a_new_value_that_takes_a_near_expiry_says_so`).
  3. Expiry emails gave a date and two links, not what to do. Each kind now says (`eventgrid_webhook`).
  4. Keyring recorded which version a person saw but showed it nowhere, so after a change of secret nobody could tell who had the old value. Keyring activity and its CSV have it (`a_reveal_says_which_version_was_seen`).
  5. A rollback keeps the current expiry date, so undoing a mistake left a mistaken date behind without naming it (`the_rollback_page_names_the_expiry_that_it_keeps`).
- **Held:**
  - A session that ran out under a filled form said that nothing was saved, and signing in again came back to the same form.
  - A link to an item that is gone, or that the person may not read, said which, and a refusal offered **Request access**.
  - Secret lists with impossible or wrong-typed times, nulls, broken or deeply nested JSON, IDs from another host, repeats and very long names and tags: an error or an escaped page, never a crash. The expiry page named each vault that it couldn't read.
  - A save answered with something that wasn't a secret, and a delete answered with nothing, were both reported as unclear, and the item was held against a second press.
  - A vault list with names that aren't vault names, and with an address of its own: those names lead to "Not found", and the browser asked no other host for anything.
  - Read in the code, not run again: what Keyring remembers is per session (lists for 60 seconds, and permissions for 5 minutes only to grey out buttons), a share can only be revoked at its own secret's scope, and each form that overwrites something carries what the person was shown.
- **Not fixed:**
  - The CSV of Key Vault's log has no version column: what a real vault's log holds for a read of the current version isn't confirmed.
  - The demo's audit rows are fixed, so the Key Vault log's item filter wasn't walked. It has its own tests.

## Round 4 hardening and live concurrency/isolation checks (29-12-2026, local stand-ins)

Closed three open items from Round 3 and executed the two checks that Round 3 had only verified by code reading:

- **Implemented and verified:**
  1. **Write event versions:** `secret.create`, `secret.set`, `secret.import`, `*.bulk_update`, `key.create`, `key.rotate`, and `certificate.upload` now record `item_version` (`writes_create_set_import_rotate_and_upload_log_the_version`).
  2. **Bounded Azure responses:** streaming chunk-by-chunk response caps in `src/http.rs` and `src/azure/client.rs` (2 MB Key Vault, 8 MB ARM/Resource Graph/Log Analytics/Graph, 64 KB Azure errors keeping the HTTP status, 1 MB OIDC/OBO/IMDS/ACS) (`read_capped_rejects_oversized_content_length_and_chunked_bodies`, `oversized_azure_responses_are_capped`).
  3. **Return to expiry dashboard after saving:** opening an item from `/expiry` or `/expiry/age` offers **Back to expiry** and redirects back to that filtered view after saving (new value, details, enable/disable, certificate upload, renewal, key rotation, and rotation policy), while refusing non-expiry `from` values (`expiry_return_allows_only_expiry_dashboard_paths`, `saving_an_item_opened_from_expiry_returns_to_expiry_with_filters`).
- **Held under live execution:**
  - **Two operators overwriting each other:** two distinct signed-in sessions opened the same secret's edit form and new-value form and submitted concurrently against a delayed stand-in Key Vault; one succeeded (`303`), the second was refused (`409 Conflict` / `503` write lock busy) without clobbering the winner, and a sequential stale retry returned `409 Conflict` (`two_operators_cannot_silently_overwrite_each_other`).
  - **Data crossing between sessions:** two distinct signed-in sessions ran overlapping `/expiry`, `/search`, `/v/kv-test/secrets`, pending certificate upload, pending secret import, and CSRF-protected POST requests against the same `AppState`; the second session never read the first session's cached vault list (even with the same vault listed in ARM while Key Vault refused it), could not confirm the first session's pending upload or import (`410 Gone`), and could not use the first session's CSRF token (`403 Forbidden`), while the first session's staged upload remained intact (`data_does_not_cross_between_sessions`).
- **Documentation catch-up (25–29 December commits) and screenshot refresh:** audited every change since 25 December (`ae7194a..cb80e1c`), updated the walkthroughs (`02-secrets`, `03-tags-notes-owners`, `04-certificates`, `05-keys`, `07-bulk-and-import`, `10-access`, `11-audit`, `12-notifications`, `13-password-policy-and-reveal-limits`, `17-environments`), `docs/deploy.md`, `docs/design/{05-data-design,06-integration-design,08-security-design,10-operations}.md`, `docs/security/01-security.md`, `README.md`, and `CHANGELOG.md` (including bulk-change old-values `data:` CSV browser download history handling, sharing-enabled access-request emails and portal links, expiry-email action guidance, edge-whitespace notices, `KEYRING_AUDIT_REQUIRED=true` coverage, and write-event versions), walked the updated bulk-change, certificate-upload, Keyring activity, and edge-whitespace flows in the running demo, and refreshed `docs/images/screenshots/certificate-detail.png` and `docs/images/guides/07-bulk-review.png`.

## Unproven / untested

The following items have not yet been verified against live Azure or real devices and remain tracked in [real-vault-checklist.md](real-vault-checklist.md):

- **App Service** live deployment (`infra/app-service/main.bicep`) and `AppServiceConsoleLogs` query format.
- **Packer Compute Gallery** full `packer build` capture (`infra/vm/packer/keyring.pkr.hcl`) and **Confidential VM** (AMD SEV-SNP) deployment.
- **Internal Container Apps ingress** (`ingress = 'internal'`) and **private-endpoint Key Vaults** (`docs/private-vaults.md`).
- **Multi-replica write locking** (`KEYRING_WRITE_LOCK_ACCOUNT`) with live Azure Storage atomic empty block blobs (`If-None-Match: *` with `x-ms-meta-expires_at` TTLs and conditional `If-Match` takeover) across overlapping replicas.
- **Entra ID P2 / PIM** live role activation, time-bound sharing, and `InsufficientPermissions` responses.
- **Conditional Access step-up** (`KEYRING_STEP_UP_AUTH_CONTEXT` / `acrs` claim and `KEYRING_STEP_UP_MAX_AGE`) and reason gate in a live tenant.
- **Microsoft Sentinel** live rule incident firing, ASIM `ASimSchemaTester` / `ASimDataTester`, and `KeyringAudit_CL` <-> `AZKVAuditLogs` `CorrelationId` join.
- **Audit sink degraded failover** (removing Monitoring Metrics Publisher on a live DCR and confirming `KEYRING_AUDIT_REQUIRED=true` blocks reads until restored).
- **Real macOS Safari** (WebKit engine was tested via Playwright, not Safari itself) and **screen-reader pass** (VoiceOver / NVDA).

## What a release still needs

- A signed/tagged release build (`vX.Y.Z`) published to a container registry with verifiable build provenance/SBOM attestation.
- Re-pointing or retiring GitHub-tied automation (CI, docs site publish, container release workflow, and any scheduled E2E runner) if the canonical repository remains off GitHub.
- Completing the unproven rows above that apply to the target client environment (especially PIM, private vaults, and Sentinel rules if enabled).
