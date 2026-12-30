# Verification evidence

Summary of what has been tested, on which commit, what passed, and what remains unproven before a release or first client deployment.

## Test baseline

| Item | Value |
| --- | --- |
| Date | 31-12-2026 |
| Application commit tested | Live Azure E2E on `5ea2c82`; full local CI gate verified on `883572a9` and each batch thereafter |
| Toolchain | Rust `1.100.1`, Bicep `0.49.2`, Terraform `1.17.2`, Azure CLI, Node, `gitleaks`, `syft`, local Docker (`colima`) / ACR `linux/amd64` |

## Automated and stand-in verification

All suites below run against local stand-ins (`tests/support/`) and static checks with no cloud dependencies, executed on a clean detached checkout via `scripts/ci-local.sh` before each push to `main`:

| Suite / check | Scope | Result |
| --- | --- | --- |
| Docs source-file check | Every backticked path under `src/` in `README.md`, `SECURITY.md`, and `docs/` exists on disk | Pass |
| `cargo fmt --all --check` & `cargo clippy --locked --all-targets -- -D warnings` | Formatting and lints across all targets (`RUSTFLAGS=-D warnings`) | Pass |
| `cargo test --locked -- --test-threads=6` (2,092 tests) | Unit, integration, property, concurrency, fault-injection (slow/down Azure mid-request, 429 retry, 5xx rollback, write-lock conflicts between two editors and skewed replica clocks, per-user concurrency caps), upgrade/restart behavior, access requests, bulk changes, reports, roles, OIDC/OBO, no-secrets-in-logs, audit truth, PKCS#12/PEM, password policy, sharing | Pass (0 failures) |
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

## Real-user and adversarial round 5 (31-12-2026, local stand-ins)

Exercised both the released `v1.0.0` binary (`9bb71ef4`) and current `main` side-by-side against a full local Azure stand-in (RS256 OIDC/JWKS, Resource Graph/ARM/Graph, stateful Key Vault, gzip DCR audit sink, ACS email capture, Log Analytics with varied `Used by` / Key Vault / `KeyringAudit_CL` rows, and Event Grid JWT minting), plus local `bicep snapshot` evaluation of `v1.0.0` parameter files:

- **Found and fixed:**
  1. **Stale Event Grid deliveries accepted past the dedupe window:** `POST /hooks/eventgrid` did not check `eventTime`, so a replayed old event (e.g. from 2021, once past the 24-hour in-memory dedupe window) returned HTTP 200 and sent a bogus expiry email. `parse_delivery` now requires RFC 3339 `eventTime` (with timezone) within 24 hours + 5 minutes in the past and 5 minutes in the future, refusing older or far-future deliveries whole with HTTP 400 and `reason_code=stale_event` (`stale_and_future_event_times_are_refused`, `eventgrid_webhook::stale_and_future_events_are_refused`).
  2. **Shared Blob write lock trusted replica wall clocks:** `src/azure/write_lock.rs` compared one replica's `x-ms-meta-expires_at` against another replica's local wall clock, so replicas skewed by more than 5 minutes (`CLAIM_TTL_SECS`) could steal a live write lock via `If-Match`, and replicas skewed by more than 3 minutes (`GONE_AFTER_SECS`) could clear a live pending certificate claim early. Shared claims now measure elapsed age from Azure Storage's own `Date` and `Last-Modified` HTTP response headers (`parse_imf_fixdate`, `server_age`), falling back to `x-ms-meta-expires_at` only when those headers are absent while keeping legacy blobs without `x-ms-meta-expires_at` fail-closed (`imf_fixdate_parses_and_rejects_bad_dates`, `skewed_replica_clocks_follow_storage_server_time`).
- **Held under live execution:**
  - **Upgrade & rollback (`v1.0.0` -> `main` -> `v1.0.0` -> `main`):** followed `CHANGELOG.md` `"Upgrading from 1.0.0"` word for word; missing `SESSION_SECRET` exited non-zero; `main` started on a `v1.0.0` env file with explicit warnings for a misspelt reason-gate setting (`Did you mean KEYRING_REQUIRE_REASON?`) and a deprecated setting (`KEYRING_FEDERATED_IDENTITY_CLIENT_ID`); in-flight `PendingLogin` cookies completed cleanly in both directions; signed-in sessions across restarts redirected cleanly (`GET` -> `reason=expired`, `POST` -> `reason=unsaved`); slow DCR (`600ms`) flushed all queued audit events cleanly on `SIGTERM` (`3/3` on `v1.0.0`, `9/9` on `main`); `KEYRING_STEP_UP_MAX_AGE=15` refused without `auth_time` (guiding the admin to add the optional claim) and succeeded with it; `bicep snapshot` confirmed unmodified `v1.0.0` params fail on `ingressCheck`, `replicas=2` without `writeLockAccount`, and `expiry` in `notifyTypes`, and pass after applying the upgrade steps.
  - **Messy ~60-secret CSV + `.env` import, interruption, and undo:** refused wrong CSV headings (`422`) and clashing names (`422` citing lines); previewed messy CSV (42 rows with quotes, multiline values, non-English UTF-8, CSV formulas, invalid/128-char/empty names) with zero value leaks; `SIGTERM` mid-import finished in-flight writes, stopped starting more, accurately marked remaining rows `Not sent`, and exited 0; after restart, finished all 40 CSV + 20 `.env` secrets with exact bytes preserved (including `.env` `#`-comment warning) and rolled back an overwritten secret (`v1` restored with kept expiry named).
  - **Security officer offboarding & live audit panels:** walked `/v/<vault>/access/review`, live **Used by** panel (showing both the leaver and a workload managed identity), Key Vault's log and Keyring activity CSV (with `Version` column), bulk ownership handover (`op=owner_set` naming old owner and offering old-values CSV), and rotation of exposed secrets (warning on near expiry and logging `secret.set` with `ItemVersion` to DCR).
  - **Tag-only writer adversary:** poisoned `owner`, `notify`, `description`, and vault `keyring-owners` tags with off-domain addresses, phishing URLs, and CRLF `Bcc:` headers never redirected or injected into watched-read or access-request emails (strict allow-list + admin fallback held); attempts to weaken `keyring-reveal=none` via custom `tag_rows`, bulk `tag_set`, and bulk `tag_remove` were all refused (`422`).
  - **Reverse proxy & webhook adversary:** forged `X-Forwarded-For`, `X-Real-IP`, and `Forwarded` headers under `KEYRING_TRUSTED_PROXY_HOPS=1` resolved to the rightmost trusted hop (or peer IP on trailing-comma/malformed hops) in the audit log; forged Event Grid JWTs (missing, wrong `azp`, delegated `scp`, expired, missing role -> `401`), bad topic/subscription (`400`), stripped `keyring-notify` header without allow-list, and duplicate delivery deduplication (`200`, 0 repeats) all held.
  - **Signed-in reader bypass attempts:** older untagged version of a `keyring-reveal=none` secret (`403`), copy of `none` (`403`), copy of `copy-only` (carried `keyring-reveal: copy-only`), rollback of `none` to untagged `v1` (preserved `none`), recover requiring reason (`403` -> `303`) with post-recover reveal refused (`403`), duplicate `csrf` field (`403`), stale step-up on reveal (`403`) and reveal-limit loosening (`422`), and mid-session role revocation (`403`, no leak) all held.

## Real-user and adversarial round 6 (31-12-2026, local stand-ins)

Exercised the running binary against local Azure stand-ins across Round 5 operational follow-ups (Event Grid clock skew and dead-letter replay, rolling-upgrade write-lock overlap and manual lock removal), three real-user walkthroughs (15-certificate renewal week, new single-vault developer with expiring access, simultaneous throttling/slow-OIDC/audit-sink outage morning), and four adversarial campaigns (hostile X.509/PFX/PEM files, single-user concurrency flood, stolen cookie / open browser, hurried-admin misconfigurations):

- **Found and fixed:**
  1. **Reversed PEM certificate chains uploaded CA-first:** uploading a PEM file with the intermediate or root CA before the leaf certificate showed the leaf on the preview page but sent the CA first to Key Vault's PEM import. Keyring now orders PEM chains leaf-first along the issuer chain (`leaf -> issuer -> ... -> root`) before encoding for Key Vault (`order_chain_puts_leaf_then_issuers_first`, `certs_upload::reversed_pem_chain_is_uploaded_leaf_first`).
  2. **Hostile X.509 BiDi overrides and control characters rendered raw:** X.509 certificate subjects, issuers, and SANs were rendered verbatim on certificate detail and upload preview pages, allowing Unicode right-to-left overrides (`\u{202E}`) and control characters to spoof names visually. `x509::summarise` and `shown_name` now clean display fields with `crate::text::one_line` while preserving raw DER equality for `self_signed` (`bidi_and_control_chars_are_stripped_from_subject_issuer_and_sans`).
  3. **Single signed-in user could fire unbounded concurrent requests and starve other users / `/healthz`:** one user launching 40 concurrent cold `/search` requests had all 40 admitted simultaneously (firing 120 concurrent Key Vault calls) with no per-user cap against the 512 global connection slots. Keyring now caps each signed-in user at 16 concurrent in-flight protected requests across all of their sessions (retained across sign-out/sign-in while permits remain held), returning HTTP 429 (`Retry-After: 5`, `request.refused`/`rate_limited`) immediately while other users and `/healthz` remain responsive (`serve::one_user_cannot_starve_other_users_or_healthz`).
  4. **Silent hurried-admin misconfigurations:** starting with `APP_BASE_URL=https://...` and `KEYRING_TRUSTED_PROXY_HOPS=0`, enabling `destructive`/`role-use`/`access-requests` emails without `KEYRING_NOTIFY_ALLOWED_DOMAINS`, misspelling an `ENTRA_*` variable, or setting a trivial repeated `SESSION_SECRET` (`0000...`) previously started silently. Keyring now refuses trivial low-entropy `SESSION_SECRET` values (< 8 distinct bytes), warns on HTTPS with 0 proxy hops, warns on tag-driven email types without `KEYRING_NOTIFY_ALLOWED_DOMAINS`, warns on misspelt `ENTRA_*` names, and logs a `warn` line on Event Grid `stale_event` refusals (`rejects_trivial_low_entropy_session_secret`, `risky_settings_are_named`, `a_misspelt_setting_is_named_with_the_one_that_was_meant`).
- **Held under live execution:**
  - **Round 5 follow-ups:** Event Grid deliveries outside the freshness window (+10m clock behind with cached JWT, or 25h dead-letter replay) returned `400` (`stale_event`, now logged at `warn`), and operational recovery guidance (checking NTP and using `/expiry` after >24h outages) is documented in `docs/alerts.md`; rolling-upgrade coexistence of old `x-ms-meta-expires_at`-only and new Storage-clock write-lock replicas holds (both write `x-ms-meta-expires_at`), and the exact `printf '%s'` + `az storage blob delete` command is documented in `docs/deploy.md`.
  - **Certificate admin week (15 certs):** wrong key (`422`), missing private key (`422`), PFX wrong password (`422` preserving form), PFX right password (`303`), external-CA pending CSR page (`Waiting` status and portal/CLI note), wrong-vault upload undo via Delete (`303`), and renewing all 15 certificates clearing the expiring window on `/expiry?type=certificate` all held.
  - **New single-vault developer:** `403` offered **Request access**, request emailed the vault owner (`ops@demo.example`), reveal worked while granted (`200`), and revoking access mid-work immediately refused further reveals (`403`, zero value leak) and offered **Request access** again.
  - **Simultaneous outage morning:** `/healthz` (`200 ok`), `/healthz/audit` (`queued`/`failed_attempts`, `503 degraded` past 60s), `/healthz/notify` (`200`), and Key Vault `429` throttling page ("Azure is throttling requests") each distinguished the failing dependency cleanly.
  - **Hostile PEM/PFX parser bounds:** 250 KB PEM with 4,000 unclosed `BEGIN` headers parsed in 5 ms; bogus 4 GB length PFX header rejected in 2 ms with zero crash or memory spike.
  - **Hard startup refusals already in place:** `KEYRING_AUDIT_REQUIRED=true` without audit sink and `KEYRING_REQUIRE_REASON=off` with `KEYRING_REASON_TICKET_PATTERN` both refused to start with explicit variable names.

## Real-user and adversarial round 7 (31-12-2026, local stand-ins)

Exercised the running binary against local Azure stand-ins across Round 6 follow-ups (16 concurrent in-flight request limit under restored tabs, 30-vault `/expiry`, and form submissions; weak `SESSION_SECRET` upgrade path; complex PEM/PFX chains and Arabic, Hebrew, and accented X.509 names), three real-user campaigns (quarterly access review with nested groups, deleted principals, unknown apps, and share revoke/undo; pre-go-live test vs production comparison and **Set across environments**; executive report agreement across readable, empty, unreadable, and newly added unlabelled vaults), and three adversarial campaigns (stolen session cookie, sign-out elsewhere, disabled Entra account, and step-up bypass probes; read-only auditor probing 24 endpoints/exports/errors/logs for a secret canary; audit cover-up probes including forged `Date`/`X-Forwarded-For` headers and TCP disconnect mid-reveal):

- **Found and fixed:**
  1. **Cross-signed intermediate chain selection, duplicate PEM certificates, and unrelated extra certificates:** `x509::order_chain` picked the first non-self-signed matching intermediate even when a second intermediate with the same subject chained to a root present in the file; byte-identical duplicate certificates in a PEM upload were listed twice and uploaded twice to Key Vault; and extra certificates outside the leaf's issuer chain were listed under "Also in the file" with no warning. `order_chain_parts` now prefers an intermediate whose own issuer is present in the file, PEM uploads drop byte-identical duplicate blocks (noting how many were removed), and the preview page warns explicitly about any extra certificates not in the leaf's issuer chain (`x509::tests::order_chain_puts_leaf_then_issuers_first`, `certs_upload::duplicate_pem_certs_deduplicated_and_unrelated_cert_flagged`).
  2. **HTTP 429 on `POST` did not state that nothing was changed:** hitting the 16-request per-user cap on a form submission rejected before the handler ran (zero Azure calls), but the 429 page did not reassure the user that nothing had been saved or changed. Non-GET/HEAD 429 responses now include `"Nothing was changed."` (`serve::one_user_cannot_starve_other_users_or_healthz`).
  3. **Weak `SESSION_SECRET` upgrade warning omitted from `"Upgrading from 1.0.0"`:** `CHANGELOG.md` listed the new `< 8` distinct characters refusal under Security, not under `"Upgrading from 1.0.0"`, and `docs/deploy.md` did not state the 8-distinct-character rule. Both now document the requirement and the restart sign-out impact before upgrading.
  4. **Set across environments did not flag disabled or soon-expiring existing secrets:** opening `/environments/set` for a secret that was disabled or expired within 30 days in one vault showed only `"Exists, last changed ... (will add a new version)"`, and saving with **Expires** left blank silently kept a 2-day expiry date or kept the secret disabled with no warning on the results page. Both the per-vault form notes and the results page now warn clearly when an existing secret is disabled, expired, or expires within 30 days (`environments::set_across_environments_warns_about_disabled_and_soon_expiring_existing_secrets`).
  5. **Deleted/orphaned Entra principals shown as `"Other"` on Access and Access review:** when a user, group, or app is deleted from Entra ID, Azure ARM returns `principalType: "Unknown"` on orphaned role assignments, which Keyring displayed as `"Other"`. **Access**, **Access review**, and their CSVs now label `Unknown` as `Unknown (may be deleted)` (`routes::access::tests::portal_links_only_for_known_types_and_guids`).
- **Held under live execution:**
  - **Round 6 follow-ups:** 20 restored tabs under 500 ms Key Vault latency admitted 16 (`200`) and refused 4 (`429`, `Retry-After: 5`, `Cache-Control: no-store`) while `/healthz` and `/static/*` stayed `200`, and a concurrent `POST` received `429` before reaching Key Vault (zero partial writes); `/expiry` across 30 vaults succeeded in a single request (`200`) without consuming extra user slots; weak `SESSION_SECRET` (`32` zeros) refused to start with exit 1 and exact `openssl rand -base64 48` remediation; real OpenSSL X.509 certificates with Arabic (`CN=شركة-مثال.example`), Hebrew (`CN=דוגמה.example`), and Latin accented (`CN=Société Générale, O=München Straße`) subjects rendered intact; missing-root PEM chains ordered leaf -> intermediate; two-leaf PEM picked the leaf matching the private key; two-leaf PFX warned that the main certificate was ambiguous.
  - **Quarterly access review:** **Access** and **Access review** noted that group members are not expanded (linking to the Azure portal), flagged `Unknown (may be deleted)` orphaned assignments, and supported clean share revoke and undo (re-share) with full audit records.
  - **Test vs production comparison:** `/environments/set` duplicate-value guard blocked pasting a test value into production with a `422` production-specific warning and zero writes.
  - **Executive report agreement:** across 5 vaults (readable, empty, `403`-unreadable, and newly added unlabelled), `/reports/executive` (HTML/CSV/JSON), Home, `/expiry`, `/vault-health`, and `/defender` agreed on every count (`5` vaults, `4` read, `1` skipped, `>=14` secrets, `1` disabled item excluded from enabled-expired counts, empty vault shown cleanly as `0`/`Low`, unreadable vault shown as `Unknown` never `Low`, and `scope=prod` noting `1` unlabelled vault left out).
  - **Stolen session cookie & step-up:** signing out in Session B removed only Session B (as documented in SOP 10: restart Keyring to end all in-memory sessions); disabling a user in Entra blocked their next OBO exchange (`502`/sign-in error); stale `auth_time` (`10m > 5m`) was refused (`403`) on reveal, purge, and step-up callback (`auth/callback` did not upgrade the session).
  - **Read-only / auditor canary probe:** across 24 read-only pages, CSV/JSON/HTML exports, search queries, a `POST /reveal` refusal where mock Key Vault injected the canary into its `403` error body, and all server JSON logs, zero secret values leaked.
  - **Audit cover-up probes:** `secret.reveal` ignored forged `Date: Thu, 01 Jan 1970...` and untrusted `X-Forwarded-For` headers (logging server UTC time, peer IP, and exact `item_version`); dropping the TCP socket mid-reveal while Key Vault was answering did not suppress the `secret.reveal` audit event.

## Unproven / untested

The following items have not yet been verified against live Azure or real devices and remain tracked in [real-vault-checklist.md](real-vault-checklist.md):

- **App Service** live deployment (`infra/app-service/main.bicep`) and `AppServiceConsoleLogs` query format.
- **Packer Compute Gallery** full `packer build` capture (`infra/vm/packer/keyring.pkr.hcl`) and **Confidential VM** (AMD SEV-SNP) deployment.
- **Internal Container Apps ingress** (`ingress = 'internal'`) and **private-endpoint Key Vaults** (`docs/private-vaults.md`).
- **Multi-replica write locking** (`KEYRING_WRITE_LOCK_ACCOUNT`) with live Azure Storage atomic empty block blobs (`If-None-Match: *` with Storage `Date`/`Last-Modified` server-clock TTLs, `x-ms-meta-expires_at` fallback, and conditional `If-Match` takeover) across overlapping replicas.
- **Entra ID P2 / PIM** live role activation, time-bound sharing, and `InsufficientPermissions` responses.
- **Conditional Access step-up** (`KEYRING_STEP_UP_AUTH_CONTEXT` / `acrs` claim and `KEYRING_STEP_UP_MAX_AGE`) and reason gate in a live tenant.
- **Microsoft Sentinel** live rule incident firing, ASIM `ASimSchemaTester` / `ASimDataTester`, and `KeyringAudit_CL` <-> `AZKVAuditLogs` `CorrelationId` join.
- **Audit sink degraded failover** (removing Monitoring Metrics Publisher on a live DCR and confirming `KEYRING_AUDIT_REQUIRED=true` blocks reads until restored).
- **Real macOS Safari** (WebKit engine was tested via Playwright, not Safari itself) and **screen-reader pass** (VoiceOver / NVDA).

## What a release still needs

- A signed/tagged release build (`vX.Y.Z`) published to a container registry with verifiable build provenance/SBOM attestation.
- Re-pointing or retiring GitHub-tied automation (CI, docs site publish, container release workflow, and any scheduled E2E runner) if the canonical repository remains off GitHub.
- Completing the unproven rows above that apply to the target client environment (especially PIM, private vaults, and Sentinel rules if enabled).
