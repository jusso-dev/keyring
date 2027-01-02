# Purpose and scope

Each Keyring deployment serves **one Microsoft Entra ID tenant** in the Azure public cloud. It provides a web console for Azure Key Vault. Vault operations use the caller's permissions. The templates grant the service identity access to a separate configuration vault.

This document explains every security check Keyring performs, where it runs, how it fails closed, which source files implement it and which automated tests prove it. It is written for the CISO office, IRAP, SOC 2 and ISO 27001 assessors, Entra ID and Azure administrators, and engineers reviewing or modifying the code.

Out of scope: Microsoft's underlying platform controls (Entra ID, Azure Key Vault, Azure Resource Manager, Azure Monitor, Azure Communication Services and Event Grid) beyond how Keyring configures and calls them. Those services are covered by Microsoft's own compliance and IRAP assessments.

## Security principles

| Principle | What it means in Keyring |
|---|---|
| Delegate user operations | Keyring uses the signed-in person's on-behalf-of (OBO) tokens for vault data, Resource Graph, ARM, workspace queries and directory searches. Its own audit ingestion and email use separate managed identity permissions. Check effective grants, including inherited ones, before use |
| No separate vault database | Sessions, tokens, metadata caches, queues and pending import or certificate previews use server memory. Preview confirmation expires after ten minutes. The browser can retain pinned and recent item names and paths. Azure retains items, tags and configured logs |
| Fail closed | Malformed startup settings stop the process; unknown `keyring-reveal` values act as `none`; degraded audit sink blocks reveals, private key downloads, copies, shares, revokes, reveal-limit loosening and permanent deletes when `KEYRING_AUDIT_REQUIRED=true`; missing or invalid form tokens, origins, reasons or webhook JWTs are refused before any downstream call |
| Never log or echo secrets | Secret values, private keys, tokens, cookies, query strings, request headers (but for the browser's User-Agent and address on an audit event) and Azure error messages are never logged by Keyring (tested at `TRACE` in text and JSON) and never written back into forms on validation failure |
| Audit of changes and reveals | Every mutating or reveal POST route goes through `audited(...)` and emits a schema-versioned audit event regardless of outcome, and one more for each item or vault that an import, bulk change, copy or set across environments writes (`tests/audit_events.rs`) |
| Minimal, verified supply chain | Single static Rust binary (~8 MB distroless image), `forbid(unsafe_code)`, no Node.js or npm in the product, `cargo deny` and `cargo audit` on every change, CycloneDX SBOMs and [provenance checks for the image digest or archive](../../SECURITY.md#verifying-an-image) |
| Honest control boundaries | Keyring controls (step-up, reason gate, password policy, owner rule, reveal limits, duplicate-value guard) protect the Keyring path and audit trail; the documents, and the pages for reveal limits and the password policy, state plainly that Azure CLI and portal users are governed by Azure RBAC and Conditional Access |

# Trust boundaries and identities

| Boundary | From | To | Authentication | Authorisation |
|---|---|---|---|---|
| B1 | Browser | Keyring | Random 256-bit session ID in `HttpOnly`, `SameSite=Lax`, `__Host-` (HTTPS) cookie; OIDC Auth Code + PKCE (S256) + state + nonce | Session validity ([idle and absolute limits](../deploy.md#session-limits)); CSRF token and Origin check on every non-GET. The token is bound to a vault wherever the page is about one; Set across environments, which names every vault it writes to, takes this session's token for any |
| B2 | Keyring | Entra ID token endpoint | Federated managed identity assertion (`api://AzureADTokenExchange`) or client secret | Delegated-only app registration; OBO exchange requires a live user token |
| B3 | Keyring | Azure Key Vault (`*.vault.azure.net`) | User's OBO token for `https://vault.azure.net` | Azure RBAC or Key Vault access policies on the vault or item |
| B4 | Keyring | Azure Resource Manager & Resource Graph | User's OBO token for `https://management.azure.com` | User's Azure Reader / PIM / Role Assignment permissions; Security Reader (or Reader) for Defender for Key Vault plans and alerts in `securityresources`, which Keyring reads and never changes. Alert text is untrusted: cleaned, escaped and formula-guarded, with only Azure portal links kept |
| B5 | Keyring | Log Analytics Query API | User's OBO token for `https://api.loganalytics.io` | User's Log Analytics Reader role on each workspace |
| B6 | Keyring | Microsoft Graph (only when `KEYRING_SHARING=true`) | User's OBO token for `https://graph.microsoft.com` | Delegated `User.ReadBasic.All` and `GroupMember.Read.All` (never reads group members) |
| B7 | Keyring | Azure Monitor Logs Ingestion API (audit sink) | Keyring's user-assigned managed identity (`https://monitor.azure.com`) | **Monitoring Metrics Publisher** on the single `KeyringAudit_CL` data collection rule only |
| B8 | Keyring | Azure Communication Services (email) | Keyring's user-assigned managed identity (`https://communication.azure.com`) | Custom role with only `CommunicationServices/Read` and `/Write` on the single ACS resource |
| B9 | Azure Event Grid | Keyring `/hooks/eventgrid` | App-only Entra JWT (RS256, tenant JWKS, issuer, audience, Event Grid app ID, subscriber app role) | `topic` must be a Key Vault resource ID; subscription checked against `KEYRING_EVENTGRID_SUBSCRIPTIONS` |
| B10 | Keyring | Azure Blob Storage (only with `KEYRING_WRITE_LOCK_ACCOUNT`) | Keyring's user-assigned managed identity (`https://storage.azure.com`) | **Storage Blob Data Contributor** on the one container of write claims, which hold no value or name |

## Managed identity least privilege

Keyring's one user-assigned managed identity (`<name>-id`) is strictly prohibited from holding any role on user Key Vaults or Log Analytics workspaces. Its permitted roles are:

1. **Key Vault Secrets User** on Keyring's own config vault (`config-vault.bicep`, holding only `session-secret` and optionally `entra-client-secret`).
2. **Monitoring Metrics Publisher** on Keyring's single audit data collection rule (`audit-sink.bicep`), allowing append-only ingestion into `KeyringAudit_CL` with no read or delete rights.
3. **Keyring email sender** custom role (`notify.bicep`) scoped to Keyring's single ACS resource, holding only `Microsoft.Communication/CommunicationServices/Read` and `/Write` (cannot read or regenerate ACS keys).
4. **Storage Blob Data Contributor** on the `keyring-write-locks` container, when `KEYRING_WRITE_LOCK_ACCOUNT` is set. Multiple copies require this setting. The claims hold no value or name.
5. **AcrPull** on a private Azure Container Registry when configured.

# Security controls and test proof

Each control below maps directly to its implementation in `src/` and automated verification in `tests/`.

::: {.compact .landscape}
| ID | Control | Implementation | Automated proof |
|---|---|---|---|
| C1 | Act strictly as the signed-in person (OBO) | `src/azure/token.rs`, `src/azure/client.rs` | `tests/integration/obo.rs`, `tests/integration/vaults.rs`, `tests/integration/secrets_list.rs` |
| C2 | Least-privilege managed identity & delegated-only app | `src/auth/assertion.rs`, `infra/modules/*.bicep` | `tests/integration/federated.rs`, `tests/federated_logs.rs`, CI Bicep build |
| C3 | OIDC sign-in with PKCE (S256), state, nonce, tenant (`iss`/`tid`) & JWKS rollover | `src/auth/oidc.rs`, `src/auth/jwt.rs`, `src/routes/auth.rs` | `tests/integration/auth.rs` |
| C4 | Session hardening (256-bit ID, `__Host-`, timeouts, memory-only) | `src/auth/session.rs`, `src/auth/cookies.rs`, `src/auth/crypto.rs` | `tests/integration/auth.rs`, `tests/integration/hardening.rs` |
| C5 | CSRF tokens (constant-time, vault-bound) & Origin check | `src/routes/origin.rs`, `src/routes/vault_ctx.rs` | `tests/audit_events.rs`, `tests/integration/vault_urls.rs`, `tests/integration/hardening.rs` |
| C6 | Strict CSP (`default-src 'none'`), security headers, Askama escaping, `no-store` | `src/routes/headers.rs`, `templates/`, `static/*.js` | `tests/integration/hardening.rs`, `tests/integration/accessibility.rs`, `tests/js/*.test.mjs` |
| C7 | Input validation, same-host paging, Key Vault response-identity checks, KQL `let` escaping, CSV formula guard | `src/azure/paging.rs`, `src/azure/vaults.rs`, `src/azure/audit.rs`, `src/expiry.rs` | `tests/integration/vault_urls.rs`, `tests/integration/audit.rs`, `tests/integration/used_by.rs`, `tests/integration/expiry.rs` |
| C8 | Secret redaction (`[redacted]`), `zeroize`, zero secret logging at TRACE | `src/secret.rs`, `src/telemetry.rs` | `tests/no_secrets_in_logs.rs`, `tests/secrets_reveal_log.rs`, `tests/reason_log.rs` |
| C9 | Safe destructive actions (typed name, purge off by default, no bulk delete) | `src/routes/confirm.rs`, `src/routes/lifecycle.rs` | `tests/integration/secrets_delete.rs`, `tests/integration/certs_lifecycle.rs`, `tests/integration/keys.rs` |
| C10 | Conditional Access step-up (`acrs` or max sign-in age) | `src/auth/step_up.rs`, `src/routes/step_up.rs` | `tests/integration/step_up.rs` |
| C11 | Reason and ticket regex gate before reveals or changes | `src/reason.rs`, `src/routes/reason.rs` | `tests/integration/reason.rs`, `tests/reason_log.rs` |
| C12 | Mandatory audit event on every POST action & refusal | `src/audit/mod.rs`, `src/routes/mod.rs` | `tests/audit_events.rs` |
| C13 | Audit sink to `KeyringAudit_CL` + fail-closed `KEYRING_AUDIT_REQUIRED` | `src/audit/sink.rs`, `src/routes/audit_gate.rs` | `tests/integration/audit_sink.rs`, `tests/integration/sentinel.rs` |
| C14 | Email safety (allow-list, rate limits, fixed templates, never a value; the only typed text is an access request's reason and ticket) | `src/notify/` | `tests/integration/notify.rs`, `tests/integration/activity_emails.rs`, `tests/integration/access_request.rs` |
| C15 | Event Grid webhook JWT auth, `topic` check, subscription allow-list & `eventTime` freshness window | `src/auth/eventgrid.rs`, `src/notify/expiry.rs` | `tests/integration/eventgrid_webhook.rs` |
| C16 | Password policy & mandatory owner rules | `src/password_policy.rs`, `src/owner.rs` | `tests/integration/password_policy.rs`, `tests/integration/owner_tags.rs` |
| C17 | TLS (rustls + ring), HTTPS-only outbound, fixed public cloud hosts, no redirects | `src/http.rs`, `src/config.rs` | `tests/integration/hardening.rs`, `tests/integration/federated.rs` |
| C18 | Server & memory limits (512 connections, 16 concurrent in-flight requests per user, header/request timeouts, bounded queues, streaming outbound Azure/Entra/ACS response body caps) | `src/serve.rs`, `src/auth/session.rs`, `src/auth/mod.rs`, `src/routes/mod.rs`, `src/azure/fanout.rs`, `src/http.rs`, `src/azure/client.rs` | `tests/integration/serve.rs`, `tests/integration/hardening.rs` |
| C19 | Supply-chain controls (`Cargo.lock`, `deny.toml`, SBOMs, pinned actions/digests) | `deny.toml`, `Dockerfile`, `.github/workflows/*.yml` | CI `cargo deny`, `cargo audit`, `cargo cyclonedx` |
| C20 | Runtime hardening (`forbid(unsafe_code)`, distroless, non-root, unwind; a read-only file system on the VM and in the `docker run` examples, as App Service and Container Apps have no setting for it) | `Cargo.toml`, `Dockerfile`, `src/routes/mod.rs` | CI container checks, `src/routes/mod.rs` panic test |
| C21 | Browser data limits (30 s auto-hide, clipboard clear, safe pins cleared on sign-out) | `static/app.js`, `static/pins.js` | `tests/js/*.test.mjs`, `tests/integration/pins.rs` |
| C22 | Limit server state to memory, with bounded previews and caches | Whole codebase | `.github/workflows/ci.yml` (runs the image with `--read-only`), `tests/no_secrets_in_logs.rs` |
| C23 | Per-item reveal limits (`keyring-reveal`: `copy-only` or `none`, fail-closed) | `src/reveal_limit.rs`, `src/routes/reveal_limit.rs` | `tests/integration/reveal_limits.rs`, `tests/reveal_limits_log.rs` |
| C24 | Access request rate limits, sent only to the vault's owners, or to the admins when none can be emailed, with a copy to the person who asked, and anti-phishing quoting | `src/routes/access_request.rs`, `src/notify/access.rs` | `tests/integration/access_request.rs` |
| C25 | Activity email allow-list gating, IP redaction and per-item rate cap | `src/notify/activity.rs` | `tests/integration/activity_emails.rs` |
| C26 | Secret sharing scope pinning, PIM enforcement (a policy that refuses is never stepped round; with no PIM licence the page says so and a plain assignment is made, marked Overdue at its end) & revoke bounds | `src/routes/share.rs`, `src/azure/share.rs` | `tests/integration/share.rs` |
| C27 | Narrow delegated Graph use (sharing only, never group members, never logged) | `src/azure/graph.rs`, `static/share.js` | `tests/integration/share.rs`, `tests/no_secrets_in_logs.rs` |
| C28 | Multi-environment safety (value-blind matrix, duplicate-value guard within one form, stricter reveal-limit carry-forward, per-vault audit events) | `src/environments.rs`, `src/routes/environments.rs` | `tests/integration/environments.rs`, `tests/audit_events.rs`, `tests/integration/accessibility.rs` |
| C29 | Defender alert text kept as data (cleaned, capped, escaped, formula-guarded; Azure portal links only) | `src/defender.rs`, `src/azure/defender.rs`, `templates/defender.html` | `tests/integration/defender.rs` |
:::

# Fail-closed and refusal behaviour

| Condition | Result | Audit event |
|---|---|---|
| Invalid or missing startup variable (including unresolved `@Microsoft.KeyVault(...)` or weak `SESSION_SECRET`) | Process refuses to start with explicit variable name | Startup error on stderr |
| Forged or missing CSRF token, or one for another vault where the page is about one | HTTP 403 / stale form page; zero Azure calls | `outcome=refused`, `reason_code=csrf` |
| Cross-site `Origin` / `Sec-Fetch-Site` on any non-GET (except `/hooks/eventgrid`) | HTTP 403; zero Azure calls | `outcome=refused`, `reason_code=cross_site` |
| Audit sink degraded (startup probe pending or failing before first confirmation, failing for > 60 s after confirmation, or queue full) with `KEYRING_AUDIT_REQUIRED=true` | Reveals, copies, shares, taking a share back, private key downloads, reveal-limit loosening and permanent deletes refused (HTTP 503) | `outcome=refused`, `reason_code=audit_unavailable` |
| Unknown `keyring-reveal` tag value or case variant | Treated as `none` (refuses reveal, copy and private key download) | `outcome=refused`, `reason_code=reveal_limited` |
| The same value entered for two environments in `/environments/set` without explicit confirmation | HTTP 422 inline refusal; zero vaults written; values never echoed | `secret.multi_env_set`, `outcome=refused`, `reason_code=invalid_request` |
| Event Grid delivery from unlisted subscription (`KEYRING_EVENTGRID_SUBSCRIPTIONS`) | HTTP 400; no dedupe or email queued | `notify.webhook`, `outcome=refused`, `reason_code=subscription_not_allowed` |
| Event Grid delivery with `eventTime` older than 24 h + 5 m or more than 5 m in the future | HTTP 400; no dedupe or email queued | `notify.webhook`, `outcome=refused`, `reason_code=stale_event` |
| Signed-in user exceeding 16 concurrent in-flight protected requests across all sessions | HTTP 429 (`Retry-After: 5`); zero Azure calls | `request.refused`, `outcome=refused`, `reason_code=rate_limited` |
| Unhandled panic in a request handler | HTTP 500 plain page with security headers; panic message never logged; other sessions survive | Request error line (location only) |

# Threat model summary (STRIDE)

The full STRIDE register (T1 to T39) is maintained in the Solution Design Document (Chapter 8) and summarised, with every threat, in the [threat model](../threat-model.md). The diagram shows the trust boundaries and where each threat is stopped.

![Keyring threat model. Red T-numbers mark where each threat is stopped.](../images/threat-model.png)

The highest-impact threats and residual risks for security reviewers are summarised below:

| ID | Category | Threat | Primary controls | Residual risk |
|---|---|---|---|---|
| T1 | Elevation | Keyring used to reach vaults a person cannot access | C1 and C2 use the person's delegated token for user vault operations. Check service identities for direct and inherited access | Unintended grants can give a service identity separate access |
| T2 | Spoofing | Stolen session cookie | C4, C10 (`HttpOnly`, `__Host-`, idle and absolute limits, step-up max age) | Valid until idle/max timeout or sign-out; set `KEYRING_STEP_UP_MAX_AGE` |
| T3 | Elevation | Managed identity abused as an app-only client | C2 (delegated-only app registration) | Holds while no application permissions are added to the registration. Without the federated credential, a stolen identity token can read the client secret from Keyring's config vault |
| T12 | Info disclosure | Secret values or tokens written to logs | C8 (`Secret` redaction, zeroise, TRACE log tests) | Copies inside upstream HTTP/OIDC crates are not zeroised |
| T28 | Info disclosure | Bypassing Keyring UI controls via Azure CLI or portal | C23, C10, C11, C16 | Keyring controls apply only to Keyring; enforce Conditional Access on Key Vault for all paths |
| T29 | Elevation | Stolen session used to share secrets (`KEYRING_SHARING=true`) | C26, C10, C11, C13, Sentinel shares rule | Step-up and reason gate are opt-in; enable both when sharing is on |
| T35 | Info disclosure | Reusing a dev/test secret value in production via `/environments/set` | C28 (in-memory duplicate check refuses a value typed for two environments unless confirmed; never logs values) | An operator can still tick confirmation for genuinely shared credentials, save the same value in two goes, or use Copy to another vault; Sentinel and audit events record every vault written |
| T36 | Tampering | Multi-environment write attempting to weaken an existing vault's `keyring-reveal` limit | C23, C28 (fail-closed preflight metadata verification refuses writes if existing metadata cannot be checked; `reveal_limit::carry` preserves stricter limit on every target vault) | Azure Key Vault `SetSecret` lacks server-side version preconditions, so a concurrent admin tightening `keyring-reveal` between preflight and `PUT` is a narrow race; loosening intentionally requires the item's Edit details flow with step-up and reason |
| T39 | Spoofing, DoS | Keyring reachable by anyone on the internet | App Service and Container Apps support private ingress or a public endpoint restricted by IPv4 ranges (/16 or narrower per entry). The VM relies on its proxy. Check the combined ranges and test access outside them | A hand-built front end can still open it; pair trusted ranges with Conditional Access |

# Framework mapping

For the full control-by-control mapping with verbatim ASD ISM release `2026.12.18` wording, `Supports` / `Partly supports` / `Not met` / `Agency's task` / `Not applicable` ratings, evidence and known limits, see [ISM control mapping](../assurance/ism-mapping.md). The summary below lists only ISM controls that Keyring supports or partly supports; agency-only controls (such as `ISM-1401`, `ISM-0445`, `ISM-0459`, `ISM-0580`, `ISM-0421`, `ISM-1557`) and controls Keyring does not meet (such as `ISM-0465`, `ISM-0471`, `ISM-1139`, `ISM-1796`, `ISM-1917`, `ISM-2049`, `ISM-2064`, `ISM-2147`) are rated explicitly in that mapping.

| Control area | Australian ISM (2026.12.18, supported or partly supported) | Responsibility | Essential Eight | NIST SP 800-53 Rev 5 | Keyring control IDs |
|---|---|---|---|---|---|
| Strong authentication & step-up | ISM-0974, ISM-1173, ISM-1682, ISM-1872, ISM-0428 | Shared (Keyring OIDC, session lock & optional step-up; agency Entra ID MFA & policies) | Multi-factor authentication | IA-2(1), IA-2(6), AC-12 | C3, C4, C10 |
| Least privilege & JIT access | ISM-1507, ISM-2048 | Shared (Keyring OBO & share bounds; agency Entra RBAC, PIM & dedicated accounts) | Restrict administrative privileges | AC-6(1), AC-6(2), AC-6(5) | C1, C2, C26, C27 |
| Cryptographic inventory & key lifecycle | ISM-2083, ISM-0507, ISM-1091 | Shared (Keyring inventory & Key Vault key UI; agency TLS, disk encryption & PQ/CC assessment) | N/A | SC-12, SC-13, SC-28 | C1, C9, C17, C22 |
| Event logging, correlation & SIEM | ISM-0585, ISM-0988, ISM-1405, ISM-1815, ISM-1983, ISM-1985, ISM-1988, ISM-2051, ISM-2052 | Shared (Keyring events & optional sink; agency workspace, stdout collection & SIEM) | N/A | AU-2, AU-3, AU-6, AU-9, AU-12 | C11, C12, C13 |
| Input validation & web hardening | ISM-1238, ISM-1240, ISM-1241, ISM-1424, ISM-2063, ISM-2065 | Shared (Keyring headers, escaping & input checks; agency HTTPS ingress & WAF) | N/A | SI-10, SC-8, SC-23 | C5, C6, C7, C17, C18 |
| Supply chain, patching & container hardening | ISM-1143, ISM-1730, ISM-2056, ISM-2154, ISM-0402 | Shared (Keyring SBOMs, provenance, pinned deps & upgrade SOP; agency patch schedule & live DAST) | Patch applications | SR-3, SR-4, SR-11, SI-2, CM-7 | C19, C20 |
| Credential hygiene & environment isolation | ISM-2078, ISM-2079, ISM-2141, ISM-2142, ISM-2143 | Shared (Keyring generator, optional policy & multi-env guard; agency Entra & vault controls) | Restrict administrative privileges | IA-5(1), CM-2, CM-3 | C16, C23, C28 |

# SOC logging, telemetry and detection readiness

Keyring gives Security Operations Centres (SOCs) four correlated, zero-secret telemetry streams converging in Azure Monitor Log Analytics and Microsoft Sentinel:

1. **Keyring audit events (`KeyringAudit_CL`)** via the write-only Azure Monitor Logs Ingestion DCR: captures browser `ClientIp`, `UserAgent`, `SessionRef`, `Reason`, `Ticket`, pre-Azure refusals (`csrf`, `step_up_required`, `password_policy`, `reveal_limited`, and `invalid_request` for a duplicate value), `secret.multi_env_set` and per-vault `secret.create`/`secret.set` outcomes.
2. **Azure Key Vault diagnostic audit logs (`AZKVAuditLogs` / `AzureDiagnostics`)**: provides the ground-truth data-plane log across Keyring, Azure Portal, CLI and workload identities.
3. **Microsoft Entra ID sign-in, Conditional Access and PIM logs (`SigninLogs`, `AuditLogs`)**: verifies MFA/step-up (`acrs`), device compliance and JIT role approval.
4. **Keyring runtime health and HTTP signals** (`KEYRING_LOG_FORMAT=json` stdout, `/healthz/audit`, `/healthz/notify`): detects audit sink outages and refusal bursts.

::: wide
![SOC logging, correlation and Sentinel telemetry pipeline.](../diagrams/drawio/export/07-soc-logging-telemetry.png)
:::

SOC analysts join these streams via two keys, the first once it is confirmed that your vault records Keyring's request ID (`docs/sentinel.md`): `KvRequestId == AZKVAuditLogs.CorrelationId` and `ActorObjectId == SigninLogs.UserId`. `SessionRef` (an HMAC-SHA256 session handle that never exposes cookies) groups one session's events in Keyring's own table. Enable `KEYRING_AUDIT_REQUIRED=true` in production so reveals, copies, shares, revokes, private key downloads, reveal-limit loosening and permanent deletes fail closed while the startup audit probe is unconfirmed or failing (including 400/404), or if an established audit sink degrades for more than 60 seconds, and deploy `infra/sentinel/main.bicep` for the ASIM Audit Event parser (`vimAuditEventKeyring`), eight scheduled analytic rules (all created off, and two of them only with `keyringOutboundIps` set), six hunting queries and the Keyring Audit workbook. See `docs/sentinel.md` and Section 10 of the Design Document for full KQL playbooks, MITRE ATT&CK mappings and triage runbooks.

# Verification boundaries

::: unconfirmed
**Confirmed on a real tenant** (the record of runs is in `docs/real-vault-checklist.md` and `docs/verification-evidence.md`):

- Key Vault REST calls for secrets, certificates and keys (11 to 22 November 2026), and Keyring's Defender query against real Resource Graph (23 November 2026)
- browser sign-in and Keyring use (17 November 2026) and the demand for MFA when Conditional Access wants it for Azure Resource Manager (19 November 2026)
- email from an Azure-managed domain (expiry, watched reads, deletes, bulk changes, access requests and shares) and Event Grid expiry webhook validation and delivery (18 November 2026)
- Container Apps deployment with federated managed identity, `allowedIpRanges` enforcement, `KeyringAudit_CL` audit sink ingestion and per-vault Keyring activity query, and Azure VM IMDS/systemd hosting (manual install on stock Azure Linux 3.0; 29 December 2026).

**Tested against mock services only:** PIM activation and approval, Conditional Access step-up, the Sentinel rules on a real workspace, audit sink degraded failover, private vaults, Packer Compute Gallery image capture, sharing through PIM, comparing and writing across environments, a custom email domain, and the health and role-use emails. The rows for them in the checklist are still open.

**Not performed:** a human screen-reader pass (`docs/assurance/accessibility.md`).
:::
