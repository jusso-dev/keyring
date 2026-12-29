# Verification evidence

Summary of what has been tested, on which commit, what passed, and what remains unproven before a release or first client deployment.

## Test baseline

| Item | Value |
| --- | --- |
| Date | 29-12-2026 |
| Application commit tested | Live Azure E2E on `5ea2c82`; local stand-in round 1 and hardening fixes on top |
| Toolchain | Rust `1.100.1`, Bicep, Terraform `1.11+`, Azure CLI, headless Chromium (`linux/amd64` container built in ACR) |

## Automated and stand-in verification

All suites below run against local stand-ins (`tests/support/`) and static checks with no cloud dependencies:

| Suite / check | Scope | Result |
| --- | --- | --- |
| `cargo fmt --check` & `cargo clippy --locked --all-targets -- -D warnings` | Formatting and lints across all targets | Pass |
| `cargo test --locked -- --test-threads=6` (2,064 tests) | Unit, integration, property, concurrency, fault-injection (slow/down Azure mid-request, 429 retry, 5xx rollback, write-lock conflicts between two editors), upgrade/restart behavior, access requests, bulk changes, reports, roles, OIDC/OBO, no-secrets-in-logs, audit truth, PKCS#12/PEM, password policy, sharing | Pass (0 failures) |
| Browser script tests (`tests/js/`) | 91 JS unit/DOM checks across reveal, copy, clipboard clear, filter, select-all, pins, tags, idle notice | Pass (91/91) |
| Reveal & clipboard oracle (`@tanstack/oracles`) | Mutation gap check across `static/app.js` | Pass (0 gaps across 447 mutants) |
| Bicep evaluation (`python3 tools/bicep/check.py`) | 88 deployment parameter combinations across App Service, Container Apps, and VM | Pass (88/88) |
| Terraform checks (`infra/terraform/`) | `terraform fmt -check`, `terraform validate`, `terraform test` across 4 modules and 3 stacks (including `config_only = true` preconditions and read-only Log Analytics SP lookup) | Pass |
| Sentinel packaging (`tools/sentinel/package.py --check && tools/sentinel/validate.py`) | Parser, hunting queries, workbook, and rules packaging and schema validation | Pass |
| Supply chain & secret scans | `cargo audit` (185 crates against 1,698 advisories), `cargo deny check` (advisories, bans, licenses, sources), example-secret grep across `docs/` and `infra/` | Pass (0 vulnerabilities, 0 live example secrets) |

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
  2. Pasting a secret value with leading/trailing spaces or a trailing line break saved silently with no feedback and no indicator on the reveal page; Keyring now keeps the exact bytes and flags leading/trailing whitespace on Create, Set a new value, Set across environments, and Reveal (omitted on `copy-only` secrets and normal PEM trailing newlines on SSH keys; `edge_whitespace_is_flagged_on_save_and_reveal_without_stripping`, `edge_whitespace_is_noted_on_set_across_environments_results`).
- **Held under live probing:**
  - Cross-site POSTs (evil `Origin`, prefix-trick `Origin`, `Origin: null`, missing `Origin`/`Referer`, `Sec-Fetch-Site: cross-site`, forged CSRF token, `GET` on mutating endpoints) all refused (`403`/`303`).
  - Open-redirect payloads (`//evil`, `/\evil`, `javascript:`, CRLF, `/%2f/`) refused; tampered `/auth/callback` state/error payloads refused (`400`) without XSS or log injection.
  - Session cookie replay after sign-out redirected (`303`) to `/auth/sign-in?reason=expired`; 3-tab browser sign-out cleared the edit tab to `/auth/signed-out` and wiped the revealed value from the reveal tab DOM.
  - Hostile `<script>` / `<img onerror>`, CSV formula (`=HYPERLINK`, `+cmd`, `@SUM`, semicolon-separated formulas), and fake JSON/ANSI log payloads in secret descriptions, tags, and executive report branding parameters were escaped/guarded across all HTML views, all CSV/JSON exports, and JSON logs.
  - Secret values never leaked into logs, validation-error pages, conflict pages, import previews, search results, or executive reports, and reveal/export/form-error responses carried `Cache-Control: no-store`.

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
