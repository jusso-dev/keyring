# Recover one Keyring server

Use this rehearsal to measure a specific build before accepting it. [Recorded results](../verification-evidence.md#single-server-recovery) cover disposable Linux guests and synthetic services. No client accounts, live vaults or mailboxes are involved.

## Stage the exercise

The build operator needs a clean checkout with both commits, Bash, Git, tar, Python 3.11+, OpenSSL, `shasum`, Docker on the **local** `colima` context and `timeout` with minute suffix support. Use a disposable test account on Apple silicon with Colima, its cached Linux guest image and SSH. Keep all other workloads outside the new guests. Never supply a tenant configuration or real data. The two Git commits are test baselines, not published images.

```sh
umask 077
LAB=$(mktemp -d)
PREVIOUS=229ce0b03238e987511a91e49fab86fb8d30db34
CURRENT=7dcc3e854c047c943ac251be1fb4dc28755e061d
docker --context colima info --format '{{.Name}} {{.Architecture}}'
```

Expect `colima aarch64`. Stop if the context or architecture differs. From the repository root run

```sh
timeout 120m bash tools/recovery/stage.sh "$LAB/media" "$PREVIOUS" "$CURRENT"
```

Expect `Staged both test images and configurations`. Keep `media` private. Transfer the directory intact to the operator and give them this guide and the approved manifest through a separate trusted channel. The manifest detects copying errors. It cannot establish who built the files. For an actual delivery use the [release checks](verify-release.md). Never deploy the lab settings.

## Run with staged files only

Start in an empty working directory with the trusted `media` directory copied into it. Compare `SHA256SUMS` with the approved copy first. The operator needs no repository, Azure login or registry access. The runner uses this machine's cached VM base, local SSH and two new Docker contexts. Guest startup may require infrastructure access for Colima. Do not use the rehearsal as proof of an air-gapped installation.

```sh
cd media
shasum -a 256 -c SHA256SUMS
```

Expect eight `OK` results for two image archives, two image ID records, two configurations and two Python files. Stop on any mismatch, missing file or extra file. Run the trusted script from that directory.

```sh
timeout 120m python3 -B -u drill.py run
```

Require exit zero and `PASS recovery rehearsal`. A timeout, unexpected HTTP status, unchecked write, duplicate version, wrong session limit, missing receipt or surviving session fails the run. Record the elapsed seconds and the two generated `kr-` profile names. Each profile must have a matching `Removed` line.

The runner keeps fake Entra, managed identity, vault, audit and mail services in memory outside the guests. Only loopback ports cross SSH tunnels. The sign-in uses the real callback and a short-lived test signing key. A synthetic client supplies the authorisation response. There is no interactive Microsoft sign-in.

| Checkpoint | Expected answer |
| --- | --- |
| Install | Empty Docker store, exact image revision, `/healthz` returns `ok`, new session cookie, seeded vault name visible, one new secret version, matching successful `secret.import` row at the audit receiver. |
| Bulk save | Stop Keyring with one PUT stored and another held before commit. Old cookie redirects to sign-in. Only the missing row is retried. Exactly one version per name. |
| Queued audit | Kill after a write with a nonempty queue and an unconfirmed preview. After sign-in, submitting the previous preview ID with fresh form protection gives HTTP 410. No preview value was written. |
| Mail | Delete a synthetic item. Wait for mail submission, then kill before the service responds. One request reached the receiver. Delivery remains unknown. |
| Failed log copy | A shell copy of Docker logs to a separate, full 16 MiB ext4 filesystem fails with `ENOSPC`. Keyring never writes to that filesystem. This tests the copy step only. |
| Audit outage | Disconnect the ingestion endpoint. With optional audit delivery, a write succeeds and failed attempts increase. Force-stop the guest, then discard its disk. |
| Rebuild | New empty guest, same current image and saved configuration. Check every install milestone, the old cookie, retained vault versions and missing audit events. |
| Upgrade and rollback | Stop the sole writer. Run previous, current, then previous with the matching files. Verify 20, 15 and 20 minute idle limits respectively. Repeat the write and receipt test each time. |
| Interrupted upgrade | Kill the new process after health goes green, before accepting traffic. Reopen on the previous pair. Require all milestones again. |

To check cleanup, run

```sh
colima list --json
```

Both recorded names must be absent. If interrupted, match the printed name to the test profile first. For **only** that leftover profile, set `PROFILE` to its exact name and run `colima delete "$PROFILE" --data --force`. Check the list again. Keep only the timing and count report. Remove the private staging directory and any transferred copies under the site's disposal procedure.

## Recover a client installation

### 1. Protect the evidence before restart or deletion

Fence the affected instance. Pause public traffic, imports, scheduled pushes and automatic replacement. Keep an operator path open. Record the outage window in UTC, image digest or gallery version, settings revision, config vault ID, managed identity principal ID, audit instance and acknowledged writes. Keep off-host logs and capture the [health counters](#check-the-counters) now if the process still responds.

On a VM the system journal may hold the **only** copy of audit events. With journal read access, set `EVIDENCE` to a new, restricted directory on verified storage outside the VM. After draining and stopping the writer, save the available journal before deleting the VM.

```sh
set -e
umask 077
journalctl -u keyring.service --utc --no-pager > "${EVIDENCE:?}/keyring-journal.txt"
test -s "$EVIDENCE/keyring-journal.txt"
```

Require both commands to succeed. Open the saved copy from the evidence store, check its UTC coverage and confirm expected audit events are readable. Empty output, a permissions warning or gaps need investigation. If the VM cannot boot, preserve a snapshot or retain the OS disk independently **before** replacement. Verify it is recoverable. The VM template deletes the OS disk and network interface along with the VM. A disk snapshot cannot recover a volatile journal. Record any evidence gap and obtain an incident decision before destructive steps.

### 2. Choose the recovery path

- **Only the server is lost.** Verify that the resource group, config vault and user-assigned identity still exist. Compare the principal ID with the saved `identityPrincipalId` deployment output. If unchanged, keep the current federation, grants and vault secrets. Follow [VM replacement](../../infra/vm/README.md#changing-a-setting-or-the-image) with the original approved gallery version and parameters. Skip deletion if the VM is already gone. Check the new private address at the gateway. For App Service or Container Apps, [redeploy the affected service](../deploy.md#3-deploy) with the same approved image and parameters. Keep the existing config vault and identity. Use the saved parameter file, skip first-time secret setup and deploy the app with `configOnly=false` on Container Apps.
- **Resource group lost or moving regions.** Follow [SOP 17](../admin/admin-sops.md#17-back-up-and-restore-keyring-and-user-vaults) with the paired templates and protected backups. Check the replacement identity by principal ID before retiring any old trust. A reused identity name does not establish continuity.
- **Partial or uncertain loss.** Stop and inventory surviving resources and grants. Reconcile any changed IDs with the identity owner before proceeding. Never remove a live credential on the strength of a host failure.

Keep one writer. Check DNS, certificates, private routes, delegated permissions, identity grants, ingestion rules and mail settings. Remove all lab overrides.

### 3. Verify recovery before admitting traffic

Follow the [deployment checks](../deploy.md#6-check-it). Sign in again, read a known item in an approved test vault and make one uniquely named controlled change. Record its version and UTC window. Confirm the correct actor and target in the vault's own diagnostics. Match the successful Keyring event to its receiver row by stdout or journal `event_id` and Log Analytics `EventId`. Check action, outcome, time and the new `KeyringInstance` on the received row.

With `auditMinimise` enabled, both stdout and Log Analytics omit the actor's object ID and sign-in name, vault name, item name and version. Both retain the client IP and session reference when available. Treat these as sensitive metadata because they can link activity to a person or session. Restrict access to the logs and any copies.

Use the controlled operation, protected version record and vault diagnostics to identify the change. The event ID proves delivery of that event only. If the match remains uncertain, leave the check open. If the sink is deliberately off, verify the approved alternative log destination. Verify mail independently when enabled. Resume traffic only after the owner accepts the evidence.

For planned changes, drain imports, uploads, writes, notices and audit delivery. Use graceful shutdown and preserve the old image and settings through acceptance. If interrupted, fence both revisions, check which served requests and reconcile writes before restoring the last accepted image (keeping current network-restriction and audit-retention templates). Check external schema compatibility. When rebuilding a Terraform stack against an existing `KeyringAudit_CL` table, set `create_audit_table = false`, and before running `terraform destroy` on a retired stack detach the table with `terraform state rm 'module.audit_sink[0].azapi_resource.audit_table[0]'`. Rolling back an image does not undo vault changes. See [upgrade and rollback](../admin/admin-sops.md#12-upgrade-and-roll-back-keyring).

### Check the counters

Set `BASE` to the approved HTTPS origin without a trailing slash. From the authorised monitoring network, run these before restarting if possible and again after recovery. Save the output with the UTC time and instance.

```sh
curl -sS -w '\nHTTP %{http_code}\n' "$BASE/healthz"
curl -sS -w '\nHTTP %{http_code}\n' "$BASE/healthz/audit"
curl -sS -w '\nHTTP %{http_code}\n' "$BASE/healthz/notify"
```

Read the printed HTTP status even when curl exits zero. Expect `ok` and HTTP 200 from the first check. It tests liveness alone. For an enabled audit sink expect HTTP 200, `status=ok`, `sent > 0`, `last_confirmed` populated (not `unknown`), a queue that drains (`in_flight=0`), and no new losses. On cold start, Keyring flushes `settings.applied` immediately; if delivery fails before the first confirmation, `/healthz/audit` returns HTTP 503 (`status=degraded`) and `KEYRING_AUDIT_REQUIRED=true` fails closed immediately. HTTP 503 with `status=degraded` means the integration is degraded. Keep its counters, investigate and retest before resuming traffic. Accept HTTP 200 with `status=off` only if deliberately disabled. Stop on transport errors, missing results, rising failure counts or unexpected status. A successful probe can precede detection of a later outage.

### Reconcile before retrying

Keep a protected list of vaults, normalised names and version IDs **before** each batch. After an interruption, use the authorised vault operator's session. For each secret set `VAULT` and `NAME` to the approved vault and item. Run the same metadata check before and after the change.

```sh
az keyvault secret list-versions --vault-name "$VAULT" --name "$NAME" \
  --query '[].{version:id,created:attributes.created,enabled:attributes.enabled}' -o json
```

Expect a successful [list of version IDs](https://learn.microsoft.com/en-us/cli/azure/keyvault/secret#az-keyvault-secret-list-versions). Compare against the saved IDs, the caller and operation in Key Vault diagnostic logs, and the matching Keyring audit event where available. Check deleted items and pending certificate operations separately. A missing response, late log, access denial, competing writer or unknown baseline leaves the result unresolved. Never infer failure from a missing Keyring event. Hold ambiguous rows for the vault owner. Retry only rows confirmed unwritten, using a fresh preview and the original approved source. A repeated PUT can create another version.

All process sessions, cached tokens, pending file previews, in-memory write claims and queued work disappear on process loss. Deleting the VM disk also loses its local journal, including any audit records without an external copy. Browser drafts or downloads can remain. If shared storage is configured, an ordinary claim can last five minutes and a pending certificate claim up to an hour. Check the underlying operation before retrying. Do not break claims to speed recovery.

Compare stdout audit `event_id` with receiver `EventId`. Preserve gaps and duplicates as incident evidence. Counters restart with each process. A batch in flight can be absent from the queue count. Recover a full log destination, preserve surviving records, restore ingestion and test a new receipt. Check the mail provider's operation or delivery record and ask the recipient before resending an uncertain notice. A repeated submission can duplicate mail.

## Retire the service

Capture immutable resource and principal IDs, subscriptions, scopes, external owners and retention decisions before shutdown. Use [the removal procedure](../admin/admin-sops.md#13-remove-keyring) and keep this closeout register with the change. A missing permission leaves a row open.

| Owner | Outside the server | Closure evidence |
| --- | --- | --- |
| Vault and IAM owners | Direct and inherited grants, access policies, group membership, PIM schedules, user shares, outstanding certificate requests and storage claims | Reconcile saved assignment IDs at every scope, remove dedicated grants and confirm expiry or cancellation. Preserve unrelated user rights and vault data. |
| Identity administrator | App registration, service principal, federation, consents, managed identities and app credentials | Remove dedicated objects and trust links. Record directory checks by ID and denied fresh sign-in. Rotate any reused credential. |
| Network owner | DNS, custom domain, TLS certificates, routes, private endpoints, proxy and firewall rules | Remove dedicated entries, test internal and external resolution after TTL, confirm no route reaches the retired endpoint. |
| Monitoring and records owners | Event Grid subscriptions, retries, dead letters, alert rules, Sentinel, ingestion rules, log tables, exports and holds | Disable producers, reconcile the last event, remove dedicated rules and record retained locations, readers and disposal dates. |
| Mail owner | Sender grant, domains and DNS records, outstanding submissions, mailboxes and archives | Remove dedicated sender access, confirm no queued jobs remain and record retained messages and owners. |
| Platform and data owners | Images, disks, snapshots, configuration vault, backups, staging media, CI artefacts, CSVs, downloaded keys or certificates and user copies | Verify deletion or register a retention deadline and custodian for every copy. Check soft-deleted resources and purge protection. Rotate exposed material where copies cannot be recalled. |
