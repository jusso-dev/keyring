# Recover one Keyring server

Use this rehearsal to measure a specific build before accepting it. [Recorded results](../verification-evidence.md#single-server-recovery) cover disposable Linux guests and synthetic services. No client accounts, live vaults or mailboxes are involved.

## Stage the exercise

The build operator needs a clean checkout with both commits, Bash, Git, tar, Python 3.11+, OpenSSL, `shasum`, Docker on the **local** `colima` context and the local heavy-check wrapper with `timeout`. Use a disposable test account on Apple silicon with Colima, its cached Linux guest image and SSH. Keep all other workloads outside the new guests. Never supply a tenant configuration or real data. The two Git commits are test baselines, not published images.

```sh
umask 077
LAB=$(mktemp -d)
PREVIOUS=229ce0b03238e987511a91e49fab86fb8d30db34
CURRENT=7dcc3e854c047c943ac251be1fb4dc28755e061d
docker --context colima info --format '{{.Name}} {{.Architecture}}'
```

Expect `colima aarch64`. Stop if the context or architecture differs. From the repository root run

```sh
~/.local/bin/heavy-check -- timeout 120m bash tools/recovery/stage.sh "$LAB/media" "$PREVIOUS" "$CURRENT"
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
~/.local/bin/heavy-check -- timeout 120m python3 -B -u drill.py run
```

Require exit zero and `PASS recovery rehearsal`. A timeout, unexpected HTTP status, unchecked write, duplicate version, wrong session limit, missing receipt or surviving session fails the run. Record the elapsed seconds and the two generated `kr-` profile names. Each profile must have a matching `Removed` line.

The runner keeps fake Entra, managed identity, vault, audit and mail services in memory outside the guests. Only loopback ports cross SSH tunnels. The sign-in uses the real callback and a short-lived test signing key. A synthetic client supplies the authorisation response. There is no interactive Microsoft sign-in.

| Checkpoint | Expected answer |
| --- | --- |
| Install | Empty Docker store, exact image revision, `/healthz` returns `ok`, new session cookie, seeded vault name visible, one new secret version, matching successful `secret.import` row at the audit receiver. |
| Bulk save | Stop Keyring with one PUT stored and another held before commit. Old cookie redirects to sign-in. Only the missing row is retried. Exactly one version per name. |
| Queued audit | Kill after a write with a nonempty queue and an unconfirmed preview. After sign-in, submitting the previous preview ID with fresh form protection gives HTTP 410. No preview value was written. |
| Mail | Delete a synthetic item. Wait for mail submission, then kill before the service responds. One request reached the receiver. Delivery remains unknown. |
| Full disk | A dedicated 16 MiB ext4 filesystem rejects a local log copy with `ENOSPC`. The write succeeds and health stays green. Kill Keyring. This does not fill the host root or Docker storage. |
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

1. Fence the failed instance and pause ingress, imports, scheduled pushes and automatic replacement. Record the last known good UTC time, image digest, settings revision, audit instance ID and acknowledged writes. Preserve off-host logs before removing anything. A green liveness probe alone cannot prove that logging, sign-in or writes work.
2. Restore the paired image, templates, settings and identity references from [protected backups](../admin/admin-sops.md#17-back-up-and-restore-keyring-and-user-vaults). Retrieve credentials from the approved secret store. Restore DNS, certificates, private routes, delegated permissions, managed identity grants, ingestion rules and mail configuration. Remove all lab overrides. Keep only one writer. Check external schema compatibility before returning to an old build.
3. Follow the [deployment checks](../deploy.md#6-check-it). Sign in again. Check a known item in an approved test vault, make one uniquely named controlled change, and match its version and successful audit row. Confirm the correct actor, target, UTC window and new instance. Check the counters below. Verify ingestion and mail independently. Resume traffic only when the owner accepts those results.
4. For a planned change, wait for imports, uploads, writes, notices and audit delivery to finish. Use graceful shutdown. Preserve the old pair through acceptance. If interrupted, fence both revisions, check which one served requests and reconcile writes before starting the last accepted pair. Rolling back an image does not undo vault changes. See [upgrade and rollback](../admin/admin-sops.md#12-upgrade-and-roll-back-keyring).

Set `BASE` to the approved HTTPS origin without a trailing slash. From the authorised monitoring network run

```sh
curl -fsS "$BASE/healthz"
curl -fsS "$BASE/healthz/audit"
curl -fsS "$BASE/healthz/notify"
```

Expect `ok` from the first check. For each enabled service expect `status=ok`, a queue that drains and no new losses. Accept `status=off` only if deliberately disabled. Preserve the counters before restarting. Stop on errors, rising failure counts or unexpected status. A successful probe can precede detection of an outage.

### Reconcile before retrying

Keep a protected list of vaults, normalised names and version IDs **before** each batch. After an interruption, use the authorised vault operator's session. For each secret set `VAULT` and `NAME` to the approved vault and item. Run the same metadata check before and after the change.

```sh
az keyvault secret list-versions --vault-name "$VAULT" --name "$NAME" \
  --query '[].{version:id,created:attributes.created,enabled:attributes.enabled}' -o json
```

Expect a successful [list of version IDs](https://learn.microsoft.com/en-us/cli/azure/keyvault/secret#az-keyvault-secret-list-versions). Compare against the saved IDs, the caller and operation in Key Vault diagnostic logs, and the matching Keyring audit event where available. Check deleted items and pending certificate operations separately. A missing response, late log, access denial, competing writer or unknown baseline leaves the result unresolved. Never infer failure from a missing Keyring event. Hold ambiguous rows for the vault owner. Retry only rows confirmed unwritten, using a fresh preview and the original approved source. A repeated PUT can create another version.

All process sessions, cached tokens, pending file previews, in-memory write claims and queued work disappear on process loss. Browser drafts or downloads can remain. If shared storage is configured, an ordinary claim can last five minutes and a pending certificate claim up to an hour. Check the underlying operation before retrying. Do not break claims to speed recovery.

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
| Platform and data owners | Images, disks, snapshots, configuration vault, backups, staging media, CI artifacts, CSVs, downloaded keys or certificates and user copies | Verify deletion or register a retention deadline and custodian for every copy. Check soft-deleted resources and purge protection. Rotate exposed material where copies cannot be recalled. |
