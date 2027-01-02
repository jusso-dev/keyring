# For auditors

This walkthrough is for security, risk and audit staff who need to know what Keyring records, where to read it, and how to check that what Keyring shows matches Azure's own records. You can do all of it with read-only roles.

## Who this is for

| To do this | Azure role | Where |
| --- | --- | --- |
| See vaults and their settings | Reader | The vaults, their resource groups or subscriptions |
| Read Key Vault's audit log | Log Analytics Reader | The workspaces the vaults send their logs to |
| Read Keyring's own audit table | Log Analytics Reader (or a table-level read role on `KeyringAudit_CL`) | The workspace that holds it |

You don't need a Key Vault data role. Keyring never shows you a value you couldn't read in Azure.

## Before you start

Know the three records that come up:

| Record | What it holds | Where |
| --- | --- | --- |
| Key Vault's audit log | Every call Key Vault receives, from Keyring or anything else | The vault's Log Analytics workspace (`AzureDiagnostics` or `AZKVAuditLogs`) |
| Keyring's own audit events | One per thing a person does through Keyring, including what Keyring refused before asking Key Vault, and the reason and ticket they gave | Keyring's log, and the `KeyringAudit_CL` table when set up |
| Azure role assignments and PIM | Who can reach what, and who turned a role on | Azure, read live by the **Access** and **My access** pages |

## Steps

### Check the vaults are set up to be audited

1. Select **Vault health** and look at **Audit logs** for each vault. If you see a warning, check the diagnostic settings and log destination before drawing conclusions about who read or changed an item.

2. Check **Soft delete** and **Purge protection**: with both on, nothing can be destroyed before the retention period ends.

### Read what happened

3. Run the reports across vaults on **Audit** (see [11 Audit](11-audit.md)): **Secret values read**, **Private keys downloaded**, **Deletes, purges and recoveries**, **Refused requests** and **Activity by one person**. Select **Download CSV** to keep each one.

   Check the vault and workspace totals on the page or in the CSV's final `PERIOD` row. Each vault and each workspace counts once. If one workspace answered and another failed for the same vault, that vault is partial. A complete query can still cover a short or quiet log.

   To check who read one secret last month, open the vault's **Audit** page, pick **Last 31 days**, set **Up to** to the last day of the month and fill in **Item**. Use **Action** to restrict the results to reads. Download the CSV and keep its status rows with the events.

   | CSV status | What to check |
   | --- | --- |
   | `NOT READ` | Keyring could not read the named source. Check permissions, diagnostic settings and any error shown. |
   | `PARTIAL` | Keep the confirmed rows. Missing results or unreadable counts mean the file cannot rule out other activity. Retry the query or check the source in Azure. |
   | `CUT OFF` | A limit was reached. For 500 events, select **Older events** and download again. The last second can repeat between files. If a single second fills the page, check that second in Log Analytics. For grouped reports, shorten the time range. |
   | `NO EVENTS` | The log had no events of any kind in that period. The vault may have been idle or its logs may have been delayed, lost or never sent. |
   | `FIRST EVENT` | The first event is more than a day into the period. Check retention and when logging started before drawing conclusions about earlier days. |

4. On a vault, open **Keyring activity** to see what Keyring refused before Key Vault was asked (such as a name that didn't match, purge turned off, a missing reason) and the reasons people gave. **Download CSV** keeps them.

   For who saw one value, such as one that leaked: filter by **Item**, and match the version under the name (the **Version** column of the CSV, `item_version` in logs and `ItemVersion` in `KeyringAudit_CL`) with the item's **Versions** tab. A reveal (`secret.reveal`), private key download (`certificate.download_private_key`) and copy read (`secret.copy.read`) record the version read; a rollback (`secret.rollback`) records the version restored from; a details edit, enable/disable or per-item bulk update (`*.update`, `*.enabled.set`, `*.bulk_update`) records the version changed; and a create, new value, per-item import, copy write, per-vault multi-environment set, certificate upload or key rotate (`secret.create`, `secret.set`, `secret.import`, `secret.copy.write`, `key.create`, `key.rotate`, `certificate.upload`) records the new version written. (For imports, bulk updates and multi-environment sets, the version is on each per-item or per-vault event, not the parent summary event; `certificate.create` has no version at request time because Key Vault issues certificates asynchronously.) A rollback or a copy puts the same value under a new version or in another item, so follow those too.

### When someone leaves (90-day review and proof)

Check **Access review** coverage before relying on an item total. A partial inventory lists the number of items found and names the missing lists, even if the readable lists were empty. `Items (not read)` means the total is unknown. Check the missing lists in Azure before signing off.

**Used by** can identify a caller even when its count is unknown. Counts from incomplete logs can be low. **Not known** means the evidence cannot answer the question. `None found` applies only to the available history. Check with application owners before changing an item.

1. Find every vault they could reach: open **Access** on each vault and select **Download CSV** (`/v/<vault>/access.csv`, which works with `Reader` alone and lists every vault-wide assignment, access policy and item-scoped share). If you also hold `Key Vault Reader`, open **Access review** and select **Download CSV** for the per-item breakdown (which includes `VAULT ACCESS` rows for any vault-wide role not covered by an item row). Look for their account directly, any security group they belonged to (Azure does not expand nested groups in Keyring, so check their group memberships in Entra ID too), and any active **Shares** granted to them. Revoke their shares in Keyring and remove their direct or group roles in Azure/Entra ID.
2. Pull 90 days of what they actually read: on **Audit** across vaults, pick **Activity by one person**, enter their sign-in name, email or object ID, and pick **Last 31 days**. Because each query spans up to 31 days, run it three times using **Up to** (today, 31 days ago, and 62 days ago) and **Download CSV** for each window (if any window hits 500 rows, use **Older events** and download those too). Check the overlap and any one-second warnings as above. If you can see more than 100 vaults, repeat on the vault's own **Audit** page for any vault past the first 100. For each vault they had access to, also check **Keyring activity** (filtered to their account or the affected items) to see exact **Version** IDs read.
3. Decide what to rotate and hand over ownership: rotate every secret value (`SecretGet` / `secret.reveal` / `secret.copy.read`) or certificate private key (`certificate.download_private_key`) they read (set a new value or upload a new version), prioritising items whose current version matches the version they read. Filter by their address on **Secrets**, **Certificates** and **Keys** and use **With selected** (**Set the owner** and **Set the notify list**) to hand over ownership to the new owner (saving the old-values CSV for the change record).
4. Prove it was done afterwards: after rotating the exposed items and revoking access, download the updated **Access** CSV (and **Access review** CSV where you hold `Key Vault Reader`) for each affected vault (showing the departing person's direct roles and shares are gone) and the **Keyring activity** CSV (and Key Vault's **Audit** CSV) covering the rotation window, which lists the new **Version** ID written by each `secret.set`, `certificate.upload`, or `key.rotate` alongside the `*.bulk_update` ownership handover and `share.revoke` events.

### Check Keyring against Azure

5. In Keyring's own log or the `KeyringAudit_CL` table, pick an event, such as a `secret.reveal`, and note its `kv_request_id`, vault, item and time.

6. Find Key Vault's own row for it: same vault, item and time, with `CorrelationId` equal to the `kv_request_id`. The caller in Key Vault's row is the person, not Keyring: Keyring calls Key Vault with the person's own token.

   Not yet confirmed on a real tenant: that the ID lands in `CorrelationId`. See the "Request ID joins to Key Vault's log" rows in [real-vault-checklist.md](../real-vault-checklist.md).

7. Look for Key Vault reads with no Keyring event of the same person, vault, item and time. Most came from somewhere else (the Azure CLI, the portal, an app): the row's client address tells them from Keyring's. Go by the time as well as the ID: a rollback reads the old value and then writes, and its event has the ID of the write. Whoever runs Keyring can turn on a Microsoft Sentinel rule for reads from Keyring's own addresses that have no event; it says nothing of reads from elsewhere.

### Know what Keyring's own controls are and aren't

8. Read Keyring's checks as controls on the Keyring path only: a reason before a value is shown, step-up sign-in, the password policy, an owner on every item, typed confirmation before a delete, no permanent delete unless turned on. Key Vault doesn't know about them, so someone with the same Azure role can avoid them with the Azure CLI or the portal. Azure roles and Conditional Access on Key Vault itself are the hard controls.

## What Keyring checks

Keyring writes an audit event for every reveal, private key download, create, change, delete, recover, purge, sign-in, failed sign-in, sign-out and session expiry, and for every refused action on a vault or its items. Events name the person by Entra object ID, tenant ID and sign-in name, from their verified sign-in. They never hold a secret value, a token or Azure's error message.

## What is recorded

Downloading audit CSVs writes `export.csv`. Ordinary page views write no audit event unless the request is refused or denied. Check **Status** before relying on a report. Reduced audit records cannot support per-person or per-vault comparisons. Key Vault's log doesn't show your Log Analytics queries. Those are only in the workspace's own query log.

## Troubleshooting

| Problem | What to do |
| --- | --- |
| A report says some workspaces couldn't be read | You need Log Analytics Reader on each. They are listed, not hidden |
| Keyring's events and Key Vault's rows don't line up in time | Both are UTC. Key Vault's events can take minutes to arrive |
| A reason looks odd | Reasons are free text a person typed, with line breaks turned into spaces. Treat them as statements, not evidence |

## How Keyring is protected

The [threat model](../threat-model.md) shows the trust boundaries, where each threat is stopped and what is left, with all 39 STRIDE threats. Keyring's deployment templates only allow private access or trusted IP ranges. A front end you build yourself can still open it to everyone (T39).

## Related walkthroughs

- [11 Audit](11-audit.md)
- [14 Access review report](14-access-review.md)
- [00 About these walkthroughs](00-about.md)
