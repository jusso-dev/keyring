# Audit

This walkthrough shows how to find out who read or changed what: a vault's events from Key Vault's own log, one item's history with **Who used it**, the **Used by in the last 30 days** panel, the fixed reports across every vault, Keyring's own activity, CSV export, and how to read an audit row and check it against Key Vault's log.

## Who this is for

| To do this | Azure role | Where |
| --- | --- | --- |
| See where a vault sends its logs | Reader | The vault or its resource group |
| Read audit events, **Who used it** and **Used by** | Log Analytics Reader | The workspace the vault's diagnostic setting uses |
| See **Keyring activity** | Log Analytics Reader | The workspace that holds Keyring's own audit table |

## Before you start

- The vault must send its audit logs to a Log Analytics workspace. **Vaults** and **Vault health** show whether it does.
- Events take a few minutes to arrive in Log Analytics.

## Steps

### Read one vault's events

1. Choose the vault and select **Audit**.

   "Who read or changed what in this vault, from its diagnostic logs." It shows up to 500 of the most recent events, and times are in UTC.

   ![A vault's audit page.](../images/screenshots/audit.png)

2. Narrow it with **When** (**Last hour**, **Last 24 hours**, **Last 7 days** or **Last 31 days**), **Item** and **Action**. Open **Filter** for **Up to** and **Person**, then press Enter or select **Apply**. **Person** takes part of a sign-in name or email, an app ID, or at least the first 8 characters of an object ID, such as one from the **Access** page.

   If you close **Filter** with part of a date entered, **Check date** appears on the button. Open **Filter** and complete or clear **Up to** before applying. With JavaScript on, **Apply** reopens the panel for you.

   **Up to** is the last day to show. For October, pick **Last 31 days** and up to 31 October: that is as long as any month, so for a shorter one the first day or so is of the month before. How far back there is anything to show is up to the workspace, which keeps its log for a set time.

   The time range includes its first instant and ends just before the next day in UTC when you select a past date. **Older events** usually repeats the last second on a full page. If 500 events fall in one second, the page and CSV warn that there could be more. **Older events** then moves past that second. Narrow the filters or check that second in Log Analytics. **Newest events** returns to the first page.

   If a log is marked partial, an empty page means Keyring found no matches in the results it received. Check the workspace before concluding there were no events.

3. Select **Download CSV** above the filters for the events shown. Its last line says which vault, time and filters it is of.

### See who used one item

4. On a secret, certificate or key, select **Who used it**.

   The audit page opens filtered to that item for the last 31 days, headed **Who used** and the name.

5. Read **Used by in the last 30 days** on the item's page, and before you set a new value, roll back, disable, rotate or delete.

   It lists the people, apps and managed identities that read or used the item, with their object ID, when they last did, how many times and from where. "Anything listed may break if the" item "changes, is disabled or is deleted." It's advice: whatever it says, the form below it works. An empty list never means the change is safe: the panel says what it looked at and what the log can't show.

### Investigate a failed application

1. Confirm the vault, secret name and incident time in UTC. In **Who used it**, look for an allowed **Set secret value** near that time. Check changes to details, disablement and expiry too. Record the actor or app ID and time. A refused change does not establish that a version was written.
2. Match the event to **Versions** using the creation time and, when available, the full version in **Keyring activity**. Check the reason and ticket. Do not guess between writes close together. Changes made outside Keyring may appear only in Key Vault's log.
3. Compare **Used by in the last 30 days** with the application's configured identity and secret reference. Confirm the app or object ID with its owner. Cached reads, delayed logs and incomplete coverage can hide consumers. An app requesting a specific version will keep requesting it.
4. With Key Vault Secrets Officer, use [Roll back to this](02-secrets.md#roll-back-to-an-older-version) on the last known working enabled version. Check the target vault, expiry, enabled state and any stricter reveal limit before confirming. No reveal is needed. Confirm the new **Current** version and check application health after it refreshes. If it still fails, check the version reference, cache and whether the downstream service still accepts the old credential.

### Run a report across every vault

6. Select **Audit** with no vault chosen, or **Reports across every vault** on a vault's audit page.

7. Pick a report:

   | Report | What it lists |
   | --- | --- |
   | **Secret values read** | Every allowed read of a secret's value |
   | **Private keys downloaded** | Reads of a certificate's backing secret, which holds its private key. A read counts only when somebody also read or changed a certificate of that name in the same vault and time. Keyring's own download always does. Another tool's may not, so look in **Secret values read** as well |
   | **Deletes, purges and recoveries** | Every delete, permanent delete and recovery, allowed or refused |
   | **Refused requests** | Requests Key Vault refused, counted by person and vault |
   | **Activity by one person** | Everything one person did. Fill in **Person** |

8. Pick **When**, and **Up to** for a time that has gone by, and select **Run report**. Select **Download CSV** beside the report heading to save it.

   A report reads every vault you can see, up to the first 100 by name (naming how many vaults were not covered when you can see more than 100), and shows up to 500 rows. It can take up to a minute. Vaults and workspaces you can't read are listed, not hidden. So is a vault with no event of any kind in that time: nobody used it, or its logs aren't arriving. Check its diagnostic setting before you take an empty report as proof. A vault whose first event is more than a day into that time is named with the day: before it, either nobody used the vault or its log isn't there. A vault's own audit page and **Keyring activity** say the same of their logs, and each CSV has it as a `FIRST EVENT` line. If the setting was changed in that time, look on the vault's own audit page, which reads the earlier log too for 7 or 31 days. For a 90-day review when someone leaves the company, see [15 For auditors](15-auditors.md).

   Check the number of complete, partial and unread vaults and workspaces next to the results. A partial answer can include events or callers. A blank list in an incomplete report cannot rule out activity. In the CSV, keep `PARTIAL`, `NOT READ` and `CUT OFF` rows with the data. Only count the event rows. A refused request with an unknown count still needs investigation.

### Read Keyring's own activity

9. On a vault's audit page, select **Keyring activity** (available with a configured workspace and full audit records).

   "What people did in this vault through Keyring, and what Keyring refused." The **Result** column says **Done**, **Denied by Azure**, **Refused by Keyring**, **Failed**, **Unknown** when Azure gave no clear answer, so it may have been done, or **Needs approval** when PIM is waiting for someone; **Why** starts with the reason code, if there is one, then the reason a person gave (select a long one to read it all) and **Ticket** the ticket. **What** names the action, such as "Share secret", whatever the result. Events that read, change or write a specific item version show that version under the item name and in the **Version** column of **Download CSV** (see [15 For auditors](15-auditors.md) for the exact list of actions that record a version). **Download CSV** also gives the reason code, the reason and the ticket a column each.

   For an import, filter **Action** to **Import secrets** and check who ran it and when. **Review versions** opens the exact version on a successful item event when it has a valid ID. You need permission to list that secret’s versions. A missing event may still be arriving, fall outside the selected range or predate audit ingestion. See [recover from a wrong import](07-bulk-and-import.md#recover-from-a-partial-or-wrong-import).

### Read an audit row and check it against Key Vault's log

10. On **Key Vault's log**, read a row: **When** (UTC), **Who** (sign-in name, or an app's ID), **What** (Key Vault's operation in plain words, such as "Viewed secret value"; **Download CSV** gives the exact operation name, such as `SecretGet`), **Result** (**Allowed**, **Accepted**, **Refused**, **Failed** or **Unknown**, with Azure's status beside any but **Allowed**), **Item** and **From** (the caller's IP address).

11. To check a Keyring action against Key Vault, find the action's Keyring event in Keyring's own log or in the `KeyringAudit_CL` table, and note its `kv_request_id` (`KvRequestId` in the table). **Keyring activity** doesn't show it. Key Vault records the same ID as the `CorrelationId` of its own row. Whoever runs Keyring can run the join query in `docs/deploy.md` (Example queries).

    Not yet confirmed on a real tenant: that the ID lands in `CorrelationId` on both log tables. See the "Request ID joins to Key Vault's log" rows in [real-vault-checklist.md](../real-vault-checklist.md).

## What Keyring checks

| Check | What you see |
| --- | --- |
| The vault sends no audit logs to Log Analytics | "This vault isn't sending its audit logs anywhere Keyring can read." with what to ask for: a diagnostic setting for the "audit" category |
| You can't see the vault's diagnostic settings | "You can't see where this vault sends its logs." Ask for Reader on the vault |
| You can't read the workspace | "This vault's logs go to a Log Analytics workspace you can't read." Ask for Log Analytics Reader on it |
| You can't read Keyring's own table | "Keyring's own audit events go to a Log Analytics workspace you can't read." |
| Log Analytics consent is missing | **Your organisation needs to approve Keyring** on the audit page only |
| More than 500 events | "Showing the 500 most recent events", with **Older events** for the ones before. A report counted by person has no older ones to go to: pick a shorter time |
| The vault's log is in a table on the Basic or Auxiliary plan | "This vault's logs are in a table that Keyring can't query." On the Analytics plan it can |

## What is recorded

Downloading an audit CSV writes `export.csv` with the route pattern and outcome. Keyring omits the query string and file contents. All five reports across vaults use `/audit.csv`, so the event alone cannot tell you which report someone downloaded.

An ordinary page view writes no event unless the request is refused or denied.

## Troubleshooting

| Problem | What to do |
| --- | --- |
| A reveal you just did isn't shown | Key Vault's events take a few minutes to arrive. Try again shortly |
| A certificate create shows **Accepted** | Key Vault answered 202 Accepted. That is a success |
| **Keyring activity** is missing | Check **Status**. Reduced audit records omit vault names, so Keyring cannot filter them by vault. The view also needs `KEYRING_AUDIT_WORKSPACE_ID` |

## Related walkthroughs

- [14 Access review report](14-access-review.md)
- [15 For auditors](15-auditors.md)
