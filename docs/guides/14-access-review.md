# Access review report

This walkthrough is for people who review who can reach a vault, for example in a quarterly access review. It shows the **Access review** page and its CSV, and how to use them with the vault's owners.

## Who this is for

| To do this | Azure role | Where |
| --- | --- | --- |
| Open the access review, and see role assignments and access policies | Reader | Each vault in the review |
| See the items in it | Key Vault Reader, or the matching User role | Each vault in the review |
| See who used each item | Log Analytics Reader | The workspace each vault logs to |

The report reads as you. With fewer roles it still opens, and says what it couldn't read.

## Before you start

- List the vaults in the review.
- Have each vault's owners from its `keyring-owners` tag (shown on **Vaults**), or ask whoever owns the vault.

## Steps

1. Open the first vault and select **Access**, then **Access review**. Its address is `/v/<vault>/access/review`.

   The page lists every secret, certificate and key in the vault. Secrets and keys that belong to a certificate are listed as the certificate. Only names, properties, role assignments and the audit log are read, never values.

2. Read the notices at the top first. Anything Keyring couldn't read (no diagnostic setting on the vault, a workspace you can't read, role assignments you can't read, no events yet, a partial or slow answer) is said once there, and every cell it affects says "Not known". "Not known" isn't the same as none.

3. Read **Used by in the last 90 days**: the people, apps and managed identities that read a secret's value, read a certificate's private key or used a key, from Key Vault's audit log, up to 20 for each item. "None found" means none in the logs Keyring read for this period, not that nothing uses it. If the vault's log doesn't go back 90 days, a notice says which day it starts, and cells say "None found since" that day.

4. Read **Who has access to the whole vault**. It includes roles given on the resource group or subscription, with **Eligible** for PIM assignments. Everything listed reaches every item, except a role marked with the kinds it is for, such as "(keys only)". An assignment whose type is **Unknown (check in Entra ID)** is one where Azure reports `principalType: Unknown` — it may be a deleted account, a newly created or invited account still replicating in Entra ID, or a directory lookup failure, so verify the object ID in Entra ID before removing access.

5. Work down **Items**. Each row has **Name** (with the description under it), **Type**, **Expires**, **Owner**, **Value changed**, **Used by (90 days)**, **Access on this item** and **Rotation**. "As the vault" means nobody has a role, active or eligible, on that item alone. "As the vault. Eligible roles weren't read" means that somebody may be eligible for a role on the item: its own page has them. Disabled items are marked **Disabled**. The page shows 100 items at a time, with **Next** and **Previous** below the table.

6. Select **Download CSV** to keep a copy with the review record. It includes all listed items, whichever page you are on. The file is named `keyring-access-review-<vault>-<date>.csv`, and has the vault, the notify list, days since the value changed, and a **Who has access** column for each row, up to 50 entries (past that it says how many more, and the vault's **Access** CSV has them all). When a vault has no listed items (an empty vault, or a Reader-only auditor without Key Vault Reader) or has a vault-wide role limited to an item kind not present, those vault-wide assignments and access policies appear in `VAULT ACCESS` rows so no vault-wide principal disappears from the CSV. If Keyring could not read eligible assignments, each **Who has access** cell flags that gap alongside any roles found. Check the coverage rows at the end. `NOT READ` marks an unavailable source, `PARTIAL` an incomplete answer, and `CUT OFF` a limit. `NO EVENTS` means a log had no events to establish coverage. `FIRST EVENT` gives a late start. A missing use count is unknown even if a caller is identified. When Keyring found the vault's Log Analytics workspace, the last row, `LOOKED AT`, says which logs "Used by" comes from and what they can't show. Or print the page, to paper or a PDF: every column and name on the page you are on is printed whole.

   ![An access review that could list secrets and certificates but could not list keys.](../images/guides/14-incomplete.png)

   For a meeting, check **Page generated** under the title. It records the UTC time Keyring made this page. The latest logged read can be much earlier. Keep the page number and coverage warnings with the copy.

   Reload an old tab before printing. Keyring can reuse a vault's item list for up to 60 seconds. If someone changed an item outside Keyring, wait a minute after the change before reloading.

   ![Access review showing the page time and log coverage.](../images/guides/14-access-review.png)

7. Ask the vault's owners to confirm each assignment and each item, and have whoever looks after Azure roles remove what isn't needed. Keyring doesn't change role assignments.

8. For anyone whose access you question, run **Activity by one person** (on the vault's **Audit** page, select **Reports across every vault**) to see what they actually did, in every vault you can see.

9. Repeat for each vault.

Not yet confirmed on a real tenant: the 90-day query on a busy vault, certificates and keys in "Used by", item-scoped roles, and the CSV in a spreadsheet. See the "Access review:" rows in the "Access" section of [real-vault-checklist.md](../real-vault-checklist.md).

## What Keyring checks

| Check | What you see |
| --- | --- |
| You can't read role assignments | A notice with "What to ask for:" and the role, and "Not known" in the access cells, not an empty table |
| The audit log could not be read completely | If a workspace refused access and the others show no events, ask for Log Analytics Reader on the workspace that refused access. The page and CSV notes name the role. For other failures or partial answers, retry the review. A partial response with no rows cannot tell you whether events arrived. The page and CSV keep any callers Keyring found, mark unknown usage and exclude incomplete responses from the count of workspaces with no events |
| The vault sends no audit logs, or you can't read the workspace | A notice, with "What to ask for:" where a role would help. Every "Used by" cell says "Not known" |
| The vault's first event in the 90 days is more than a day into them | A notice with that day, and "None found since" it in the cells with no callers. The log may start there, or nothing used the vault before |
| Some items couldn't be listed | "Some of this vault's secrets, certificates or keys couldn't be listed". Those aren't in the report |
| An item has more than 20 callers | "More not listed. Open the item to see its callers." |
| A role is on a single item that has no row | A notice with how many: the item couldn't be listed, or was deleted. The vault's **Access** CSV has them |
| The vault uses access policies | Each policy by object ID, with what it allows, and those that read secret values marked |

## What is recorded

Normal page views write no audit event unless the request is refused or denied. Downloading the review CSV writes `export.csv`. Key Vault and Log Analytics may log the reads made as you.

## Troubleshooting

| Problem | What to do |
| --- | --- |
| Every "Used by" cell says "Not known" | Read the notice at the top. Usually the vault doesn't send its logs to Log Analytics, or you need Log Analytics Reader on the workspace |
| Object IDs, not names | Keyring doesn't look up names. Each ID links to the Azure portal |
| Group members aren't listed | Open the group in the Azure portal to see them |
| The page is slow on a busy vault | "Used by" is one Log Analytics query per workspace for 90 days, or two when the log changed tables. Wait: the CSV takes as long |

## Related walkthroughs

- [10 Access](10-access.md)
- [11 Audit](11-audit.md)
- [15 For auditors](15-auditors.md)
