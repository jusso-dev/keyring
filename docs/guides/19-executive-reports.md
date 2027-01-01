# Executive reports

This walkthrough makes one report on every vault you can see: how each is set up, what expires and when, open Defender alerts, and what to do first. It's for handing to a client, a manager or a board, so it can carry their name and yours instead of Keyring's.

## Who this is for

| To do this | Azure role | Where |
| --- | --- | --- |
| Have a vault and its settings in the report | Reader | The vault, its resource group or subscription |
| Have its secrets, certificates and keys counted | Key Vault Reader, or the matching User roles | The vault |
| Have Defender's plan and alerts in it | Security Reader (or Reader) | The subscription |

The report reads as you. With fewer roles it is still made, and says what it couldn't read.

## Before you start

- Give each vault an `env` tag, such as `env=prod`. A missing protection counts for more in a production vault, and a vault with no environment is weighed as non-production.
- Give each vault a `keyring-owners` tag with its owners' addresses. "Named owners" is one of the things checked.

## Steps

1. Select **Executive reports** in the left menu, under **Governance**.

   The settings are on the left and the report itself on the right, made from what is in Azure now. Only settings, counts and dates are read, never values.

   ![The settings beside the report.](../images/screenshots/executive-reports.png)

2. Fill in **Title**, **Client or organisation** and **Prepared by**. All three can stay empty. **Period** is only words on the cover: left blank it is this month, and what is counted is always how things are now.

3. Choose the **Vaults**: "All vaults you can see", "Production vaults" or "Non-production vaults". A vault with no environment label isn't in a report of production vaults, and the report says how many that is.

4. Choose a **Colour**, and tick what to **Include**: **Charts**, **What to do first**, **Each vault and its gaps** and **Environments**. The figures at the top are always there. Tick **Leave Keyring's name off** to have only the names you gave.

5. Select **Update preview** and read the report before you send it. Look first for a notice at the top, and for "Not read", "at least" or a number with "≥" in front: something couldn't be read, so the true number may be higher.

6. Select **Download HTML report**. It's one file that opens in any browser and needs no connection. Print it from there for paper or a PDF. The downloads use what is in the settings now, with or without **Update preview**.

7. For figures to work with, select **Download CSV** (a summary, each control, and a row for each vault) or **Download JSON** (the same and more, for a dashboard).

8. To make the same report next month, select **Update preview** and bookmark **Address of this report**. Every setting of the report shown is in it, and nothing is kept in Keyring. A blank period becomes the month you open it in. Whoever opens the address gets the report from the vaults they can see, not yours.

## Reading the report

- **Security posture** is the average of nine controls: Azure RBAC, soft delete, purge protection, closed to the public internet, a private endpoint, named owners, Defender for Key Vault, items with an expiry date that hasn't passed, and items changed lately enough. 80% or more is "Strong", 55% or more "Moderate", and less "Needs attention". It is Keyring's own measure, to compare one month with the next. It isn't a score against a standard.
- **Risk**, for each vault, adds up its gaps. An expired item, a high alert and a production vault with no purge protection or soft delete count for the most, and an old value for the least. An open network and Defender being off count for more on a production vault too. It is "Unknown" rather than "Low" when something about the vault couldn't be read.
- **What to do first** has the most pressing first, starting with open high and medium alerts, then expired items.

## What Keyring checks

| Check | What you see |
| --- | --- |
| All three lists answered and had no credentials | A plain 0. The vault is empty |
| One or two lists failed | “Vault read in part” names the missing lists. Successful lists still count. Even if they were empty, the vault total is ≥0 and the CSV says `PARTLY READ` |
| All three lists failed or the vault timed out | “None read” in the vault row. The CSV leaves credential counts blank and gives the reason under `NOT READ` |
| Defender's alerts couldn't be read for any vault | “Not read” and a blank CSV count. If some vaults answered, the count is a lower bound and the report says how many were missed |
| Defender reached its alert limit | The lower bound applies across all visible subscriptions. A filtered report leaves its own CSV count blank |
| A control couldn't be read | The score excludes that control. A high score with incomplete coverage says “Strong where read” |
| More than 100 vaults match **Vaults** | Only the first 100 by name are included. The report shows how many were left out. The CSV marks the summary `CUT OFF` and adds a `Vault` row whose detail starts with `CUT OFF` |

![Executive report with unread and partially read vaults shown beside the counts.](../images/guides/19-incomplete.png)

## Using the downloads

In the CSV, `>=` means “at least”. A blank count means the answer was unavailable. Read the `Detail` column alongside the figures. For example, if only the key list failed, the secret and certificate counts stay exact and the total may be higher.

For JSON schema version 1, check coverage before using a zero.

- `snapshot.items_status` and each vault's `items_status` use `empty`, `complete`, `partial`, `unread` or `capped`. Only `empty` and `complete` give exact totals. An unread count can still contain a numeric zero for compatibility.
- `read_vaults` counts vaults read in full. `skipped_vaults` combines `partial_vaults` and `unread_vaults`. Add `omitted_vaults` to `total_vaults` to get all matching vaults. Check this even when every included vault was unread.
- `snapshot.missing_lists` counts vaults missing each of `secrets`, `certificates` and `keys`, including those beyond the limit. Each vault row's `missing_lists` names its missing lists.
- Defender coverage is independent. Check `snapshot.defender.alerts_status`, `vaults_alerts_unread` and `omitted_vaults`, and each vault's `defender_status`. When `too_many` is true, use `global_open_at_least` only for the global lower bound. The severity counts are unavailable.

## What is recorded

Downloading a CSV writes `export.csv`. Page views and HTML and JSON downloads write no audit event unless the request is refused or denied. Key Vault may log the lists read as you.

The report names your vaults and says what is wrong with them. Send it as you would any other security report.

## Troubleshooting

| Problem | What to do |
| --- | --- |
| Every vault is "non-prod" or "not labelled" | Set the `env` tag on each vault in the Azure portal. See [17 Collaborate across environments](17-environments.md) |
| A vault is missing | You need Reader on it. In a report of production vaults, check that it has an `env` tag |
| Counts are lower than last month's | Check the coverage beside the counts. Compare the lists and vaults read in both reports |

## Related walkthroughs

- [08 Expiry dashboard, age view and expiry emails](08-expiry.md)
- [09 Vault health](09-vault-health.md)
- [18 Defender alerts](18-defender-alerts.md)
