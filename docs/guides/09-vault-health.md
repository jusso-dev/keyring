# Vault health

This walkthrough shows how to check how each vault you can see is set up: whether it keeps audit logs, who can reach it, whether deletes can be undone, whether it has named owners, how well its contents are looked after, what is about to expire or hasn't been changed in a while, and whether Microsoft Defender for Key Vault is watching it.

## Who this is for

| To do this | Azure role | Where |
| --- | --- | --- |
| The settings checks | Reader | The vault or its resource group |
| Secret expiry, certificate renewal, key rotation, expiring soon and old values checks | Key Vault Reader | The vault |
| The Defender for Key Vault check | Security Reader (or Reader) | The vault's subscription |

## Before you start

Nothing. Only settings, names and dates are read, never values.

## Steps

1. Select **Vault health**.

   Each vault you can see has one row, with a column for each check and, on a wide screen, **Named owners**. Each is Pass, Warn, or Unknown when Keyring couldn't read it, and Unknown never counts as a pass.

   ![Vault health.](../images/screenshots/vault-health.png)

   | Check | Passes when |
   | --- | --- |
   | **Audit logs** | A diagnostic setting sends the vault's audit logs somewhere |
   | **Azure RBAC** | The vault uses Azure RBAC, not access policies |
   | **Soft delete** | Deleted items can be recovered |
   | **Purge protection** | Nobody can permanently delete before the retention period ends |
   | **Network access** | Public network access is off, or limited to chosen networks |
   | **Private endpoint** | The vault has an approved private endpoint |
   | **Secret expiry** | Secrets have expiry dates |
   | **Certificate renewal** | Every enabled certificate is set to renew by itself |
   | **Key rotation** | Keys have a rotation policy that will rotate them. One that goes by the expiry date does nothing for a key with none |
   | **Owners** | The vault has a `keyring-owners` tag with at least one address |
   | **Expiring soon** | No enabled secret, certificate or key has expired or expires within 30 days (whoever runs Keyring can change the number of days) |
   | **Old values** | Every enabled secret, certificate and key has had a new value within the last year (whoever runs Keyring can change this too) |
   | **Defender for Key Vault** | Defender for Key Vault is on for the vault's subscription, and has no open alerts on the vault |

2. Pick one vault in **Vault** and select **Check** to run the certificate renewal and key rotation checks too, which need a call per item. Until then they have no column.

   Keyring checks up to 200 enabled certificates and 200 eligible keys per vault. When coverage is incomplete, the page and CSV show how many policies were checked, how many reads failed or timed out, and how many items fell past the limit. For example, with 203 keys and two failed reads, 198 were checked and three fell past the limit. A known problem still shows Warn. Without a known problem, an incomplete check shows Unknown. If every read failed in this example, the page would show `0 of 203 checked`.

3. Read **What to look at**. Under each check it says what is wrong and what to do, with a link to Microsoft's guide, and names the vaults it is about. What Keyring couldn't check comes last, with the reason. Select a vault's name to check it on its own.

4. Select **Download CSV** for a spreadsheet of the checks.

5. Fix a warning in the Azure portal or with the Azure CLI, or ask whoever owns the vault. For the **Owners** check, see [03 Tags, notes and owners](03-tags-notes-owners.md). Keyring doesn't change vault settings or vault tags. Vault settings, diagnostic settings and Defender checks are read live on every load; secret, certificate and key lists are reused for up to 1 minute (the page notes when item lists came from cache and how long ago they were read), so select **Refresh** to re-read them from Azure right away after making changes in the portal. Each signed-in person may run one live refresh at a time across all of their sessions and at most two within 10 seconds for the same view (all vaults or one vault; excess clicks return HTTP 429 saying how many seconds to wait and linking to the cached view so rapid retries cannot throttle Key Vault); if Key Vault throttles a vault anyway, every check that depends on it shows Unknown, never Pass.

## What Keyring checks

| Check | What you see |
| --- | --- |
| You can't see any vaults | "You can't see any vaults yet." You'll need at least Reader on a vault, its resource group or its subscription |
| You have Reader but no Key Vault role | The settings checks pass or warn; **Secret expiry**, **Expiring soon** and **Old values** show Unknown |
| Keyring can read some of a vault's lists but not all, for example its secrets but not its keys | **Expiring soon** and **Old values** count what could be read and say which list is missing. With nothing to warn about they show Unknown, not Pass |
| You don't have Security Reader or Reader on the subscription | **Defender for Key Vault** shows Unknown with the reason, never Pass |
| You can see more vaults than it reads at once | It shows the first ones by name and says so |

## What is recorded

Normal page loads write no event unless the request is refused or denied. Downloading the CSV writes `export.csv`. A live refresh refused by the per-user refresh cap writes `request.refused` with `reason_code` `rate_limited`.

## Troubleshooting

| Problem | What to do |
| --- | --- |
| **Audit logs** passes here, but **Vaults** says "On, not in Log Analytics" (and **Audit** can't read logs) | The vault sends its logs somewhere other than Log Analytics, such as storage or an event hub. That passes here, but Keyring's audit pages can't read it |
| A check says Unknown | Keyring couldn't read it as you. You may need Key Vault Reader on that vault, or, where it uses access policies, a policy that lets you list its secrets, certificates and keys |
| **Defender for Key Vault** warns that it is off | Ask whoever looks after Microsoft Defender for Cloud to turn on the Key Vault plan for that subscription |
| **Defender for Key Vault** warns about open alerts | Open **Defender alerts** to investigate. If the vault is no longer visible, the page and CSV flag the filter and keep any matching historical alerts. When the alert limit is reached, more closed alerts may match in Defender for Cloud |
| **Old values** warns about an item that never changes on purpose | Set a new value, or move whatever uses it to a managed identity. Keyring counts from when the current value was set |

## Related walkthroughs

- [08 Expiry dashboard, age view and expiry emails](08-expiry.md)
- [18 Defender alerts](18-defender-alerts.md)
- [11 Audit](11-audit.md)
