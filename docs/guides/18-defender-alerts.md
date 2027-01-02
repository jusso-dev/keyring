# Defender alerts

This walkthrough shows how to see what Microsoft Defender for Key Vault has noticed on the vaults you can see: which subscriptions it watches, and the alerts it raised when a vault was used in an unusual way, such as secrets listed and read in bulk or access from a suspicious address.

## Who this is for

| To do this | Azure role | Where |
| --- | --- | --- |
| See the vaults and subscriptions on the page | Reader | Each vault, its resource group or subscription |
| See whether Defender for Key Vault is on, and its alerts | Security Reader (or Reader) | Each subscription |
| Dismiss or resolve an alert | Security Admin | In Defender for Cloud, not in Keyring |

## Before you start

- Defender for Key Vault is a plan in Microsoft Defender for Cloud. It only raises alerts on subscriptions where whoever looks after Defender for Cloud has turned the Key Vault plan on.
- Keyring reads the plan and the alerts from Azure Resource Graph, as you. Viewing the page writes no audit event unless the request is refused or denied.

## Steps

1. Select **Defender alerts** in the left menu, under **Across vaults**.

   **Coverage** lists each subscription your vaults are in, how many of those vaults you can see, and whether **Defender for Key Vault** is **On**, **Off** or **Unknown**. With any Unknown, the notice above the alerts says why that happens.

2. Read the notice above the table if there is one: "Defender for Key Vault is off on 1 subscription. Nothing watches those vaults for unusual access." Pass it on to whoever looks after Defender for Cloud.

3. Read **Alerts**. By default it lists open alerts (Active or In progress), newest first, with:

   | Column | What it shows |
   | --- | --- |
   | **Alert** | Microsoft's title for it, and its type, such as `KV_ListGetAnomaly` |
   | **Severity** | High, Medium, Low or Informational |
   | **Status** | Active, In progress, Resolved or Dismissed |
   | **Vault** | The vault it is about, linked when you can see the vault |
   | **When** | When Defender raised it, in UTC |
   | **Tactic** | The MITRE ATT&CK tactic Defender gives, such as `CredentialAccess` |
   | **Open in Azure** | The alert in the Azure portal, with Defender's full details and remediation steps |

4. Choose **Vault** and **Status**. Open **Filter** for **Severity**, then select **Apply**. Pick **Open, resolved and dismissed** in **Status** to see closed alerts as well, if they were raised in the last 90 days.

5. Select **Download CSV** beside **Alerts** for a spreadsheet of the alerts you're looking at.

6. Select **Open in Azure** on an alert to investigate it, and dismiss or resolve it there once you know what happened. For an alert on a vault you can see, open the vault's **Audit** page (and **Keyring activity** where enabled) for the alert's time window to see which items were read and by whom, rotate any exposed secrets or certificates (set a new value or upload a new version), and select **Download CSV** on both **Defender alerts** (with **Open, resolved and dismissed** selected if you want closed false alarms recorded too) and **Audit** to keep a record of what happened. For an alert naming a vault you can't see, Keyring shows the vault name as plain text without a link; use **Open in Azure** or escalate to the subscription's owners.

## Where else Defender shows

- **Home**: how many alerts are open and a table of the most urgent, under **Defender alerts**, and how many vaults Defender covers, under **Security posture**.
- **Vault health**: the **Defender for Key Vault** check warns when the plan is off or the vault has open alerts. See [09 Vault health](09-vault-health.md).
- **Executive reports**: a "Defender for Key Vault" control, open alerts in each vault's risk, remediation actions, and a Defender row in the CSV. See [19 Executive reports](19-executive-reports.md).

## What Keyring checks

| Check | What you see |
| --- | --- |
| You don't have Security Reader or Reader on the subscription | **Unknown** for its plan, and a notice that alerts there may be missing: Azure leaves out what you can't see without saying so |
| Azure refuses the whole query | "Couldn't read Defender's alerts" with the reason, and "This isn't the same as having none." The CSV has a `NOT READ` line |
| A subscription has no plan Keyring can read | **Unknown**, never On, and a note under the table: "Azure gives Keyring no plan for that subscription." |
| Defender for Key Vault is off on a subscription | Shown as **Off** in the coverage table, and the CSV adds a `DEFENDER OFF` note row for that subscription (keep it with the file; only count alert rows) |
| The filter names a vault you cannot see | The CSV marks the filter `NOT READ`. Older alerts can still name that vault. |
| The alert list reaches 1,000 rows including closed alerts | Open alerts come first, so the open-only list is complete. With **Open, resolved and dismissed** selected, the page warns that closed alerts may be missing and the CSV says `CUT OFF`. |
| 1,000 open alerts or more | Either status filter shows a warning and the CSV says `CUT OFF`. Review the full list in Defender for Cloud |
| An alert's text contains odd characters or a link | Alert titles and entities come from whoever set the alert off, so they're shown as plain text. Only links to the Azure portal are kept |

## What is recorded

Downloading the alerts CSV writes `export.csv`. An ordinary page view writes no event unless the request is refused or denied.

## Troubleshooting

| Problem | What to do |
| --- | --- |
| Every subscription says **Unknown** | Ask for Security Reader on the subscriptions, or check that Defender for Cloud has been set up there |
| No alerts, but you expected some | Check that the Key Vault plan is **On** for that subscription. Alerts can take a few hours to appear after the activity that causes them |
| An alert has no vault | Defender didn't name one Keyring could read. It's shown under its subscription, and **Open in Azure** has the details |

Not yet confirmed on a real tenant: the alert fields and the plan rows. See "Defender: plan row", "Defender: sample alerts" and "Defender: without Security Reader" in the checklist's "Expiry and audit" section.

## Related walkthroughs

- [09 Vault health](09-vault-health.md)
- [11 Audit](11-audit.md)
- [15 For auditors](15-auditors.md)
- [19 Executive reports](19-executive-reports.md)
