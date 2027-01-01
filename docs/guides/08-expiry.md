# Expiry dashboard, age view and expiry emails

This walkthrough shows how to see what is about to expire across every vault you can see, what hasn't been changed in a long time, and how expiry emails reach people.

## Who this is for

| To do this | Azure role | Where |
| --- | --- | --- |
| See a vault's items on the dashboard and the age view | Key Vault Reader on each vault (names and dates only), and Reader to see the vault | Each vault |
| Receive expiry emails | Nothing in Keyring. Whoever runs Keyring sets up who gets them | None |

## Before you start

Nothing. Both pages read names and dates only, never values.

## Steps

### Read the expiry dashboard

1. Select **Expiry**.

   Secrets, certificates and keys across your vaults are grouped by when they expire: **Expired**, **Next 7 days**, **8 to 30 days**, **31 to 90 days**, **More than 90 days** and **No expiry set**. A group with more than 100 items shows the first 100: select **Show all** to see that group on its own, 100 to a page, and **Show every group** to come back. The counts at the top link to each group.

   ![The expiry dashboard.](../images/screenshots/expiry.png)

2. Choose **Vault** and **Type**. Open **Filter** for **Tag**, then press Enter or select **Apply**.

3. Select an item's name to go to it. Select **Back to expiry** on its page to return without making a change, or set a new value, edit details, enable or disable it, upload a new version, change renewal, rotate, or save a rotation policy: after saving, Keyring returns straight to the **Expiry** (or **By time since the value changed**) view with your filters intact and shows what was saved at the top.

4. If any secret's `rotation-status` tag says `failed`, a **Rotation failed** section comes first, with who rotated it and when. "This is what the tags say, not something Keyring checked."

5. Select **Download CSV** for a spreadsheet of what is shown.

### Check what the counts cover

A zero means the requested lists answered and no item fell in that group. A count such as `≥3` means Keyring found three and could not check everything. Read the vault names and reasons above the counts. If no requested list answered, the page explains why the counts are unavailable.

For example, if only the keys list failed, the combined totals can be low even if the other two lists were empty. Choose **Type** and **Secrets** to see the confirmed secret counts alone. Choose **Keys** for that vault and there is no count to report.

![Expiry with an unread vault and a second vault missing only its keys.](../images/guides/08-incomplete.png)

The expiry and age downloads keep the same columns. Check **Type** before counting rows. A file with only headings means the selection was checked and there were no matching items.

| Type in CSV | Meaning | Next step |
| --- | --- | --- |
| `NOT READ` | The selected vault was missing or none of its requested lists answered. | Read the reason in the Name column. Check permissions or retry as indicated. |
| `PARTLY READ` | Some lists answered. Their items are included. | Check the named lists before treating a total as final. |
| `CUT OFF` | More than 100 vaults matched. Only the first 100 by name were selected. | Use the vault filter to check the remaining vaults individually. |

Paging a group on screen does not limit the download.

### Prepare a 60-day handover

1. Open **Expiry** and **Show every group**. Clear the vault, type and tag filters and select **Apply**. Check the coverage warnings and record any omitted vaults. Review all three coverage markers before filtering the CSV.
2. Download the CSV. Keep **Secret** and **Certificate** in **Type**. Filter **Expires (UTC)** from today through the UTC date 60 days from today, inclusive. Check items dated today for expiry earlier in the day. The **31 to 90 days** group alone includes days 61 to 90 and misses earlier deadlines.
3. Keep **Vault**, **Name**, **Type**, **Expires (UTC)** and **Owner** together. Blank owners need follow-up. Check each named contact, team alias and group against current team records. A former employee's address can still be present. Record unconfirmed contacts separately from confirmed departures and agree a replacement with the vault owner.
4. If a contact needs changing, follow [Tags, notes and owners](03-tags-notes-owners.md). Re-export and verify the corrected rows. Reading the report grants no rights to change tags. No directory query or extra directory permission is involved.

![Expiry help explains the owner tag and filtering by date.](../images/guides/08-expiry-owners.png)

### Read the age view

6. On **Expiry**, select **By time since the value changed**.

   This view groups items by how long since their value last changed: **Under 90 days**, **90 to 180 days**, **180 to 365 days** and **Over a year**. "Secrets and keys that belong to a certificate change with it, so only the certificate is listed, by its own current version."

   ![The age view.](../images/screenshots/credential-age.png)

7. Filter and download it the same way as the dashboard.

   Items past your Keyring's threshold (a year unless it is set otherwise) also get a "Not changed in over a year" badge on their list and page, and the secrets list has **Not changed in over** under **Filter**.

### Expiry emails

Keyring's expiry dashboard is something you look at. To be told without looking, whoever runs Keyring can set up email:

- Azure Monitor alerts (an action group) email the addresses they choose when Key Vault raises a near-expiry or expired event. Keyring isn't involved.
- Expiry emails from Keyring, where Key Vault's events go to Keyring and Keyring sends the email itself. The subject is like `[Keyring] Expiry: secret db-password in kv-prod`, with a line saying when it expires, the version, the expiry time, links to open it in Keyring and to the Expiry page, and "Keyring never puts a secret value in an email."

Who gets Keyring's expiry email is set by whoever runs Keyring, for each vault's event subscription, or the Keyring admins. The item's own **Owner** and **Notify** tags aren't used for it: reading them needs vault access, which Keyring's own identity doesn't have. See [12 Notifications people receive](12-notifications.md).

## What Keyring checks

| Check | What you see |
| --- | --- |
| A vault couldn't be read | "Some of what you can see couldn't be read, so it isn't included", with each vault and why |
| You can see more vaults than it reads at once | It shows the first ones by name and says so. Pick a vault to see others |
| The vault you picked isn't one you can see | "It may have been deleted or renamed, or you may have lost access." |

## What is recorded

Downloading either CSV writes `export.csv`. Viewing either page normally writes no event unless the request is refused or denied. Each expiry email Keyring sends writes `notify.sent` or `notify.failed`, and each delivery from Event Grid writes `notify.webhook`.

## Troubleshooting

| Problem | What to do |
| --- | --- |
| A vault is missing | You need Key Vault Reader on it, and Reader to see it |
| An app registration's secret isn't listed | The dashboard covers Key Vault only, not secrets and certificates on app registrations |
| No email arrived | Ask whoever runs Keyring whether expiry emails are set up for that vault |

## Related walkthroughs

- [09 Vault health](09-vault-health.md)
- [12 Notifications people receive](12-notifications.md)
