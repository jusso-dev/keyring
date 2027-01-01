# Bulk changes and secrets import

This walkthrough covers two ways to change many items at once: a bulk change on up to 100 ticked secrets, certificates or keys, and importing secrets from a `.env` or CSV file. Both show you every change on a review page before anything is saved, and neither shows a value.

## Who this is for

| To do this | Key Vault role | Where |
| --- | --- | --- |
| Bulk change secrets, or import secrets | Key Vault Secrets Officer | The vault |
| Bulk change certificates | Key Vault Certificates Officer | The vault |
| Bulk change keys | Key Vault Crypto Officer | The vault |

## Before you start

- For a bulk change, know the change: a tag, the description, the owner, the notify list, an expiry date, or enable or disable.
- For an import, have the file: up to 500 secrets and 1024 KB. A file ending `.csv`, or with the column names in its first line, is read as CSV; anything else as `.env`.

## Steps

### Change many at once

1. On **Secrets**, **Certificates** or **Keys**, tick the items you want, up to 100. The box in the heading ticks every one that shows, so filter the list first to tick only those. **With selected** says how many are ticked, those that the filter hides now included.

2. Open **With selected** and pick the change in **Change**:

   | Change | Fill in |
   | --- | --- |
   | **Add or change a tag**, **Remove a tag** | **Tag name**, and **Tag value (optional)** |
   | **Set the description**, **Remove the description** | **Description** (only for setting it) |
   | **Set the owner**, **Remove the owner** | **Owner** (only for setting it) |
   | **Set the notify list**, **Remove the notify list** | **Notify** (only for setting it) |
   | **Set expiry date** (secrets and keys) | **Expiry date**. "A date in UTC: each one expires at the end of that day. Key Vault can't remove an expiry date." |
   | **Enable**, **Disable** | Nothing |

3. Select **Review changes**. When setting an owner, notify list or description, check **New owner**, **New notify list** or **New description** above the table. This is the value Keyring will use for every row marked **Will change**. Check each email address, especially if your team sends notifications. The list removes duplicate addresses. If anything is wrong, select **Cancel** and enter the change again.

   The review page lists each ticked item with **Will change**, **No change**, **Can't change** or **Not found**, and why. "Nothing has been changed yet."

   Where a value is replaced or removed, the row names the one that goes. Key Vault keeps no earlier tags, so **Download what is there now (CSV)** if you may want them back. That download (like **Download what was there (CSV)** on the results page) is a client-side `data:` link embedded in the page, so Keyring needs no separate CSV file on the server and the link still works if your session expires; any replaced or removed **Owner** or **Notify** email addresses in that CSV can stay in your browser's download history as well as in the saved file on disk.

   ![New owner above the two secrets, with one owner being added and one replaced.](../images/guides/07-bulk-review.png)

4. For **Disable**, type the number of items to disable in the box, as the page asks. Only the current versions are disabled: an app that asks for an older one by its version still gets it, unless that one is disabled too. Fill in **Reason** if your Keyring asks for one.

5. Select the button that names the change, such as "Set the owner on 2 secrets".

   The results page lists each item with **Done**, **No change needed**, **Refused by Keyring**, **Not found**, **Refused by Azure**, **Failed**, **Not sent** or **Unknown**, and why. "Every secret was changed." when all went through. **Unknown** means Key Vault gave no clear answer or Keyring stopped waiting, so the change may have been made: open the item to check before you try again. If somebody else changed an item after the review page showed its old value, Keyring leaves that item alone and marks it **Refused by Keyring**.

   **Download what was there (CSV)** has each item that changed, or may have, with what it had before (`name`, `field`, `was`). Keyring does not save a separate CSV on the server, so download it before you open an item or leave the page: the link is a `data:` link embedded in the page, which your browser reads directly (nothing is sent over the network, and it still works if your session expires while the page is open). Because it is a `data:` link, any email addresses from replaced or removed **Owner** or **Notify** tags can stay in your browser's download history as well as in the CSV file you save on disk; clear your download history and delete the file once you no longer need it. Aside from `mailto:` links on pages that already show an address, this is the one exception to Keyring's rule of never putting email addresses in a URL it builds. To put a mistake right, tick the items that had the same value and set it again. An empty `was` means there was none. A value that a spreadsheet could read as a formula has an apostrophe in front, which you take off. An expiry date can be set again only while it is still ahead, then to the end of that day, and it can't be removed.

   To correct a wrong owner, reopen the list, clear any filters that now hide the item and tick only the affected rows. Choose **Set the owner** with the correct address, or **Remove the owner** if the field was blank and your organisation allows it. Review and confirm again. If the previous addresses differed, do this separately for each address. Check the item pages before sending out a new CSV.

### Import secrets from a file

6. On **Secrets**, select **Import secrets**.

7. Choose the **File of secrets**:

   - `.env`: one `NAME=value` per line. Lines starting with `#` are skipped, and a value with no quotes ends before a `#` that follows a space: the preview marks such a row **Ends at a #**. Put a value in single quotes to keep it exactly as it is. In double quotes, `\n`, `\r` and `\t` become a line break, a carriage return and a tab. A carriage return straight before a line break is taken out, as on every form.
   - CSV: a first line naming the columns `name,value`, and optionally `content_type`, `expires` (YYYY-MM-DD), `tags` (`env=prod;team=ops`), `description`, `owner` and `notify`. Semicolons or tabs between the columns will do too. From Excel, save the sheet as "CSV UTF-8": a workbook (`.xlsx`) can't be read.

   Put each vault in a separate file. Only the selected vault receives the file. A vault column is not supported. Finish one preview before opening another, even in another tab.

   Keyring trims names, replaces characters outside ASCII letters, digits and hyphens with hyphens, and removes leading hyphens. For example, `DB_PASSWORD` becomes `DB-PASSWORD`. If two names match after conversion, ignoring case, Keyring stops the whole file. Check the line numbers in the error and resolve the duplicates before continuing. A name that already exists in the vault instead proposes a new version.

8. Select **Check the file**.

   The preview, headed **Import** and the count **to** the vault, counts **New secrets**, **New versions of existing secrets** and **Won't be imported**, then lists each row with its name in Key Vault, its name in the file and **What happens**: **New**, **New version**, **Blocked by a deleted secret**, **Managed by a certificate** or **Can't import**, with why. "Nothing has been saved yet, and values aren't shown."

   Check the vault name, the three counts and each converted name. Line numbers on the preview and results count physical lines from 1, including the header, blank lines and line breaks inside quoted fields. A record shows the line where it starts. A spreadsheet row number can differ. Check **Notify** when supplied. It lists the recipients from the file and replaces the stored list on a successful write. The list is stored as a tag. Sending watched-read email is off by default and needs [email configuration](../deploy.md#activity-emails). Blank fields on existing secrets generally keep their current settings. A past expiry in the file blocks that row. Check whether a disabled secret or one whose old expiry has passed needs further attention.

9. Fill in **Reason** if asked, and select **Import** and the count. Or select **Start again** to forget the file.

   The results page, headed **Imported** and the count, lists each row with **Created**, **New version**, **Not imported**, **Blocked by a deleted secret**, **Refused by Azure**, **Failed**, **Not sent** or **Unknown**. Open a secret marked **Unknown** to see whether it was written before you import it again.

   Keyring holds one import per session in memory for up to 10 minutes. Confirming, starting again, opening the import form again in any vault, signing out or a restart clears it. An outdated confirmation or **Start again** on an older preview leaves a newer file alone. Finish the newer preview before opening the import form again.

   ![Import results with a review link for each successful row.](../images/guides/07-import-results.png)

### Recover from a partial or wrong import

1. Before leaving the results, record the vault, time, source line, final name and result for each row that needs attention. Keep values out of notes. If interrupted after confirming, check the actual versions and [audit history](11-audit.md) first. Closing the tab does not cancel a write.
2. Check **Unknown** against the vault and the audit log. If still unclear, ask the operator to reconcile it. Correct just the rows known to be unwritten in a fresh file with its header. Check the preview counts again. Including a successful row creates another version, even with an unchanged value.
3. Select **Review versions** on a successful row. For a long list, open each review in another tab so the results stay open. Later, go to **Audit**, **Keyring activity**, filter **Action** to **Import secrets** and match the vault, time, person and item. Use the link on the individual **Done** event. A summary, an uncertain outcome or an event without a valid version ID has no shortcut. In that case, check **Versions** and the logs manually. Never guess the previous version from file order.
4. Compare **Version to check** with **Current**. Stop if someone wrote a different version, the ID is missing, the newest times tie, a date is missing or a certificate manages the secret. The review offers no rollback in those cases. A matching ID alone cannot detect edits to tags, dates or permissions. Check the audit log and coordinate with other writers first.

   ![The imported version is still current. Earlier versions offer a rollback review.](../images/guides/07-import-review.png)

   ![A later change has made the link stale. The review offers no rollback.](../images/guides/07-import-changed.png)

5. For **New version**, identify the previous working version. If all earlier versions are disabled, stop and consult the owner. Otherwise, choose **Roll back to this** on the intended enabled version. Compare both full IDs on the confirmation page. Keyring checks the imported version again when you open the confirmation, after any extra sign-in and when you submit. If the current version changed or the order is uncertain, stop and check the history. Follow [Roll back to an older version](02-secrets.md#roll-back-to-an-older-version) to restore the earlier value and content type. Check owner, notify, tags, dates and enabled state separately. Rollback keeps current metadata subject to expiry and reveal rules.

   ![Rollback confirmation showing the full source and current version IDs.](../images/guides/07-rollback-confirmation.png)

6. For **Created**, check **Who used it**, coordinate with the owner and check for later versions. If removal is appropriate, use the individual delete confirmation. Deleting removes every version of that name. Recover a mistaken deletion from **Deleted secrets** within the vault's retention period. Do not purge to undo an import.

7. Record the outcome and new ID for each correction. If interrupted, reopen each original review link and reconcile it with the current history, **Deleted secrets** and audit events before continuing. A changed ID could be someone else's work. Leave it alone until you know. Do not repeat a completed rollback.

#### Permissions and limits

Review lists version properties with Key Vault Reader or equivalent list permission. It neither reads nor offers to reveal values. Audit history also needs Log Analytics Reader and the [audit table](11-audit.md#read-keyrings-own-activity). The existing rollback reads the chosen enabled version and writes a new one, requiring secret get and set permissions. Deletion needs delete permission. Key Vault Secrets Officer covers those operations. Each confirmation retains its own audit event, such as `secret.rollback` or `secret.delete`.

There is no batch undo. Azure [deletes every version under a name](https://learn.microsoft.com/en-us/rest/api/keyvault/secrets/delete-secret/delete-secret) and [sets a new current version](https://learn.microsoft.com/en-us/rest/api/keyvault/secrets/set-secret/set-secret). Neither operation takes an expected current version. A different writer can act after a last check. Restoring a value also needs [permission to read the old version](https://learn.microsoft.com/en-us/rest/api/keyvault/secrets/get-secret/get-secret), which an importer with only list, set and delete lacks. Keyring keeps no recovery file, progress ledger or extra copy of the values.

## What Keyring checks

| Check | What you see |
| --- | --- |
| Nothing ticked | "Tick at least one secret in the list first." |
| More than 100 ticked | "You can change up to 100 secrets at a time." |
| A certificate's backing secret or key is ticked | **Can't change**: it belongs to the certificate. The others change |
| An item already has 15 tags and the change would add one | **Can't change** for that item |
| An expiry date on certificates | Not offered. A certificate's expiry date comes from the certificate, so renew it to change it |
| The typed number for Disable didn't match | The number is asked for again, with "Nothing was disabled. To confirm, type" the number "exactly" |
| Your Keyring needs an owner | **Remove the owner** isn't offered. An import row without an owner, unless the secret it goes onto has one: "It has no owner, and Keyring is set to need one. Add an owner column with an address for each row." |
| Your Keyring has a password policy | A row whose value misses it: "Its value doesn't meet Keyring's password policy." The rest is imported |
| A row has a Keyring content type | **Can't import**. Typed secrets (Login and the others) are made on the create form only |
| A deleted secret has the name | **Blocked by a deleted secret**: "A deleted secret with this name can still be recovered. Recover or purge it first, or rename this one." |
| The file is too big | "That file is over 1024 KB. Split it into smaller files." |
| The preview was replaced or 10 minutes passed | **That import has expired**. Check for a newer preview, then select only the remaining rows |

Importing a name that's already in the vault makes the file's value its new current version. Anything the file leaves blank, such as the owner, a tag or the expiry date, keeps what the secret has now, except an expiry date that has passed. A disabled secret stays disabled. A typed secret, such as a Login, becomes a plain one without its fields.

## What is recorded

- A bulk change writes `secret.bulk_update`, `certificate.bulk_update` or `key.bulk_update` once for the request, and once more for each item Keyring reached Key Vault for, with its own outcome and the version changed. The review page writes nothing.
- An import writes `secret.import` once for the import, and once more for each secret (with the new version written when it succeeds), including each row refused for the password policy or a missing owner. The preview writes nothing.

## Troubleshooting

| Problem | What to do |
| --- | --- |
| **Review changes** is disabled with "Needs" and a role | Changing many at once needs the role on the whole vault. If yours is on some items only, change each from its own page |
| Some rows say **Refused by Azure** | You lack the role on those items. The others went through |
| **This form was sent already** | You reloaded the page of results of a bulk change or an import, or went back to it, and the browser sent the form again. Keyring did nothing the second time. Select the link to see how things are, and start again if there is more to change |
| Rows say **Not sent** | The request ran out of time, or Keyring was being restarted. Import or change the rest again |
| A `.env` import skips every row | Your Keyring needs an owner, and a `.env` file has no owner column, so it can only go onto secrets that have one. Use a CSV with an `owner` column |

## Related walkthroughs

- [02 Secrets](02-secrets.md)
- [03 Tags, notes and owners](03-tags-notes-owners.md)
- [13 Password policy and reveal limits](13-password-policy-and-reveal-limits.md)
