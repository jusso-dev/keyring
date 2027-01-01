# Collaborate across environments

This walkthrough shows how to compare secrets side by side across environments (such as `dev`, `test` and `prod`), spot missing or drifting secrets without reading values, export a parity CSV for release sign-off, jump between environments from a secret's own page, and set separate values per environment in one workflow.

## Who this is for

| To do this | Azure role | Where |
| --- | --- | --- |
| See vaults and environment groups | Reader | Each vault, its resource group or subscription |
| See secret names, status, dates, owners and drift in the matrix | Key Vault Reader (or Key Vault Secrets User) | Each vault you compare |
| Write a secret's value in an environment | Key Vault Secrets Officer | Each vault you write to (vaults you can't write to are reported cleanly so another team member can finish them) |
| Copy a secret's value to another environment without showing it | Key Vault Secrets User on the source, Key Vault Secrets Officer on the target | Source and target vaults |

## Before you start

- Keyring automatically groups vaults that share an Azure ARM tag (`keyring-group`, `app`, `application`, `service`, `workload` or `system`) or a standard naming prefix with an environment suffix such as `-dev`, `-test`, `-uat`, `-staging` or `-prod`.
- Environment badges come from each vault's `keyring-env`, `env`, `environment` or `stage` ARM tag, or from the suffix.
- Even without tags or standard names, you can pick any 2 to 8 vaults you can see.

## Steps

### Compare secrets across environments

1. Select **Environments** in the left menu.

   Keyring opens the first environment group it found, or with none, the vaults you can see, ordered left to right from lower environments (`dev`, `test`) to higher environments (`prod`), and lists every non-certificate secret across those vaults. Only 8 are compared at a time: one of each environment first, production before the others, then the rest of production. A notice names the ones left out, up to 12: use **Choose vaults to compare** to swap one in. Only names and properties are read, never values.

   ![Secrets compared across dev, test and prod environments.](../images/guides/17-environments.png)

2. Switch to another workload group using the tabs at the top, or open **Choose vaults to compare** (up to 8), tick the vaults you want, and select **Compare selected**.

3. Look at the summary tiles across the top: **Total secrets**, **Missing in an environment**, **Needs attention**, **Metadata differs** and **In sync**. Select any tile to filter the table to those rows. The tiles count what matches the search, tag and owner filters.

   If a vault couldn't be read, is no longer visible or fell past the eight-vault limit, check how many vaults were read above the tiles. **Secrets seen** and the comparison counts cover only those vaults. Reading another vault can move a secret between categories. If no vault could be read, the secret count is unknown. Only a complete read can confirm that the selected vaults are empty.

   Rows with problems sit at the top: missing secrets first, then expired, expiring, disabled or stale secrets, then metadata differences (such as a different owner, content type or reveal limit between environments), then secrets that are in sync.

4. Use **Search** or open **Filter** for **Tag** and **Owned by me**, then select **Apply** (or **Clear** to reset). A comparison of more than 100 secrets is split into pages; the tiles and the CSV count them all.

   When printing or saving a PDF, include **Page generated** under the heading. This is the UTC time of this comparison page. **Changed** in a cell belongs to that secret. Only the current page prints, so use the CSV for the full comparison.

   Reload an old tab before printing. Keyring can reuse secret names and properties from a cached vault list for up to 60 seconds. If someone changed a secret outside Keyring, wait a minute after the change before reloading.

   ![Comparison limited to the two vaults whose secret lists answered.](../images/guides/17-incomplete.png)

5. Select **Download CSV** to save a parity report (`keyring-environments.csv`) for change approval or release readiness. An incomplete report includes a coverage row marked `PARTLY READ` or `NOT READ`, even if no rows match the filters. Check `NOT READ` for individual failures and `CUT OFF` for vaults beyond the eight-column limit. `EMPTY` means the vault list answered with no visible vaults. A secret that agrees across the vaults read is **In sync where read**. When only one vault could be read, it says **Nothing to compare with**.

### Fill in a missing secret or promote across environments

6. On a cell marked **Missing**, choose how to add it:

   - Select **Create** to open **Create a secret** in that target vault with the secret's **Name** (and Keyring type, if typed) already filled in, ready for you to type that environment's own value.
   - Select **Copy from** (shown when another environment has an enabled secret that isn't set to no reveal) to open **Copy to another vault** with the target vault and name already picked, so you can promote the value without showing it.

7. You can also jump between environments from any secret's own page: when a vault belongs to an environment group, the secret's page shows an **Across environments** panel listing the vaults of its group, with their status, dates and owner. Select a vault to open the secret there, or use **Create**, **Copy to** that vault, **Set across environments** and **Open in Environments**. Of more than 8 vaults it shows 8, this one among them, and names the rest.

### Set separate values across environments in one workflow

8. Select **Set across environments** from the **Environments** command bar (or **Set values** on one secret's row).

   Keyring shows **Set a secret across environments** with one masked input per selected vault, labelled with its environment badge.

   ![Setting distinct values across dev, test and prod.](../images/guides/17-environments-set.png)

9. Enter the secret's **Name** (already filled in if you came from a row), then type each environment's own distinct value. Leave any environment blank to skip it. When the form opens with a name, a note above each box says what the vault has now (including when an existing secret is disabled, expired, or expires within 30 days), and when it can't be set here because a certificate or a secret with its own type (such as a Login) holds the name. If you typed the name here yourself there are no notes: open the form from the secret's row or page to see them.

10. Fill in any shared details (**Description**, **Owner**, **Notify**, **Reveal limit**, **Content type**, **Active from**, **Expires**, **Enabled**, **Tags**) and **Reason** / **Ticket** if your Keyring asks for them. Where the secret already exists, any of these that you leave blank keeps what that vault has now (except an expiry date that has passed). **Enabled** is different: a disabled secret stays disabled, and unticking it turns the secret off in every vault you typed a value for.

11. Select **Save across environments**.

    Keyring writes each non-blank vault as you and shows **Results for** the secret: **Created** or **New version** with an **Open** link, **Skipped** for blank vaults, **Unknown** if Key Vault gave no clear answer (open the secret to check), **Failed** with the reason, **Changed since** if somebody set or created the secret there after you opened the form (theirs is left as it is, and **Set the ones that failed** opens a new form), or **Refused** with **Check my access** if you don't hold Key Vault Secrets Officer on one of the vaults (for example, `prod`). If an updated secret stayed disabled or kept an expiry date within 30 days because **Expires** was left blank, the results page warns at the top and marks that vault's row with **Still disabled** or **Still expires**. If one or more saved values start or end with a space or line break, a warning at the top says "Note: one or more saved values start or end with a space or line break. If an app rejects one, check whether it was pasted by mistake." without stripping any bytes. Another team member with access to `prod` can then open **Environments**, see `prod` still marked **Missing** (or with its old change date, if the secret was already there), and finish that environment.

When you open the form with a name, Keyring checks each readable vault's version IDs again before saving. If someone added a version in the same second as the previous one, that vault still shows **Changed since**. Edits to tags alone leave the version IDs unchanged. If Keyring couldn't check a vault when the named form opened, the result says **Not checked** and Keyring leaves an existing secret alone. Correcting a validation error clears all entered values and keeps the original checks, including for boxes you left blank. If you clear the name or enter an invalid one, correcting it back to the original name still checks each vault against what you saw when you opened the form. A different valid name has no original check. Open its own row first to check it before saving. If a vault's note warns of a change, leave that box blank and reopen the form for that vault to review the latest details before retrying. A change made outside Keyring between the final check and the write can still race with the save.

## What Keyring checks

| Check | What you see |
| --- | --- |
| The same value is typed for more than one environment (especially production and non-production) | Refused inline before anything is written, naming the vaults (never the value), and showing **Allow the same value in more than one environment** if the credential is intentionally shared |
| A vault can't be read in the matrix (missing Key Vault Reader, firewall or timeout) | A notice names the vault and its column shows **Not read**, never **Missing** |
| A value misses `KEYRING_PASSWORD_POLICY` | Refused inline beside that vault's input, naming the rule missed; no values are echoed back |
| `KEYRING_REQUIRE_OWNER` is on, **Owner** is blank, and the secret has no owner to keep in a vault you typed a value for | Refused inline on **Owner**, naming those vaults; nothing is written. Where each vault's secret already has an owner, leave it blank to keep them |
| A value is a PEM key or certificate that lost its line breaks | Refused inline beside that vault's input. Each box holds one line, so set a value with line breaks from that vault's own **Create a secret** or **Set a new value** page |
| A target vault already has a stricter `keyring-reveal` limit (`copy-only` or `none`) | Keyring automatically carries the stricter limit onto the new version; **Set across environments** never weakens an existing reveal limit |
| A target vault has a certificate's backing secret or a soft-deleted secret of that name | That vault is marked **Managed** or **Deleted** without overwriting; the other environments still write. A secret with its own type, such as a Login, is marked **Typed secret** and left alone |
| Somebody gave the secret a new value in one of the vaults, or created or deleted it there, after you opened the form | That vault isn't written. This needs a form that was opened with the name, so that it showed you what each vault had |
| `KEYRING_REQUIRE_REASON=all` is on | Asks for a reason (and ticket if configured) before writing. Without one the form is shown again with what you typed, bar the values |

## What is recorded

- Browsing **Environments** and downloading the CSV read only names and properties and write no audit event.
- **Set across environments** writes one `secret.multi_env_set` event for the request (with `partly_written` or `none_written` if any environment was refused, failed or gave no clear answer) plus one `secret.create` or `secret.set` event per vault attempted, each carrying that vault's name, `kv_request_id`, version, reason and ticket. No secret values are ever logged.

## Troubleshooting

| Problem | What to do |
| --- | --- |
| **This form was sent already** | You reloaded the page of results, or went back to it, and the browser sent the form again. Keyring did nothing the second time. Select the link to see how things are, and start again if there is more to change |
| Vaults aren't grouped automatically | Tag each vault in Azure with `app=<workload>` (or `keyring-group=<workload>`) and `env=<dev\|test\|prod>`, or use **Choose vaults to compare** |
| A column shows **Not read** | Ask for Key Vault Reader on that vault (or check its firewall in **Vault health**) |
| One environment shows **Refused** after **Save across environments** | Select **Check my access** on that row to activate an eligible PIM role or request access from the vault's owners, or share the **Environments** link with a colleague who owns that environment |

## Related walkthroughs

- [02 Secrets](02-secrets.md)
- [06 Copy a secret to another vault](06-copy-secret.md)
- [10 Access](10-access.md)
- [13 Password policy and reveal limits](13-password-policy-and-reveal-limits.md)
