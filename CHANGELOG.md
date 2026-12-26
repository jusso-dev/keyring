# Changelog

All notable changes to Keyring are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

Releases are tagged `vX.Y.Z`, and each tag's container image is built by `.github/workflows/release.yml`. The tag must point at a commit on `main` whose CI passed, match the version in `Cargo.toml`, and have a matching `## [X.Y.Z]` heading in this file. To see which commit an image was built from, inspect its `org.opencontainers.image.revision` label.

## [Unreleased]

### In short
- **Never open to the whole internet.** The App Service and Container Apps templates stop unless Keyring is private or limited to your own ranges. This breaks deployments that are neither.
- **Rules that hold.** A required reason could be skipped, one person could keep an item from everyone else, and a flood of requests from somebody not signed in could push events out of the audit queue. None of them can now.
- **Pages that don't guess.** What couldn't be read is never shown as "none" or "0", and a change that Azure never answered is said to be in doubt, with its owners told.
- **Monitoring that sees more.** The Sentinel rules and the alerts were run for the first time on a query engine, with events over time, and several missed what they were for. Deploy both again.
- **Calmer pages**, with less to read and one place for each fact.
- **New:** virtual machine and confidential VM templates, Terraform for each way to host Keyring, **Defender alerts**, and three more **Vault health** checks.

### Upgrading from 1.0.0
Do these as you deploy the new image. Each is explained under the headings below.

- **App Service and Container Apps: say who can reach Keyring**, or the templates stop. Make it private, or list your own ranges in `allowedIpRanges`. An existing Container Apps environment can't be moved into a subnet or made internal, so making that one private means a new environment and a new address: docs/deploy.md, "Internal Container Apps".
- **Remove a diagnostic setting that you made on the config vault by hand** (`az monitor diagnostic-settings list --resource <config vault ID>`) if it sends the audit log to the workspace that you give the templates. They now make one, `keyring-config-audit`, and Azure refuses two for the same log and workspace.
- **App Service and Container Apps: take `expiry` out of `notifyTypes`** if it is there, or the templates stop. `infra/alerts` sends that email instead. For each vault that emailed through Keyring, set `notifyVia = 'actionGroup'` and `emails` in its parameters file, deploy it, and then delete the vault's old `expiry-to-keyring` subscription: docs/alerts.md, "Expiry emails from Keyring".
- **Container Apps: more than one copy (`replicas`) needs `writeLockAccount`**, or the template stops: a storage account where the copies agree who is changing an item. See docs/deploy.md, "Concurrent writes".
- **Container Apps: list your own domains in `customDomains`**, or the deployment takes them off the app, as it did before.
- **`KEYRING_STEP_UP_MAX_AGE`: add the optional claim `auth_time`** to the app registration's ID token (README, "Token configuration"). Without it nobody can meet the step-up.
- **App Service with `logAnalyticsWorkspaceId`: consider clearing the `AppServiceHTTPLogs` table.** It holds what people searched for. The templates no longer fill it.
- **`infra/alerts` and `infra/sentinel`: deploy both again** if you use them. A new Keyring image doesn't change the rules, and several missed events or could be avoided. Give Sentinel your config vault's name in `keyringConfigVaults`. With `deadLetterContainerId`, the Event Grid topic's own identity now writes to the container, and needs its role there first: `docs/alerts.md`, "Expiry emails from Keyring".
- **Read the warnings in the log at the first start.** Keyring now names settings that it doesn't know, which used to do nothing without a word.

If you deployed a template from `main` before a release, read `terraform plan` or `az deployment group what-if` before you apply, as some of these replace things:

- **VM:** `allowedProxySourcePrefix` (Bicep) or `allowed_proxy_source_prefix` (Terraform) is now required, and is your reverse proxy's own range. What the VM is told at its first boot has changed too, which Azure can't change on a running one: replace the VM as in `infra/vm/README.md`.
- **Terraform, Container Apps with a subnet:** the environment is replaced, and its address changes. It needs a new, empty subnet of /27 or larger, delegated to `Microsoft.App/environments`, before you apply: `infra/terraform/README.md`.
- **Terraform with `audit_workspace_id`:** the audit data collection rule moves to the workspace's own resource group and region. Until the app has the new one, Keyring's events reach only the container's own log, and not the table. To leave the rule where it is, which loses none, set `audit_workspace_resource_group_id` and `audit_workspace_location` to where it is now.

### Security
- With `KEYRING_AUDIT_REQUIRED`, only a copy's read had a place kept in the audit queue. The event of its write, the only one that says where the secret went, could be pushed out of a full queue. Both have a place before anything is read.
- With `KEYRING_REQUIRE_REASON=all`, a signed-in person could make a bulk change, set a value across environments or create a key without giving a reason, by sending the form's token twice, a wrong one first. The check read the first and stood aside, and the change was made on the second and logged as if no reason had been needed. A form that gives a field the check reads more than once is refused. `reveal` wasn't affected.
- `pin-project-lite` 0.2.17 was yanked from crates.io, failing `cargo deny`. Updated to 0.2.19.
- A signed-in person could block every Keyring change to an item: send a write, then close the connection while Key Vault was answering. The dropped request left the item's write claim held for good, so edit, set value, enable and disable, delete, recover, rollback, tags, copy and bulk changes to it all returned 503 until a restart (or, with `KEYRING_WRITE_LOCK_ACCOUNT`, until an operator deleted the claim blob). Each request now runs in its own task, so a client that hangs up no longer cancels it: the write finishes and releases its claim as usual. A write whose outcome is really unknown (a Key Vault server error, a network failure, or Keyring's own time limit) still keeps its claim for reconciliation. Found by a Strix scan (run `keyring_f0c5`, vuln-0002).
- Sessions are capped: 20 per person (by object ID) and 10,000 in all. A new sign-in past either ends the session idle the longest, so a script that signs in over and over can't fill memory, and an old session on another machine doesn't stay open for ever beside new ones.
- An audit event with no session (a request refused before sign-in, a failed sign-in) can no longer push signed-in people's events out of the audit sink's queue: it can't take the last tenth of the queue, and is dropped and counted itself instead.
- The sign-out redirect to Entra (discovery's `end_session_endpoint`) is used only when it is on the authority's own address and scheme; otherwise sign-out ends at Keyring's signed-out page. The page's CSP would have blocked any other redirect anyway, leaving sign-out looking broken.
- Session expiry audit events are written after the session map's lock is released, so a burst of expiries no longer holds up every request's session lookup.
- The config vault the templates create (holding the session and client secrets) now sends its audit log to the audit workspace (`auditWorkspaceId` / `audit_workspace_id`; on App Service, `logAnalyticsWorkspaceId` when there is no audit workspace), so a read of the session secret is recorded. Before, it had no diagnostic setting, and Keyring's own Vault health check flagged it.
- **Breaking for deployments: Keyring is never reachable from the whole internet.** The App Service and Container Apps templates (Bicep and Terraform) now stop unless Keyring is private (an App Service private endpoint or internal Container Apps, reached over VPN or ExpressRoute) or limited to `allowedIpRanges` / `allowed_ip_ranges` (deny by default, the App Service SCM site included). Each range must be one IPv4 CIDR, /16 or narrower. Existing parameter files that relied on the open public default must add one or the other. See docs/deploy.md, "Network access", and threat T39.
- The templates refuse `expiry` in `notifyTypes`, because Keyring's Event Grid webhook needs inbound internet access. Send expiry email with `infra/alerts` and `notifyVia = 'actionGroup'` instead.
- Start-up warns about a `KEYRING_*` variable that isn't a setting and names the one that was probably meant. `KEYRING_REQUIRE_REASONS=all` used to start Keyring with no reasons asked for, and say nothing.
- Start-up warns when `KEYRING_SHARING` is on without both step-up and the reason gate (T29), and when `watched-reads` is on without `KEYRING_NOTIFY_ALLOWED_DOMAINS` (T26).
- Sign-in no longer uses the `openidconnect` crate. Discovery, the authorise URL, the code exchange and the ID token checks are Keyring's own code on `reqwest` and `ring` (`src/auth/oidc.rs`, `src/auth/jwt.rs`): RS256 only with a `kid` and no `crit`, the issuer matched exactly, the client ID in `aud` (and `azp` when there are several), `exp`, `nbf` and `iat` with five minutes' skew, and the nonce compared in constant time. Event Grid webhook tokens are checked against the same keys with `ring`. This takes `rsa` 0.9 and `chrono` out of the build, so the RUSTSEC-2023-0071 (#41) and RUSTSEC-2026-0543 (#271) exceptions are gone from `deny.toml` and `.cargo/audit.toml`. `Cargo.lock` drops from 300 packages to 185.
- `url` 2.5.8 to 2.5.9 for RUSTSEC-2026-0592 (stack overflow in `Url::origin()` on nested `blob:` URLs). Keyring never calls `origin()`, but the advisory fails `cargo audit`.
- A crafted browser user agent could name other fields in the `text` log format, ahead of the real `vault` and `item_name`, and mislead a query that takes the first match, such as the one in the deployment guide. Everything a browser or person sends is now last on the line, and the query leaves it out. The `json` format and the `KeyringAudit_CL` table weren't affected.
- Owners are told about a delete, purge, bulk change or PIM role that may have gone through, when Azure's answer was lost. Only clear successes sent an email, so an item could be purged with nobody told.
- Delete, purge, bulk change and role notices went to nobody when `KEYRING_NOTIFY_ALLOWED_DOMAINS` was set and the vault's `keyring-owners` tag named only addresses outside it, so anyone who could edit that tag could silence them. They now go to the admins, as access requests do.
- A signed-in person with no role on a vault could keep an item from everyone else in Keyring by trying to change it over and over, since each try holds the item while Key Vault is asked. After ten tries on one item in half a minute that came to nothing they have to wait.
- **Shared with** and **My shares** took the sharer from the text on a role assignment, which anyone who can assign roles can write. A share is Keyring's only if Azure's own record names the same person as its maker.
- Anyone could use up the hour's activity emails to a colleague by naming them on secrets of their own, and then read the one that colleague watches without their hearing of it. The last email somebody can have within the hour says that it is the last, and the audit log records the first one held back.
- A `.pem` file of unclosed headers was read once for each of them, so a small one could keep a server thread busy. It's read a fixed number of times.
- A request's path is logged as plain ASCII, so a crafted one can't put terminal codes or line breaks in the log.
- Behind a trusted proxy, one byte outside ASCII in an `X-Forwarded-For` header a browser sent made Keyring ignore the whole header, so its events carried the proxy's address in place of theirs. Each entry is read on its own now.
- The VM templates let the whole virtual network reach Keyring's port unless told otherwise. With a trusted proxy hop, anything there could go round the proxy and write a false client address into the audit log. `allowedProxySourcePrefix` (Bicep) and `allowed_proxy_source_prefix` (Terraform) now have no default and must be the proxy's own IPv4 range, /16 or narrower. **A deployment that relied on the default must set it.**
- The Sentinel rule "secret revealed from a new address" could be avoided by signing in from the new address and waiting an hour or so: the sign-in itself made the address known. An address is now known once a value was read from it, or after a day.
- App Service: with `logAnalyticsWorkspaceId` set, the templates also sent App Service's own request log (`AppServiceHTTPLogs`) to the workspace. It records query strings, so search text, filters and the names people looked up to share with could be read there, and it has a column for cookies. The documents said none of that is logged. The templates no longer turn it on. **Deploy again to stop it, and consider clearing `AppServiceHTTPLogs`.**
- The audit event of a private key download, or of an older version's reveal, had the ID of a check Keyring makes afterwards, not of the read itself, so an investigator joining it to Key Vault's log found the wrong call.
- The security documents claimed more than is true in several places: the managed identity does have a role, on Keyring's own config vault; a read-only filesystem and dropped capabilities aren't something App Service or Container Apps offer; both credentials can be set, and then the client secret is used; and the check for a value reused in production sees one form at a time. The log line at start now names the credential in use.
- Importing: a file of 1 MB with hundreds of thousands of tiny rows took 80 MB of memory before Keyring said that 500 is the most it imports. Reading stops there now.
- Azure's answers, which may hold a value, are overwritten in memory once they are parsed.
- VM: the token for Keyring's own config vault was an argument to `curl` while Keyring started, where any user of the VM could read it. A secret with a quote, a dollar or a backslash in it now reaches Keyring as it is.

### Fixed
- `/v/<vault>` on its own, and any page's address with a slash after it, said "Page not found". The first goes to the vault's secrets, and the slash is taken off.
- The page of a shown value said that Keyring would clear the clipboard if you copied the value. It clears it after its own **Copy**, and can't after a copy by hand, the browser's Back button or a closed tab: the page says so.
- On the share form, with somebody picked and the form shown again for a wrong date, a name typed over theirs was ignored when the page's script didn't run, and the first person got the secret.
- A page left open for an hour said that you had been signed out, though a download from it had kept you signed in. Being signed out while a page is open clears the pinned names, as signing out does.
- **Hide** on the generator lost its way back to the secret form.
- **Disable** turned off whichever version of a secret, certificate or key was the newest when it was confirmed, which could be a new one that somebody had set meanwhile, and the page didn't say that older versions stay on. It is of the version that the page showed, and says so. The audit event has the version.
- Importing a `.env` file saved a value with no quotes only up to a ` #`, without a word. The preview marks such a row, and the page and the guide give the rules for quotes and escapes.
- **Set across environments** wrote over a value that somebody else had set, or a secret that they had made, after the form was opened, without a word. That vault is left as it is and marked **Changed since**.
- A bulk change replaced an owner, tag, description or date that somebody set after the review said "Adds the owner", and **Disable** turned off a version newer than the one reviewed. Such an item is left as it is.
- The page before a copy said that whatever reads the target "gets the new value" when the copy would turn that secret off. It says that it turns it off. Back from it, the form had everything ticked again.
- A copy or rollback that would have a tag too many read the value from Key Vault before it was refused. It is refused before that, and the page before it says so. A copy whose write ran out of time was logged as a read that failed, though the value had been read.
- **Rotate now** on a disabled key promised that older versions still decrypt and verify. They don't while they are disabled.
- "Not revoked yet" said to disable a secret to stop the person it was shared with, which leaves its older versions for them to read.
- The email that Keyring's client secret is about to expire was lost for good if the email service refused it once, as it does before Keyring's role there takes effect. It is tried again each hour.
- Pressing **Upload** twice said that the file had expired and to upload it again, which would have added a second version.
- Stopping Keyring during a long import or bulk change cut it off after 20 seconds with no page of results. It ends the items it has begun, starts no more, and says which weren't sent.
- The audit pages showed the newest 500 events and said to narrow the filters for older ones, which only a filter by item, action or person did: an earlier month couldn't be asked for at all. **Up to** sets the last day to show, **Older events** leads to the ones before those on the page, and the CSV's last line says which vault, time and filters it is of. The longest time is 31 days in place of 30, so that it holds any month.
- A vault whose log is in a table on the Basic or Auxiliary plan got "refresh the page to try again". The pages say that the plan is why.
- Switching between Key Vault's log and **Keyring activity**, and trying again after an error, dropped the filters.
- In a workspace whose `AzureDiagnostics` table has all of its 500 columns, Key Vault's callers are in another field: the audit pages, **Used by**, the access review, the alerts and the Sentinel rule showed an app ID in place of each person. They read both.
- The **Repeated refusals** alert went off for somebody with no role on a vault who opened Home, **Expiry** or **Search** a few times. It leaves out the lists that those pages ask for.
- The Sentinel workbook and hunting queries counted an event twice when its batch was sent again, and the parser called a role that waits for approval turned on.
- A copy stopped because Azure refused to show the target left only an event of Keyring's own refusal, on the source. There is one for the target as well, `denied`, with Azure's code.
- A button that needs a role led to **My access** without the item, so a request there could only be for the whole vault, and a role turned on there led nowhere. The item goes along: the request can be for it alone, and turning a role on leads back to it.
- **Share** was offered to people whose roles don't let them give one, who then filled in the form for a refusal. It is off, and says why, as the buttons beside it.
- **No owner** on the lists of secrets, certificates and keys shows the ones that nobody is named for.
- After a bulk change there was no way back but to the whole list, and **Cancel** on its review led there too. Both lead back to the list as it was filtered.
- A large import or bulk change could go over what Key Vault takes in ten seconds, and gave each item a second and a half to get through. It waits up to seventeen, as Key Vault asks.
- **Keyring activity** has a CSV, with the reason and the ticket that a person gave in columns of their own.
- After a mistake on **Set across environments**, **Activate**, **Revoke** or **Request access**, a sign-in led back to the form without what it was for: Set opened on the vaults of another application, and the others said that there was no such role or share. Each keeps it in its address.
- **Revoke** asked for a stronger sign-in only after the name was typed, and then lost it. It asks first, as Share does.
- An email that the email service was too busy for was tried again under the same request ID, which it answers with the same refusal, so it was given up after five minutes. The next try has a new ID.
- When a vault logs to two workspaces, one deleted and one that you can't read, **Audit** and "Used by" said that the workspace is gone. They say which role you need.
- **Disable** and **Enable** in bulk said "Already disabled" of a certificate that isn't issued yet. They say that none was issued.
- Somebody who had signed in with MFA, and then met a service that asks for an authentication context of its own, was told that signing in again won't help, though Entra had never been asked for it. It is passed on, and only one that comes straight back is a dead end.
- The audit event for a request that a Conditional Access policy or a wrong app registration stopped had `unrecognised` for its reason. It has Entra's number, such as `AADSTS53003`.
- Saving a certificate's or key's details unchanged was logged as an update. It is logged as `no_change`.
- Vault health told people with a role for secrets that they had no Key Vault role on the vault, and this and other pages sent people on a vault with access policies after a role, which does nothing there. A certificate that Key Vault can't renew passed the renewal check if its policy said to.
- Right after a delete, the list of deleted items could be empty, and the item's page say that it may have been permanently deleted. Both say that it can take a few seconds.
- `ENTRA_API_SCOPE` without its first part, or holding a Key Vault reference that wasn't resolved, only failed at each sign-in. Keyring stops at start and says what it needs.
- The **Access** page and its CSV left out people with a role on a single secret, certificate or key, without a word, though the access review sends people to that CSV for the full list. The page says how many there are, and the CSV has them.
- `access.csv` said **No** under "Can grant itself access" for a role that Keyring couldn't read. It says **Not known**.
- Somebody whose PIM eligibility starts on a later day was shown as **Eligible** on the Access page, an item's page and the access review. They say from when, and leave out one that has ended.
- The access review said "As the vault" for each item when the roles people are eligible for on single items couldn't be read. It says that they weren't.
- **My shares** left out secrets shared with a group you are in, and said that none was shared with you. They are listed, as shared with a group. It also kept listing a share of yours that somebody else had ended, and said "No end date" when PIM's dates couldn't be read.
- **My access** offered to activate and to request roles on a vault that uses access policies, where no role opens anything, and owners were emailed to grant one. The page says so, and offers neither.
- Turning a PIM role on again just after turning it off said that it was already on. Azure may still be ending it, and the page says that too. When PIM's settings couldn't be read, the pages no longer say what they are.
- Sharing with an address that two accounts have, such as a person's own and their admin account, said that nobody has it.
- Sharing named Key Vault Data Access Administrator as a role that can share. Where an organisation has PIM it can't, by its definition: Keyring asks PIM for the share, and the role may not. The page and the guides say so.
- A share, a revoke or a PIM role that Keyring's time limit cut off was logged as a plain failure, though Azure may have gone through with it, and the Sentinel rule on shares never counted it. It is logged as in doubt, and the page says to check. A share that was made is logged as made, however long the emails take.
- When Azure took a batch of audit events and its answer was lost, the batch was sent again, and **Keyring activity** and the Sentinel rules counted each event in it twice. They count it once. Deploy the Sentinel rules again.
- A vault whose log goes to a workspace that was deleted was told to try again in a minute. The page says that the workspace wasn't found.
- A report across vaults counted a workspace twice when vaults log to it in both kinds of table.
- A vault whose firewall refuses Keyring was said to need a role, in the results of **Set across environments**, a bulk change and an import. No role helps with that, and they say so.
- Home and the executive report said "No open alerts" when Defender had one on a vault that was deleted since, or that it doesn't name. They count those apart.
- **Defender alerts** said that it shows alerts closed in the last 90 days. It shows closed ones that were raised in the last 90.
- The executive report's CSV had 0 for the items, expired and old ones of vaults that couldn't be read. It has no number, or "at least" one.
- The address of an executive report had the month in it that it was made in, so a bookmark opened in January made January's report with "Dec 2026" on its cover. The month is there only when somebody typed another.
- A report with Keyring's name left off, and no other given, ended with "Prepared by Security report".
- A vault with a name like `kv-pay-prod-dr` wasn't counted as production, and was in a group of its own on **Environments**.
- With more than 8 vaults, **Environments** said that it showed the first 8 and not which it left out, which can be production. It names them.
- For somebody with a role on a secret, certificate or key and none on its vault, as a share gives, each item's page asked Azure for their list of vaults up to five times at once. That is most of what Azure answers one person in five seconds, so their next page waited. It asks once.
- **Audit** for one day that has gone by, the day that the vault's diagnostic setting changed tables, had only the events from after the change and didn't say so. It reads the other table for the rest of the day.
- An executive report's **What to do first** gave exact counts ("Replace or disable 3 expired credentials") when some vaults couldn't be read. It says "at least".
- In high contrast mode every menu item and tab had the mark of the current one, in another colour. Only the current one has it.
- A bookmarked group on **Environments** that has gone gave an empty page and CSV, as if it had no secrets.
- With seven or more vaults that never answer, Home showed no summary at all, however often it was reloaded. It shows what it could read.
- The vault list said that audit logs were off when they only go somewhere other than Log Analytics.
- An access request for one item told the owner to grant the role on the vault's **Access control** page, and led there: a role given there reaches everything in the vault. The email says to give it on that item, and leads to the vault's list of them.
- A refusal on one of an item's own pages, such as **Set new value**, could only ask for the role on the whole vault. It can ask for the item alone.
- An access request sent from **My access** was emailed as coming from somebody Key Vault had refused.
- The health email about many refused requests counted each item of a bulk change or an import, so one press of a button could be reported as a possible stolen session. A request counts once. It also led to reports that don't have what Keyring refused itself: it says where that is.
- The email that Keyring's client secret has expired went out as the day began, while the secret still worked. That day's email says that it expires today, and the next day's that it has.
- An expiry event from Event Grid was acknowledged before its email was accepted, so when the email service was down or refused Keyring, that notice was lost for good. It is acknowledged once the email is accepted, and Event Grid tries again for a day until then.
- The guides said that an email about a role or a share goes out once PIM approves it. None does, as the approval happens in Azure.
- The last expiry email of an hour said that anything more would only be in the audit log. Those emails can still come later.
- **Cancel this request**, on a certificate's page that had been open for a while, could cancel a newer request that somebody else had made. It cancels the request that the page shows, or nothing.
- The page before a certificate upload didn't say what the upload takes from the certificate it follows: automatic renewal, which Key Vault can't do for one that came from a file, and whether its private key can be read.
- **Start again**, on a check page left open after its upload or import, said that nothing was uploaded or imported.
- A bulk change to a certificate that isn't issued yet said that there was none of that name.
- A change to a certificate whose request hadn't finished was told that another change was going through, and to wait up to 5 minutes. It says that the request hasn't finished, and leads to it.
- A certificate that was requested and never issued wasn't in the vault's list, as Key Vault leaves those out unless asked. It is there now, as **Not issued yet**, so its request can be found and cancelled.
- A certificate request to be signed outside Key Vault was shown as waiting for an issuer. The page says what somebody has to do, as nobody was asked to sign it.
- A certificate that Keyring can't read was said to be not issued yet, and a damaged one in a `.pem` file not to be there.
- A key's rotation policy set in months was counted as 30 days for each, so 18 months was shown as 540 days, and a policy that Key Vault had taken could be refused when something else on the form was changed. The key's page has each time in its own words, and the form says what its number of days stands for.
- The number of days since a value was changed and its age band could disagree by a day in one row of the CSV. Both go by the calendar.
- A certificate's page waited for as long as the storage that holds write locks took to answer. It waits a second and a half at most.
- A certificate set to renew by itself said so even when the day had gone by and it hadn't. Its page says which day that was, and to check the issuer.
- When Azure had an error while Keyring read somebody's eligible roles, the page said that there was nothing to activate and to ask for an assignment. It says that the roles couldn't be read, and to try again.
- A report across vaults said "Nothing in this time range" when a vault's log had never sent an event, which reads as nobody having used it. Vaults with no event of any kind are named, on the page and in the CSV, with where to look if their diagnostic setting changed lately, and a report where every log is silent says that it can't tell what happened.
- "Copy to this vault" on a secret's page could be the row's vault or the page's. It says which, as "Copy to dev".
- The pages that ask before a delete or disable give the item's description and owner, so "ask us first" is read in time, and both name the vault.
- **Set a new value** on a Login, Database, API key or SSH key saved every field left blank as blank, so changing only the password lost the URL, the user name and the notes. The form says to type every field again, since Keyring doesn't read the current value to fill it in.
- The forms said that a secret works until the end of its expiry day. [Key Vault gives out expired secrets](https://learn.microsoft.com/azure/key-vault/secrets/about-secrets#date-time-controlled-operations), and ones that aren't active yet. They say so, and to disable a secret to stop it being read.
- On Windows, a copied value of several lines, such as a private key, stayed on the clipboard: Windows keeps its line breaks another way, so Keyring took it for somebody else's text.
- A key pasted into a one-line field of an API key or a Login was saved without its line breaks, and a long one cut short by the browser, without a word. Both are refused, with the reason.
- An expiry late yesterday, or early tomorrow, was called "today". Days are counted by the calendar, in UTC like the dates beside them, on every page and in the emails.
- The rollback page didn't say that the older version's reveal limit comes with its value, and said that you can roll forward again to a version that is disabled, which Key Vault won't read.
- A value with Windows line breaks is changed by the browser when it's shown or copied. The page says so.
- After a mistyped name, the page that asks before a share is revoked said "They will lose" the role, not who. It names them again, and the delete page still has the vault's retention period.
- A share that PIM refused for want of a role was logged as failed, not denied, and the page showed only Azure's code. PIM says it with another status than the rest of Azure. The page names the roles that can share.
- **Set across environments** can be sent only once, so when some vaults failed, going back to set those again was refused. The results have a link to a new form for just the vaults that failed.
- When Keyring's own time limit cut off a copy whose write had been sent, the page said to try again. It says that Keyring can't tell if it worked, as for any other change.
- On a phone, **My access** had its buttons out of sight and **Expiry** its dates. The date is now beside the name, on a wide screen too.
- The **Notify** and **Owner** fields say what Keyring emails those people about, or that it doesn't. A reveal limit left alone in **Set across environments** says that the one there is kept, and copying a secret says that its description, owner and notify list are among its tags.
- A secret opened with other capitals in its name was a second item under **Recently opened**, and its pin didn't show. Key Vault takes either as the same name.
- Printing a list or an access review cut off the columns past the edge of the sheet and shortened names and owners. All of both are printed, without the buttons, and with the filters that are on.
- A blank page after a reveal. Showing a secret leaves `…/reveal` in the address bar, and reloading that address, reopening the tab, or signing in again from it gave an empty 405. Any address that only takes a form now goes to the page the form is on, and the visit leaves no audit event: it was logged as an action that failed, though nobody had asked for one.
- Deleting a certificate or key said only that it could be recovered until the vault's retention period ends, though Keyring had read how many days that is. The page and the message after give the number, as they do for a secret.
- A Conditional Access policy on Key Vault itself, met only after sign-in, was called a fault in Keyring's app registration on every vault page. The page says that it is a policy, and to ask which.
- Where Key Vault wants multifactor authentication and Keyring doesn't, a page across vaults said "Sign out and in again" on each vault. Signing out lost what Entra ID had asked for, so the same rows came back. The page has a **Sign in again** link that asks for it and comes back to the same place. The same goes for a role or a share that PIM wants multifactor authentication for.
- With step-up on and a role whose PIM settings want another authentication context, confirming it's you for one lost the other, round and round. The sign-in asks for both.
- When Key Vault went on asking for multifactor authentication after a sign-in that had asked for it, the page offered **Sign in again** each time, because Azure Resource Manager had worked. Each service is judged by its own answer, and the page says who can help.
- A vault that doesn't accept the sign-in at all, such as one in another organisation, said "Your organisation wants you to sign in again", which led back to the same page. It says what it may be, and leads to another vault too.
- Entra ID being busy was called a refusal: the page said to check the app registration, and the audit log said `denied`. It is `failed`, and the page says to try again.
- Declining to give Keyring its permissions, or not being allowed to, was called "Sign-in was cancelled". The page says that the organisation has to approve Keyring.
- When Keyring's own managed identity gave no token, every page said that Entra ID couldn't be reached. It says that Keyring couldn't sign in as itself, and the audit log has `own_identity`.
- A form sent after another tab had signed out, or been sent to sign in, went without a word that nothing was saved.
- Vault owners were emailed that a PIM role had been turned on, and for how long, when it was on already and nothing had changed.
- With Entra ID down and a person's sign-in due for renewal, a page that reads from several services waited out one timeout for each in turn. They share the first one's answer.
- Audit events: an item held by another change said `WriteInProgress` and not `item_busy` when set across environments, and a renewal setting that Key Vault took but didn't keep was logged as refused by Keyring. It is `failed` with `not_applied`.
- Reloading the results of an import said "That import has expired" and to choose the file again, which would have imported it twice. It says that the form was sent already, and leads to the secrets.
- The user guides, the deployment guide, the operating procedures, the README, the developer guide, the architecture and the design chapters were read against the program and the templates, sentence by sentence, and some 140 statements corrected. Among them: email from your own domain needs `notifyDomainVerified` set to `false` for the first deployment, `stepUpMaxAge` needs the `auth_time` claim first, the test of the refusals email couldn't have sent one, and an Azure VM is replaced to change a setting.
- A session that a new sign-in took the place of ended with no audit event, and one ended to make room for another was logged as run out. `session.expired` now has the reason `replaced` or `too_many_sessions`.
- An access request's reason that held a phone number was quoted in the email, where a phone's mail app makes it something to tap. It is held back, as an address is.
- What one session keeps of a person's permissions, and what Keyring keeps of changes in doubt, had no limit.
- The audit events of a private key download and of an edit to a secret's details had no version, so after a renewal nothing said which key had left. A request that ran out of time could be logged with the reason of an earlier look-up, such as `SecretNotFound` for a secret that was there: it is `timeout`.
- On a secret's page, **Across environments** said "None" for the expiry, owner and last change of the secret in a vault that couldn't be read, or where the name belongs to a certificate. It says **Not read** and **On the certificate**.
- A bulk change, an import and **Set across environments** said "Sign in again" whenever Keyring couldn't get a token, even when Entra ID couldn't be reached or an admin had to approve Keyring first. Each says which, as do the notes on a vault that couldn't be read.
- The audit event of a new secret or certificate whose name was taken had the reason and request ID of Keyring's look-up to find out why, not of the write.
- A certificate's **Other names** said "None" when it only had a user principal name, a directory name or a registered ID. They are listed now, and a name of a kind Keyring can't read is said to be there.
- An email that Keyring was sending when it shut down was logged as `shutdown`, not sent, though Azure may have taken it. It is `gave_up_maybe_sent` now, unless no try can have reached Azure.
- The email that the audit sink has recovered could say "None were dropped" when events had been lost before the failure was noticed. They are counted from the last time that all was well.
- **Set across environments** called every conflict that Key Vault reported a deleted secret, said **Failed** with no link when the name really was held by one, and showed a bare code when a vault was too busy. Each has its own words now, and a deleted secret links to the vault's deleted secrets. **Copy to another vault** and **Import secrets** say which conflict they met too, and **New secret** keeps the form for one, but for the value, where it showed an error page.
- In Safari, drop-downs were 22 pixels tall beside fields of 35, and long names on **Environments** pushed the last vault and **Set values** out of sight.
- A page of results that was reloaded, or gone back to in Safari, sent its form again. **Set across environments** wrote every value again and a bulk change was made again, over anything others had set since, and a PIM role that had been turned off came back on. These forms, and access requests, are taken once.
- **Back** to a page that had shown a secret's value sent its form again: Safari showed the value again, with another read in the audit log, and Chrome an error page. Back goes to the secret's page.
- A watched read told nobody when the item's `notify` tag named the reader and somebody outside `KEYRING_NOTIFY_ALLOWED_DOMAINS`, and used up one of the item's four emails an hour. Addresses that Keyring may not write to don't count for either.
- After somebody approved a role, **My access** said that it was on while **Show value** and the other buttons stayed greyed out for up to five minutes. Opening My access, or being told that a role is already on, makes Keyring ask Azure again.
- **My access** offered **Activate** for an eligible role that an admin has also given outright at the same scope, which PIM can only refuse. It says **On now**.
- Uploading a `.pem` in which one certificate's last line is cut short lost the private key after it: the check said that the key belongs to the certificate, and Key Vault then refused the file.
- **Deleted secrets** and **Deleted keys** offered **Recover** and **Permanently delete** on the secret and key behind a deleted certificate, which only come back, or go, with the certificate. They are marked **Managed by a certificate** and lead to it.
- VM: while the config vault's secrets weren't there yet, `keyring.service` logged a Python stack trace every five seconds. It says which secret it couldn't read, and what to do. The service can also open only internet, resolver and local sockets, and sees no other process.
- With no file handles left, Keyring logged a warning ten times a second. It says so once a minute, with the number of tries.
- A request could get the proxy's gateway error in place of an answer, if the proxy sent it on a connection just as Keyring closed it after ten quiet seconds. App Service and Container Apps keep connections far longer than that. Each connection now carries one request.
- The alerts for a watched secret read and for a purge also came, with nobody's name, for the request without a token that Azure's SDKs send first. They don't now, and say that an attempt may have been refused.
- Terraform: the second `apply` of the `entra-app` module would have taken `api://<client ID>` off the app registration, and with it everyone's sign-in, and Event Grid's app role with it. **If you use the module, take this version before you apply again.**
- A vault named `...-non-prod` or `...-pre-prod`, with no environment tag, was taken for production: it had the production badge, counted as production in the executive report, and was left out of its application's group on **Environments**, so nothing said which secrets it lacked.
- The access review showed a secret with only a `rotation` tag, such as `quarterly`, as rotated by "quarterly" with an unknown result. It shows the tag, as the secret's own page does.
- The Sentinel rules, tried for the first time on a KQL engine and with events over time instead of one set of rows:
  - The rules that count (many reveals, denied in several vaults, forged requests, shares) missed a burst that fell across two runs: 38 reads in 49 minutes could raise nothing at a threshold of 20. They run every 15 minutes, and a burst that goes on stays in one incident.
  - The working hours rule raised an alert for each of the 100 items of a bulk change, and for what Keyring refused. It raises one for each person, action and vault.
  - The probing rule fired on one press of "Set across environments" by somebody without a role on the vaults, and on a vault's firewall. It names Azure's own refusal of a share as well as Key Vault's.
  - The audit gap rule didn't see an outage in which people only edited items, nor a call from the subnet of a private endpoint, and could fire when Keyring's row was a little later than Key Vault's.
  - `keyringOutboundIps` takes ranges as well as addresses.
- The Sentinel hunting query that puts Key Vault's log beside Keyring's reads the table chosen by `keyVaultTable`, the ones for values read and private keys downloaded leave out attempts that failed, and the packaged solution can be deployed over an earlier one.
- Two Sentinel rules compared names to the letter, though Key Vault's are the same in any case: the one for probing could count a vault twice, and the one for reads with no event could match nothing.
- Sharing a secret with somebody who has it already said only "Not shared" when PIM refused it. It says **Already shared**, how to change the end date, and that Azure takes some minutes to finish a revoke.
- **Environments** called a secret **In sync** when one of the vaults compared couldn't be read. It says **In sync where read**, on the page and in the CSV.
- Copying a secret whose only tag is its reveal limit over one with tags took the owner and every other tag off the target. The limit isn't one of the tags a copy brings: it goes with it either way.
- Nobody could stay signed in while another app on the same domain had set a cookie with a character outside ASCII in it, such as a person's name: Keyring then read none of the cookies. Each is read on its own now, and only a cookie with exactly Keyring's name is Keyring's.
- Event Grid deliveries were lost when Keyring couldn't fetch Entra's signing keys, such as just after a restart: it answered 401, which Event Grid doesn't retry. It now answers 503.
- On shutdown, audit events waiting out Keyring's own retry backoff were dropped without a last try or a log line.
- Turning a PIM role on or off that ended in a server error or a dropped connection was reported as a plain failure, although PIM may have done it. The page now says so and links to My access.
- When PIM holds a share, or its revoke, for approval, the audit log called it done, and a revoke said the share was gone while the person still had access. Both now say it waits for approval, with `reason_code` `PendingApproval`. An answer from PIM that Keyring doesn't know was called a refusal; the page now says it can't tell.
- Search didn't find a tag by its name and value together when the name has an `=` in it.
- A vault can be opened by its name on **Vaults**. Azure doesn't list a vault to people whose only role is on what's in it, such as Key Vault Secrets User, and they were told they had none.
- **Audit**, **My access** and **My shares** said a vault didn't exist when Azure only doesn't list it for you, and **Search**, **Expiry** and **Age** said nothing matched when there was no vault to look in. They say which it is, and what to ask for.
- "Can't reach this vault" says that there may be no vault with that name.
- With a vault it couldn't read, Home, the executive report, **Expiry** and **Age** counted what they had found as if that were all, so an unreadable vault could look like "0 expired". Every count says "≥" then, and a headline figure with nothing read behind it "Not read", as the Defender figure did.
- Pressing a button twice on any page that changes something showed "This item cannot be changed right now… ask an administrator to check the write coordinator", although the first press had worked. The browser sends a form once now, and without JavaScript the page says that the first press is doing it and where to check. Storage for changes in progress that can't be reached has a message of its own.
- **Set across environments** has date pickers, as every other form does, and the share and bulk forms say that their dates are in UTC.
- Between 780 and 1140 pixels wide the vault box in the top bar wrapped and ran out of it.
- A delete or purge that Key Vault never answered, and that Keyring's own time limit ended, was logged as a plain timeout, told nobody, and the page said to try again. It's logged as `outcome_unknown`, the owners are told that it may have gone through, and the page says to check first.
- An access request that went to the admins because Keyring couldn't read the vault's `keyring-owners` tag told them that the tag names nobody. The email says which it was, so they can ask an owner first. The page a request ends on says who gets it.
- **Audit across vaults** said "No refused requests in this time range" when it had read no vault's log at all. It says that nothing was read, and when some logs are missing it claims no more than the ones that were.
- The copy review said that it brings "the start and expiry dates" when there was only one of them, or none. It names what it brings, and says when the expiry date has passed. Bulk changes ask "Disable 1 secret?", not "Disable on 1 secret?", and say plainly when nothing would change.
- Uploading or creating a certificate while a request for the same name was in progress blamed a deleted certificate that wasn't there. The page says what the request is and leads to it. Names being recovered or deleted are told apart as well.
- PIM doesn't end access in its first five minutes, so revoking a share just made by mistake failed with only Azure's code to go by. The page says that the person can still read the secret, when to try again, and that disabling the secret stops them. Turning a role off too soon, and asking for one twice, are explained as well.
- "Cancel this request" could never work on a certificate request that had failed, because Key Vault only takes a request to cancel for one in progress. It is now "Remove this request", and does. One that was issued meanwhile is said to be, and cancelling one with an issuer says that the issuer may still issue it.
- The last email somebody can have within the hour says so in plainer words, and a recovered audit sink says that no event was dropped when none was.
- "1 days" and "1 months", in a certificate's renewal and wherever a setting of 1 is shown.
- **Search** showed Keyring's own secret types as `application/vnd.keyring.login+json;v=1`, where every other page says **Login**. Search and a vault's list both find them by that name now.
- The JSON report counted a credential tagged `Owner` as owned, where every page goes by the tag `owner` and shows it as having none.
- For the last day before each limit an item contradicted itself: **Active** beside "in 30 days", or "in 7 days" under **8 to 30 days**. Every page counts the days left the way it says them now.
- A key or a certificate with a start date still to come was called **Active**. Until then Key Vault won't sign, encrypt or wrap with it. It is **Not active yet**, as a secret is, and a key's page says from when. The check before an upload says when a certificate isn't valid yet.
- A vault's list of secrets and **Environments** didn't find one by its content type, as Search does. Searching for "description" found everything that has one, in Search and on **Environments**. All of them look through the same text now.
- A vault's certificate list said "1 more within 90 days" over a link that opened two, and with a search on, the tiles on **Environments** counted secrets that their links left out. Each count is now the number of rows its link opens, but for a list of secrets too long for one page, which counts the page.
- The executive report and Home rounded 399 of 400 credentials up to "100%", in the control and in the security posture score. 100% is only said when it is all of them, and 0% when it is none.
- The executive report listed "Restrict public network access" (Medium) above "Turn on Defender for Key Vault" (High). Its actions come in the order of their priorities.
- An owner tag that isn't a plain address was cut off in a list, with no way to see the rest. Its cell opens like the others.
- **Share** was offered on a secret with a reveal limit, and **Copy to another vault** on a disabled one, where each is always refused.
- An item that isn't there offered only **Try again**. It leads to the list it isn't in as well.
- A vault read in part said "you don't have a Key Vault role on it" to people who have one, gave the first reason for every kind, and Home said it had read 0 vaults above the counts it had read.
- An owner or notify tag written another way, such as without a space after the comma, was called "not plain addresses" on the edit form.
- A refused list of deleted items told people to ask for an Officer role, which lets them change and delete. Seeing deleted items needs only the role that lists the others, so that is what it names.
- Someone eligible through PIM only for an Officer role wasn't offered it on a list they couldn't read. It's offered now when the smaller role isn't there.
- **Set across environments** said that an empty owner or notify field removes what a vault has. It keeps it, and only the forms that remove one say so now.
- Refusals that trying again can't change, such as a permanent delete in a vault with purge protection, offered **Try again**. They link to what helps instead.
- When nothing of Defender's could be read, Home and the executive report still counted "0 high", and the report "at least 0 open alerts". They say it wasn't read.
- The lists of deleted items offered **Recover** to people whose roles don't allow it, where the item's own page didn't.
- **Shared with** showed an object ID in place of a name for a share PIM hadn't set up yet, and left that share out when the person had another role on the secret. **My shares** named only the first 15 people.
- **Request access** refused the people it is for: with no role on a vault Azure doesn't list it for them, and the request ended in "not found". When Key Vault shows that the vault is one of yours, the request goes to the admins.
- Someone given one secret, by a share or a role on it, was told to ask for a role on the whole vault when they opened its list. That page now opens one secret, certificate or key by its name, and links to **My shares**.
- Lists are easier to use: names are the links on **Vaults**, **Expiry** and **Age**, the last columns no longer fall off the edge at common widths, and an item's whole name opens in **Keyring activity**. **Vaults** says what audit logs being off means only when they are off somewhere.
- **Vault health** lists what to look at under each vault, in place of one long list, and leaves out the two checks it only makes for one vault at a time.
- The executive report explained its count of expired and soon to expire credentials with other numbers. Checks nobody could read say **Not read** in place of "0/0 (0%)" and "≥0". A secret tagged `rotation=quarterly` was said to be "Rotated by quarterly".
- Home and the executive report counted a credential that is both stale and has no expiry date twice under **Stale or no expiry**.
- In a window around 1024 pixels wide, **Sign out** was one letter to a line and names in lists were cut to about six letters. Names have room now, and a cell's text no longer runs into the next one, such as a reason code in **Keyring activity**.
- Home and the executive report write "1 vault" and "2 vaults" in place of "vault(s)".
- A reason that was too short was wiped from the form that asked for a better one. When the form held a value, which Keyring doesn't repeat, the page said to go back to the form but linked to the list; it links to the form now.
- **Expiry** and **Age** put every item on one page: 20 vaults of 1,000 secrets made 14.6 MB of HTML. Each group now shows its first 100, and **Show all** opens the group on its own, 100 to a page. The CSV still has everything. **Environments** and the **Access review** are paged the same way. On the age view, picking one group made the others say 0.
- Deleting, recovering or purging an item, and revoking a share, took any 200 for a yes. If something between Keyring and Azure answered with a page of its own, such as a proxy that blocks the address, Keyring said it was done and recorded a success. It now checks the answer is Azure's, and otherwise says it can't tell. Audit events answered that way counted as delivered and were lost; they are now sent again.
- **Search**, **Expiry**, **Age** and **Environments** said nothing was there when nothing could be read, and Home left out its summary without saying why.
- Posting the **Rotate** page for a key twice, or after someone else had rotated it, made another version. It now stops and says so, as the other pages do.
- When Azure turned down a token while a page was reading many vaults, Keyring asked Entra for a new one for each read. It asks once.
- A change that may have been made, because Azure gave no clear answer, was in the audit log as an ordinary failure. Its `reason_code` is now `outcome_unknown`, **Keyring activity** and the Sentinel parser show it as **Unknown**, and the Sentinel rule for shares counts such a share. One that was never sent, because another change held the item, is `item_busy` instead of `server_error`.
- A sign-in that couldn't finish because Entra didn't answer was a 400, as if the browser had sent something wrong. It is a 502 now, as at the start of sign-in.
- Cancelling a certificate request that another change was holding said it may have worked, though nothing was sent.
- A secret whose start date is after its expiry, set outside Keyring, couldn't be edited at all, not even its tags. Dates you don't touch are left alone. Saving an edit form untouched also trimmed spaces around a content type and dropped an empty description tag; it now changes nothing.
- Accessibility: help text on **Copy to another vault**, on tags a form can't show, and on the reason asked for when loosening a reveal limit wasn't tied to its fields, so a screen reader didn't read it out.
- With shared write claims (`KEYRING_WRITE_LOCK_ACCOUNT`), one failed call to Azure Storage could block an item for 5 minutes: the release after a change that went through was tried once, and a claim whose answer was lost was held by nobody. Releases are tried again, and Keyring recognises its own claim.
- `/healthz/notify` stayed at 503 after one refused email until another was sent, which on a quiet install could be days.
- An email that may have been sent could be recorded as `rejected`, a long `Retry-After` from ACS was cut to a minute, and refused calls to the Event Grid webhook counted towards the "many refused requests" notice.
- In `json` logs, lines about email had the notice's type in `kind` in place of `log`.
- A change that Key Vault answered with a server error, or lost the connection to, was reported as a plain failure ("Nothing was written there", "Failed") although it may have been made. Keyring now says it can't tell, links to where you can check, and counts it apart from what failed: on every single change, copy, import, bulk change and Set across environments. When the connection was never made nothing was sent, so the item is no longer held for 5 minutes.
- Access and the access review left out people who can let themselves in through a role other than Owner, Contributor or User Access Administrator: Role Based Access Control Administrator, Key Vault Data Access Administrator, custom roles like them and, on an access policy vault, Key Vault Contributor. The page could say nobody can grant access when someone can. They are now listed and flagged by what the role allows. A role with a data action such as `*/read` is no longer left out either.
- A certificate's Access section left out roles given on the secret or key that hold its private key, and on an access policy vault both it and the access review left out policies on secrets and keys.
- The executive report, its downloads and Home turned settings Azure didn't report into a pass (soft delete) or a warning with risk points and a remediation action (network access). They are now Unknown and counted neither way, as on Vault health, and the vault list no longer shows soft delete as On when Azure didn't say.
- The executive report page didn't say that vaults couldn't be read, and showed nothing expired there as all clear.
- A failed revoke was headed "Not shared", or "Already shared", while the access was still in place. When Azure gives no clear answer to a share or revoke, the page says so. "Shared with" now says when shares made through PIM couldn't be read, instead of calling them "Not through Keyring".
- Vault health checked on one vault could lose every result it had when the vault's lists were slow and it had many certificates or keys.
- `?vault=` on expiry, age, search and vault health didn't find a vault written in another case.
- The downloaded executive report's expiry chart had no text version, and its tables no captions or row headers.
- Searching the audit log for a person by their object ID, which is what the Access pages show, never found anything. Audit and Audit across vaults now match it (the whole ID, or part of it from 8 characters).
- Audit events, callers and Defender alerts within the same second could be listed out of order, because Azure leaves trailing zeros off a time's fraction.
- A saved comparison link for **Environments** quietly dropped a vault you can no longer see, and the CSV didn't say when a comparison stopped at 8 vaults. Both now name what was left out, and the page's links keep doing so.
- Downloading a certificate's private key from an address that wrote its name in another case failed with "Page not found".
- Saving a key's rotation policy or a certificate's renewal setting overwrote a change someone else saved after the form was opened. It now stops and asks you to open the form again, as the other edit forms do.
- **Set across environments** corrupted a pasted PEM key, because its masked box holds one line. That is now refused, and the form says so. The form also promised to write names a certificate or a typed secret holds, and showed a certificate's name as Missing, and with `KEYRING_REQUIRE_OWNER` a blank owner was refused even where every secret had one to keep.
- A certificate create refused by Keyring's own checks could be recorded as denied by Azure, when the person can't list issuers. The 64 character limit on a certificate's main name counted bytes.
- With a reveal limit set elsewhere, adding a 15th other tag got Key Vault's error page and lost the form, instead of a message on the field.
- An import file cut off in the middle of its last line end added a carriage return to the last value, and `export` followed by a tab became part of the name.
- CSV downloads guard full-width `=`, `+`, `-` and `@`, which some spreadsheets read as formulas.
- Accessibility: text box, select and filter borders are dark enough to see (they had fallen to 2.3:1 to 2.9:1; the least is now 3.4:1). A link to a field with an error no longer leaves it behind the top bar. The reason asked for when loosening a reveal limit has its error on the field. Standalone links are at least 24px tall, long button labels wrap on a small screen, and the picked environment tile and a too-long search are said as well as shown.
- A tab left open said "You have been signed out" while you were working in another tab. Tabs now tell each other when the session was used. Focus is no longer lost when the notice's button goes.
- Escape in the share picker didn't cancel a search on its way, so the list opened under an empty box.
- The Access tab said "Access and sharing" with sharing off.
- Copying onto an existing secret cleared its content type, start date, expiry date or tags when their box was ticked but the source had none, or had an expiry that had passed. The review said they would stay; now they do. A date that wouldn't fit one the target keeps is refused.
- Setting a value on a secret that already exists could wipe the rest of it. **Set across environments** and **Import secrets** wrote a new version with only what the form or file gave, so its owner, description, other tags, content type and expiry were lost and a disabled secret was turned back on. A copy onto an existing secret, and uploading a new version of a certificate, lost tags the same way. What is left blank now stays as it is, and the pages say so. An expiry that has passed isn't kept, as with a rollback.
- A `.env` line with only a comment for a value (`API_KEY= # set in prod`) was imported with the comment as the secret. It now counts as having no value.
- The Azure Policy guardrails (`infra/policy`) couldn't be deployed: one of the seven built-in policy IDs was wrong.
- Terraform, Container Apps: with a subnet, the environment had no workload profile, so Azure refused the delegated /27 the docs ask for and internal ingress couldn't be deployed. **An environment made in an undelegated /23 by an earlier version is replaced**: see `infra/terraform/README.md`. A private config vault with no subnet, and private DNS with external ingress, now stop the plan. `keep_client_secret_entry` does what `keepClientSecretEntry` does in Bicep.
- Terraform: the audit data collection rule was made in Keyring's resource group and region instead of the workspace's.
- Email from your own domain failed the whole first deployment, because Azure won't link a domain before it's verified. `notifyDomainVerified` (`notify_domain_verified`) set to `false` leaves it unlinked until you have.
- Sentinel: the audit gap and unmatched SecretGet rules counted Azure's own reads of Keyring's config vault, so a quiet night could look like a broken audit sink. Name the vault in `keyringConfigVaults`. The ASIM parser gave **Set across environments** the type `Other`; it's now `Set`.
- With `KEYRING_WRITE_LOCK_ACCOUNT`, an expired write claim was never taken over: Azure answers a claim that exists with 409, and Keyring only looked for 412. The item stayed blocked on every replica until someone deleted the blob. It now frees itself after five minutes, as documented.
- A copy, a rollback and a certificate upload went ahead even if the secret or certificate had changed since the page that asked you to confirm. They now stop and ask you to check again.
- The access review left out people who can read a certificate's private key through a role on its secret, or use it through a role on its key.
- A vault that sends its audit log to two workspaces had every event listed twice and every count doubled, on the audit pages, Used by and the access review.
- The executive report and Home didn't say when they covered only the first 100 vaults, the vault's audit CSV didn't say when it stopped at 500 events, and the across-vaults audit left out a vault whose resource group has accented letters without saying so.
- Search, expiry, age and vault health could show an item as it was for up to a minute after a change, when a read was already under way.
- Lists of role assignments past the page limit were shown as if complete. The limit is now 100 pages, and past it Keyring says it couldn't read them.
- **Shared with me** said "No end date" for a share made through PIM, and a secret's **Shared with** list still showed a PIM share that had been removed in the Azure portal.
- Stopping could lose the email about a delete, bulk change or role use whose vault owners were still being read. Keyring now waits for those reads, so it needs up to 50 seconds to stop.
- **Set across environments** recorded Azure refusing to read a secret as `refused` by Keyring, not `denied`, and wrote no event when the item was busy. It also stops starting vaults after 45 seconds, so the results always come back.
- A bulk change to a certificate Keyring had just created failed for up to an hour.
- Tag and content type limits counted bytes, so a portal tag of 90 Japanese characters blocked every edit. They now count as Key Vault does. A description set in the portal with an emoji or trailing spaces no longer blocks, or is changed by, an unrelated edit.
- The reason page lost the selection of a bulk change of more than about 60 items. **Set typed value** after setting environments was a dead link. Home's **0-30d** bar and links to groups with `&` in their name opened the wrong page, and the expiry page for one group said the others were empty.
- On a phone, the item lists and Environments were wider than the screen.
- Entra's "MFA required" codes AADSTS50072 and AADSTS50074 are now treated like the others: sign in again, with MFA.
- Terraform: the App Service stack, and the Container Apps stack without a subnet, couldn't be planned, because the provider refused their settings. More than one Container Apps replica now gets sticky sessions, as documented. `audit_required` without a workspace, and email settings without `notify_domain`, now stop the plan instead of being ignored. App Service keeps its log for 7 days when there is no workspace, and its image's registry goes in its own setting. CI now plans each stack against a mocked Azure.
- VM templates: a backslash in `reasonTicketPattern` was lost on the way to Keyring, so a pattern such as `INC\d{7}` refused every ticket.
- The templates take `clientSecretExpires`, `notifyRatePerHour`, `notifyBurstThreshold`, `notifyAuditRecipients` and `notifyOwnerOnRead`. Set by hand, these were removed by the next deployment.
- Stopping could lose audit events and email. Keyring needs up to 40 seconds to stop (20 for requests in flight, then 10 each to send queued email and audit events), but the VM unit allowed 30 and Container Apps and App Service default to about 30. The templates now give it 60: `terminationGracePeriodSeconds` (Container Apps, Bicep and Terraform), `WEBSITES_CONTAINER_STOP_TIME_LIMIT` (App Service, Bicep and Terraform) and `TimeoutStopSec` (VM).
- The `keyring listening` line now says which build is running: `version`, and the image's `image` and `commit` from `KEYRING_VERSION` and `KEYRING_VCS_REF`, which the Dockerfile set but nothing read.
- `docs/deploy.md` said the audit sink didn't work on Azure VMs; it does, with `KEYRING_MANAGED_IDENTITY_MODE=imds`. `docs/troubleshooting.md` has rows for VM start-up and IMDS tokens.
- Email: when ACS refused Keyring's managed identity (401 or 403), each email was retried for ACS's whole five-minute window, so with a role missing 1,000 queued emails took days to fail, the health email warning about it included. A refusal now gets one more try with a new token, then the email is counted as failed.
- Email: an email refused because the queue filled up still used up each recipient's hourly allowance. It is now given back.
- A read (GET) that Azure answered with 502, 503 or 504 failed the page at once. It is now tried again like a 429, honouring `Retry-After`, within the same limit of two retries and five seconds' wait. Writes are never repeated after a 5xx, since the first may have been done.
- A copied secret could stay on the clipboard: Safari and Firefox refuse a clipboard write that isn't part of a click or key press, so the clear at 30 seconds and the retry on return both failed there. A pending clear is now tried again on the next click or key press on the page. A Copy that failed also replaced the value Keyring meant to clear, so the value still on the clipboard was left there; it now changes only once the copy succeeds.
- Pinned and recently opened items stayed in the browser after an idle or absolute timeout, because only Sign out and the signed-out page cleared them. The sign-in page reached after a timeout now clears them too.
- Clear under Pinned and Recently opened left keyboard focus on the page body; it now moves to the page heading.
- Picking someone in the Share picker while a search was still waiting reopened the list and replaced "Picked ..." with the search's count.
- With the most tag rows, removing one showed Add a tag, but it did nothing, because row numbers weren't reused. Add now takes the lowest free number.
- A HEAD request with no session (link previewers, uptime probes) was treated as a form post: it lost its return path, said nothing was saved and wrote a `request.refused` event that counted toward the refusal-burst alert. It is now handled like GET.
- Email: the sender waited for each email's delivery result (up to three checks, each up to 30 seconds) before sending the next, so during a burst of expiry or activity email the last recipients heard many minutes late. Results are now checked beside the sender, up to eight at once. At shutdown an email whose result is still being checked counts as sent with its result unknown, not as dropped.
- The deleted-key page failed on a real vault: "Get Deleted Key" sends the key's `kid` inside `key`, not at the top as the list does, so Keyring couldn't read it. Both shapes are now read (#170).
- Secret values in non-ASCII text were refused below Key Vault's real limit. Key Vault allows 25,600 characters counted in UTF-16 code units, not 25 KB of UTF-8, and the create, edit, import, multi-environment and typed-secret checks now count the same way (#170).
- The access review could say "None found" for 90 days when the vault's log covered fewer: a diagnostic setting turned on last week, a workspace that keeps 30 days, or a setting changed from one Log Analytics table to the other. It now says from which day the log starts, on the page and in every empty cell, and looks in the other table for what was logged before a change. The "Used by" panel does the same for its 30 days.
- The access review CSV had no word of what a log can't show, and marked its line about what was looked at `NOT READ`. It now ends with a `LOOKED AT` row that has both.
- The access review left out people who can turn on a role given on a single secret, certificate or key (PIM eligible). They're on that item's row.
- An item's **Access** section, and "Who has access" in the access review CSV, listed people whose role can't reach that kind of item, such as Key Vault Crypto User on a secret. They're left out, and the vault's **Access** page marks such roles "(keys only)" or the like.
- The read and purge alerts in `infra/alerts/access.bicep` looked at the last 5 minutes by the time of the event, but Key Vault's log usually takes 3 to 10 minutes to arrive, so most events were never looked at. All three rules now take what arrived since the last run, up to 2 hours late. Deploy the template again to get this.
- The Sentinel rules for many reveals and for a new address, the "secret values read" hunting query and the workbook left out values read to copy a secret to another vault (`secret.copy.read`).
- `docs/sentinel.md` and the probing rule say that a page Key Vault refuses to fill writes no Keyring event, so the rule doesn't see somebody only opening vaults.
- `infra/terraform/README.md` said no secrets are in Terraform state. State holds keys of the Log Analytics workspace the Container Apps stack makes.
- The posture score left out controls that couldn't be read without saying so, which could only make it look better. Home and the executive report now say how many of the nine controls it comes from, and a high score with anything unread is "Strong where read", not a green "Strong". The report's CSV says `Not read` for such a control in place of `0/0 (0%)`.
- A vault with soft delete off added nothing to its risk, its gaps or the report's actions.
- A report of production vaults left out vaults with no environment label without a word, and other reports counted them as non-production. Both now say how many there are.
- Environment labels in other words are recognised: `Production AU`, `prod-01` and `prod_dr` are production, `non-prod` and `prod test` aren't.
- A secret's page read every secret in up to seven other vaults to show one row for each, after everything else on the page and with no time limit of its own. It now asks each vault for that one name, beside the page's other reads, for at most 5 seconds. "Set across environments" does the same for its notes.
- A vault's **Audit** page read only the table its diagnostic setting names now, so events from before the setting changed tables were missing without a word. For 7 and 30 days it looks in the other table too, and says when the vault's log starts inside the time range, on the page and in the CSV.
- With a diagnostic setting so new that its table isn't in the workspace yet, the **Audit** page showed an error from Azure, and the reports across vaults said that Azure returned one. The page shows an empty log, and the reports read the vault's other table or say that no event has arrived yet.
- "Refused requests" across vaults could be topped by requests with no caller, which every client of Azure's own SDKs starts with. They now come last, as "No caller given", with a line that says what they are.
- The steps for a new client secret could end with nobody able to sign in: App Service keeps what it read from the config vault for up to 24 hours, a restart included, so the old secret could be deleted while Keyring still used it. `docs/deploy.md` and SOPs 3 and 4 say how to have each host read a changed secret, and when the old one can go.
- Container Apps: every deployment with the Bicep template took a custom domain off the app. The new `customDomains` parameter keeps it.
- VM: the default size, `Standard_DC2as_v5`, can't run the default security type, Trusted Launch. The size now follows `securityType` (`Standard_D2as_v5`, or `Standard_DC2as_v5` for a confidential VM), and a pair Azure would refuse stops the deployment with the reason. The Packer example had the same mistake, a gallery definition Azure doesn't capture a Trusted Launch VM into, and a region without the zones its storage needs. The README says what a first run needs, how to read the log without SSH, and that a confidential VM needs an image that isn't Azure Linux.
- Admin SOPs: the leaver steps missed Key Vault roles given on a resource group or subscription and said that leaving a group takes effect within minutes, the response to a suspicious read left a stolen session working, and six named a role that can't run the deployment.
- `.env.example`: loading the file into a shell, as the README says, stopped at `KEYRING_REASON_TICKET_PATTERN` and left out every setting after it.
- Smaller corrections to the deployment, private vault, Terraform, Sentinel, alerts and developer docs, found by following each one step by step.
- Copying onto a disabled secret turned it back on without a word. The review says so, and how to keep it disabled.
- The import preview says when a row turns a typed secret, such as a Login, into a plain one, and when it goes onto a disabled secret, which stays disabled.
- **Share** and an old version's **Show value** were offered, and always refused, when only an older version had a reveal limit. The pages say so instead, and the refusal names the older version and the way out.
- A mistake in a bulk change (a mistyped count, an empty tag name, a bad address or date) lost every tick. The one field is asked for again, with the ticks kept, and so is a change the message names instead, such as Remove the owner.
- With step-up on, sharing and copying ask for the new sign-in before the form is filled in, not after, and a copy's target is still picked when you come back.
- A disabled button's role is a link to **My access**, where it can be turned on or asked for.
- A request for access past the limit of ten said that you had asked for the same thing already. A request opened from one item starts as one for that item, not the whole vault, and says that one an hour goes out for each role and vault. One for a certificate's private key tells the owners that the key is in the secret of the same name.
- A refused list sent people with only a share to **My shares**, which can't work without Reader on the vault. My shares also called any failed lookup, such as throttling, a missing role.
- A certificate that isn't issued yet no longer offers downloads, nor a disabled one its private key. The Defender page says which alerts it lists.
- The walkthroughs were followed step by step against the pages, and some 40 steps, quotes and limits that had drifted are corrected, such as where **Disable** and **Delete** are, who can ask for access, and how to find a request ID.
- With `KEYRING_REQUIRE_REASON=all`, creating a secret, setting a new value or setting one across environments without a good reason lost the whole form. The form is shown again with what was typed, bar the value, and says what else is wrong, such as a name in use. If the secret has changed since, it says that instead. A form shown again for another mistake says that the reason has to be typed again.
- Easier to read, from a review of every page: the audit list shows more of a name and the rest of a long one opens, the item lists give their owner column room, and tables that run past the edge fade there. Vault health says once what is the same in every vault. Home counts what has expired together with what expires within 30 days, apart from the next 60, and spells its counts out. "Copy here" on a secret's **Across environments** panel is "Copy to" the vault it goes to. **Download HTML report** beside the report's settings uses what is typed there, not the settings from before. The generator shows only the options for what is being made.
- The executive report ran off the right edge of the paper when it was printed or saved as a PDF, and off the screen on a phone. It fits, headings stay with what they head, and no row is split over two pages. A vault that was read in part no longer says that it wasn't read.
- Screen readers can tell the top bar's search from a page's filters, and don't meet an empty row in an item's **More** menu.
- **Expiry** and **Age** say how many in a group are disabled, which Home and the reports leave out of the same counts.
- **Step-up by age (`KEYRING_STEP_UP_MAX_AGE`) couldn't be met with the documented setup**: Entra leaves the time of a sign-in out of the ID token unless the app registration asks for it. The README and the Terraform module add the optional claim `auth_time`, and the page says when it is missing. **An existing deployment that uses the setting needs the claim added.**
- Azure Resource Manager refuses every change by someone who signed in without MFA, and says what it wants of the sign-in. Sharing and turning a role on showed a bare code, or told the person to ask for Owner. Keyring now sends them to sign in with what Azure asked for, once.
- A new Log Analytics workspace with nothing in it showed "Azure sent an answer Keyring didn't understand" in place of an empty log, and a diagnostic setting with a blank workspace, as Azure can give, counted as one.
- Access, permission hints, PIM, sharing and the audit page failed for a vault in a resource group with accented or other non-English letters in its name, which Azure allows.
- Finding people and groups to share with failed for a name with an `&` in it, and a guest was told that the app registration lacked consent.
- An event about the vault itself, such as somebody opening it in the portal, showed a subscription ID as its item in the audit list, the alert emails and the Sentinel rules.
- More of Entra's codes for a sign-in that a policy blocks are told apart from a mistake in Keyring's settings.
- **VM: Keyring couldn't be reached.** Azure Linux's own firewall lets in SSH only, so the gateway's probe timed out with nothing to see in Azure. The image and both templates open port 3000. The Packer build also stopped at a directory and at a command that Azure Linux 3 doesn't have.
- VM: the templates asked Azure to patch the VM, which it does for neither a gallery image nor stock Azure Linux 3. The VM guide says how to patch it.
- Sentinel: deploying a second time, to turn a rule on say, failed at the parsers and hunting queries.
- Alerts: the documents said to give a role to an identity the template never made, so events that couldn't be delivered could be lost. The Event Grid topic has one now.
- Terraform: a second Keyring couldn't use the same audit workspace. Set `create_audit_table = false` in it.
- A key set to rotate before it expires, with no expiry date on its current version, passed the vault health check though nothing would ever rotate it. Vault health warns, and the key's page says how to start it off.
- **Access** and the access review leave out nobody who can change the vault itself, such as Key Vault Contributor, on a vault that goes by roles: they can have it go by access policies.
- A PEM file saved on Windows, or made by OpenSSL with its "Bag Attributes", passed the preview and was then refused by Key Vault. Only its certificates and key are sent, as Key Vault wants them. A refused .pfx may have expired, which the message now says.
- On a VM, one busy answer from the managed identity service stopped sign-in. It's asked again, and a token that is still good is used meanwhile.
- Tag names on a key can be 256 characters, not 512. A vault closed by a network security perimeter passes the network check. The note on a key's expiry date says what still works after it, and the role named for seeing a rotation policy is the least that will do.

### Added
- `scripts/browsers.sh` tries what the page scripts do in Chromium, WebKit (Safari's engine) and Firefox, on the demo. The clearing of a copied value is among them: Chromium lets the page do it when the time is up, and WebKit and Firefox only once somebody clicks on the page. The README and the walkthrough said otherwise, or nothing.
- **Keys**: the list has the **Status** filter and the links to the expired, expiring and disabled ones that **Secrets** has. **Certificates** has a link to the disabled ones.
- A test that asks every route in the table with hostile addresses, queries and forms, and checks each answer: no server error, the security headers, nothing echoed as markup or into a link, and only plain names sent to Key Vault. Property tests for PFX, certificate, PEM, typed secret and connection string handling.
- The documentation was checked claim by claim against the code, and about 40 statements corrected: what step-up, reasons and required audit cover, the managed identity's storage role, parameters said not to exist, refusal codes, and what has been confirmed on a real tenant. A test now fails when a document names a source, test or template file that isn't there.
- `design.md`'s colour and contrast tables, stale since the console redesign, match the stylesheet, and a test works them out again from it.
- **Threat model** (`docs/threat-model.md`, README "Threat model"): a diagram of trust boundaries and where each threat is stopped, drawn by `tools/docs/build-threat-model.py`, and all 39 STRIDE threats with what stops them and what is left.
- **OpenSSF Scorecard workflow** (`.github/workflows/scorecard.yml`) with pinned action SHAs, minimal token permissions, SARIF upload to GitHub Code Scanning and a public Scorecard badge in `README.md`.
- **Azure VM & Confidential VM packaging (`infra/vm/`) and IMDS managed identity support**:
  - `KEYRING_MANAGED_IDENTITY_MODE=imds` in `src/config.rs` and `src/auth/assertion.rs` so Keyring can acquire managed identity tokens from Azure VM / VMSS IMDS (`http://169.254.169.254/metadata/identity/oauth2/token`, `Metadata: true`, `api-version=2018-02-01`) with full unit and integration test coverage.
  - Hardened `systemd` service (`infra/vm/systemd/keyring.service`), RAM-only tmpfs config-vault secret loader (`infra/vm/scripts/fetch-config-secrets.sh`), Packer Azure Compute Gallery builder (`infra/vm/packer/keyring.pkr.hcl` on Azure Linux 3.0 Gen2), cloud-init template, and Bicep template (`infra/vm/main.bicep`) supporting Trusted Launch and AMD SEV-SNP Confidential VMs with private-only VNet networking.
- **Enterprise Bicep & Terraform packaging**:
  - Zone redundancy (`zoneRedundant`) and App Service multi-instance ARR session affinity (`replicas`) in `infra/container-apps/main.bicep` and `infra/app-service/main.bicep`.
  - Companion Azure Policy Initiative (`infra/policy/keyvault-guardrails.bicep`) enforcing Keyring's Vault Health posture checks (RBAC, soft delete, purge protection, network isolation, diagnostics, Defender for Key Vault).
  - Modular Terraform packaging under `infra/terraform/` (`modules/config-vault`, `modules/audit-sink`, `modules/notify`, `modules/entra-app`, and enterprise stacks for `container-apps`, `app-service`, and `vm`), with `KeyringAudit_CL` column parity verified by `tests/audit_events.rs` and `terraform fmt`/`validate` enforced in CI.
- **Defender alerts** page (`/defender`, `/defender.csv`): Microsoft Defender for Key Vault's plan on each subscription, and its alerts on Key Vaults from the last 90 days, read from Resource Graph's `securityresources` table as the signed-in person. Alert text is cleaned and escaped, links are kept only when they point at the Azure portal, and an alert read that fails says so rather than showing none. Home shows how many are open and the most urgent; the executive report gets a Defender for Key Vault control, risk points per open alert, remediation actions and a Defender row in its CSV.
- Three vault health checks: **Expiring soon** (an enabled item expired or expiring within `KEYRING_EXPIRY_WARN_DAYS`, default 30), **Old values** (no new value in more than `KEYRING_STALE_AFTER_DAYS`) and **Defender for Key Vault** (plan off, or open alerts on the vault). Each vault's three lists are now read once for every check that needs them.
- `KEYRING_EXPIRY_WARN_DAYS` (1 to 365, default 30), and `expiryWarnDays` in both Bicep templates. Home and the executive report's expiring count and action follow it.
- Twelve more real-vault checklist rows in `tests/real_vault.rs` (21 in all): typed content types, value and description limits, line breaks, tag round trips, tags replaced as a whole, certificate and key Edit details, certificate tags on backing items, `created` on list calls, `managed` backing items and rotation tags. All 21 run on 22-11-2026 against a throwaway vault, and the mock Key Vault now matches every answer (#170).
- Microsoft Sentinel Content Hub V3 solution package under `Solutions/Keyring/` (ASIM parsers, 8 analytic rule YAMLs, 6 hunting query YAMLs, workbook, `mainTemplate.json` and `createUiDefinition.json`), one-click Deploy to Azure ARM template (`infra/sentinel/azuredeploy.json`), and packaging/validation scripts in `tools/sentinel/` (#301).
- A walkthrough of **Executive reports**: what each setting does, how the score and the risk are worked out, and what a report says when something could not be read.

### Changed
- **Calmer pages, with less to read.** Colour marks what needs attention and little else, headings and labels are in plain case, and shadows, side stripes and boxes inside boxes are gone. Each fact is said once on a page, and help under a field says only what its label can't.
  - **Home** shows when things expire (each bar links to its list), open Defender alerts, how many vaults meet each security control, and **Vaults to check first**. It fits one screen for most tenants.
  - **Executive reports**: the settings sit beside a live preview, and the three downloads are at the top and use what is typed, without **Update preview** first. The downloaded report has the same plain look and prints on fewer pages. The CSV and JSON name each control as they did; in the JSON, `horizon` has the **Expiry** page's six groups.
  - On environment labels, only production has a badge.
  - The preview on **Executive reports** is the report: both are drawn from one template.
  - **Vault health** says what to do a check at a time and names the vaults it is for, where it repeated the same advice under each vault. What couldn't be checked is listed last, with the reason. **Not cycled** is now **Old values**.
  - Home's expiry bars, **Expiry** and the report use the same six groups, and 8 to 30 days is red on all of them, as it is on the lists.
  - **With selected** shows only the fields the chosen change has.
  - Creating a key, a certificate or a secret has the same sections in the same order, and a key's type is at the top.
  - The tables on **Expiry**, **Age** and **Search** line up down the page. The secrets list gives its room to descriptions: dates no longer have "(12 days ago)" beside them, and "application/" is left off a content type.
  - **Access review** keeps its last two columns on screen, and dates on one line.
  - On a phone the page starts two rows higher.
- `design.md` says all this, and a test holds the stylesheet to it: type sizes and weights, no capitals, shadows only on what floats, no class without a page.
- Going from page to page is quicker, and opening several at once no longer runs into Azure's limit of 15 Resource Graph queries in five seconds. The list of vaults is kept in the session for a minute, as each vault's items are, where every page asked for it. **Vaults**, **Vault health**, **Environments**, the executive report, copying to another vault and access requests still ask each time.
- `tools/bicep/check.py` works the deployment templates out on the machine it runs on, with no sign-in, and checks what each refuses and makes. CI runs it. The Terraform stacks have a plan test for every rule.
- Faster CI and image builds: the Dockerfile builds the dependencies in their own layer, reused until `Cargo.toml` or `Cargo.lock` change (the GitHub Actions layer cache keeps no cache mounts, so every change under `src/` rebuilt all the crates); the Rust job no longer does a second, glibc release build the container job already covers; and the Terraform job shares one provider cache across its seven directories. Each Terraform root now has a committed `.terraform.lock.hcl` (providers pinned by checksum for Linux, macOS and Windows; CI runs `terraform init -lockfile=readonly`), and Dependabot proposes provider updates.
- Removed `chrono` from test dev-dependencies in favour of `keyring::dates` and standard library time helpers (#271).
- Silenced false-positive `secure-secrets-in-params` Bicep linter warning on the non-secret `passwordPolicy` parameter in `infra/app-service/main.bicep` and `infra/container-apps/main.bicep`.
- Updated `.env.example`, `SECURITY.md`, `README.md`, `docs/sentinel.md` and `docs/real-vault-checklist.md` to reflect `v1.0.0`, real-tenant test runs through 19-11-2026, and all production environment variables.
- Bumped `taiki-e/install-action` from `2.90.3` to `2.90.6` in CI (#290).

## [1.0.0] - 2026-11-21

Initial v1.0.0 release of Keyring, a self-hosted, zero-storage secrets console for Azure Key Vault built in Rust (Axum and Askama) that signs people in with Entra ID and makes every Azure call on their behalf.

### Added

#### Authentication and vault discovery
- Entra ID OpenID Connect sign-in with on-behalf-of (OBO) token exchange for Key Vault, Azure Resource Manager, Log Analytics and (when sharing is enabled) Microsoft Graph, acting strictly as the signed-in user with no stored credentials.
- Support for proving app identity via either a client secret (`ENTRA_CLIENT_SECRET`) or a user-assigned managed identity federated credential (`KEYRING_MANAGED_IDENTITY_CLIENT_ID`).
- Automatic MFA claims challenge handling when OBO returns AADSTS50076, 50078, 50079 or 50158, preventing sign-in loops (#295).
- Multi-subscription vault discovery via Azure Resource Graph, with vault-scoped URLs (`/v/{vault}/...`) for shareable links and multi-tab use (#188).

#### Secrets, certificates and keys
- Full secret lifecycle: list, reveal (hidden after 30 seconds with clipboard clearing), create, edit, set new value, view versions, roll back, enable/disable, set expiry and tags, delete, recover and opt-in purge.
- Multi-field typed secrets (`application/vnd.keyring.<type>+json;v=1`): Password, Login, Database (with SQL Server and PostgreSQL connection string builders), API key and SSH private key (#246).
- Certificate management: list, upload `.pfx` or `.pem`, download `.cer` or `.pfx` (when policy allows), create self-signed or vault-issuer certificates, cancel pending requests, edit details and configure near-expiry renewal or contact notifications.
- Key management: list, create, rotate, enable/disable, edit details and configure rotation policies; raw private key material is never exported.
- Password, GUID and API key generator.
- Cross-vault search by name, tag, description, owner or content type without reading secret values (#227).
- Reserved well-known tags (`description`, `owner`, `notify`, `keyring-reveal`, `rotation*` and vault `keyring-owners`), tag rows with vault-sourced `<datalist>` suggestions, **Owned by me** filtering (#253, #254, #255, #267, #277) and browser-local pinned and recently opened items (#240).
- Bulk updates (tags, description, owner, notify list, enabled state and expiry) across up to 100 selected items with review and per-item results (#244).
- Secret import from `.env` or CSV files (up to 500 rows / 1 MB) with name-only preview and zeroised session storage (#234), and cross-vault secret copy without displaying the value (#247).

#### Multi-environment collaboration, dashboard and executive reporting
- Multi-environment comparison and value collaboration across `dev`, `test`, `staging` and `prod` vaults without reading values, with parity CSV export and duplicate-value protection (#298).
- Enterprise console UI with single-line data tables, pill filter bars, organisation-wide Home dashboard (KPI cards, pure-SVG charts and vault risk watchlist), custom branding and Retina assets (#293, #296, #297, #298, #299).
- White-label executive report builder (`/reports/executive`) with HTML/PDF, CSV and JSON exports (#298).

#### Access governance and Keyring controls
- Optional Conditional Access step-up (`KEYRING_STEP_UP_AUTH_CONTEXT`) and sign-in freshness (`KEYRING_STEP_UP_MAX_AGE`) before sensitive actions (#235).
- Optional reason and ticket reference gate (`KEYRING_REQUIRE_REASON`, `KEYRING_REASON_TICKET_PATTERN`) for reveals or all changes (#242).
- Optional server-side password policy (`KEYRING_PASSWORD_POLICY`) including a built-in common-password check (#275), and optional mandatory owner policy (`KEYRING_REQUIRE_OWNER`) (#277).
- Per-item reveal limits via the `keyring-reveal` tag (`copy-only` or `none`), enforced server-side across all read, copy, download, import and bulk paths (#285).
- Privileged Identity Management (PIM) self-activation directly from 403 refusal pages and a **My access** view showing active, eligible, upcoming and pending roles (#245, #249).
- Email-based **Request access** workflow to vault owners when PIM is unavailable (#282).
- Opt-in per-secret sharing (`KEYRING_SHARING`, `KEYRING_SHARE_MAX_DAYS`) creating time-bound PIM or Azure RBAC Key Vault Secrets User assignments as the sharer, with Microsoft Graph person/group lookup and revocation (#289).
- Role-based permission hints on action buttons read from ARM permissions (#238).

#### Audit, compliance, lifecycle and Microsoft Sentinel
- Per-vault and cross-vault Key Vault diagnostic log views (`AZKVAuditLogs` and `AzureDiagnostics`) with accurate HTTP outcome classification and CSV export (#229, #265).
- 30-day **Used by** impact panel on item pages and change forms showing callers from Key Vault logs with explicit coverage caveats (#236, #264).
- Structured Keyring audit events (schema v1) for every action, refusal, denial and failure (#232), with optional Log Analytics Logs Ingestion API sink (`KeyringAudit_CL`), fail-closed reveal gating (`KEYRING_AUDIT_REQUIRED`) (#237) and a **Keyring activity** tab (#243, #297).
- Microsoft Sentinel content (`infra/sentinel`): ASIM Audit Event parser (`vimAuditEventKeyring`), parameterised analytic rules (disabled by default), hunting queries and workbook (#243, #289).
- Per-vault **Access** view and quarterly **Access review** page and CSV combining owners, descriptions, expiry, value age, 90-day usage, effective access and rotation status (#233, #279).
- Cross-vault **Expiry dashboard**, **Age view** (`/expiry/age`, `KEYRING_STALE_AFTER_DAYS`), rotation status display from tags (#230, #239) and **Vault health** compliance checks (#228).

#### Notifications and alerts
- Managed-identity email delivery through Azure Communication Services (`KEYRING_NOTIFY_*`) with repeatability headers, rate limiting and `/healthz/notify` (#266).
- Event Grid expiry webhook (`POST /hooks/eventgrid`) with Entra token verification, deduplication and subscription allow-list (`KEYRING_EVENTGRID_SUBSCRIPTIONS`) (#274, #280).
- Activity emails for watched-item reads, destructive/bulk actions and PIM role use (#281), access request and share emails (#282, #289), and admin health notices for audit sink degradation, refusal bursts and client secret expiry (#273).
- Azure Monitor access alert templates (`infra/alerts`) for watched reads, purges and repeated refusals (#226).

### Security
- Static musl Rust binary packaged in a distroless non-root container image (`65532:65532`, no shell, read-only root filesystem, all Linux capabilities dropped).
- `#![forbid(unsafe_code)]`, strict Content-Security-Policy, CSRF form tokens bound to the active vault, Origin validation, bounded server connections and timeouts, and in-memory session expiry sweeping.
- Supply-chain enforcement via `cargo-deny` (including explicit bans on `aws-lc-rs` and `aws-lc-sys`), `cargo-audit`, pinned CI tools and base image digests, CycloneDX SBOMs for both crates and base image, and GitHub build provenance attestations.

### Deployment
- Bicep templates for Azure Container Apps (`infra/container-apps`, supporting external and internal VNet ingress with private DNS) and Azure App Service (`infra/app-service`), plus reusable modules for Keyring's config vault, private endpoints, audit sink, ACS notifications and expiry events (`infra/modules`, `infra/alerts`, `infra/sentinel`).
- Health endpoints `/healthz`, `/healthz/audit` and `/healthz/notify`, and OCI image labels (`org.opencontainers.image.version`, `org.opencontainers.image.revision`).

### Documentation
- Docusaurus documentation site deployed to GitHub Pages (`website/`, kept separate from the Rust product and container image) (#288).
- Comprehensive README with capability matrix, machine-access guidance and full environment variable reference (#283).
- Walkthrough guides (`docs/guides/`), administrator SOPs, developer guide, formal solution design document, security architecture and controls, deployment guide, enterprise comparison and migration guide (including PDF and Word DOCX packs), architecture and Sentinel diagrams, and a real-tenant verification checklist (#284, #287, #298).

[Unreleased]: https://github.com/jusso-dev/keyring/compare/v1.0.0...HEAD
[1.0.0]: https://github.com/jusso-dev/keyring/releases/tag/v1.0.0
