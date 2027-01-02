# Keyring administrator SOPs

These standard operating procedures cover the routine and incident tasks of the people who run Keyring after it is deployed. Each one says what it is for, when to run it, who runs it and with which Azure or Entra role, what to have ready, the numbered steps and how to check the result.

Settings and template parameters are described once, in the README (Configuration) and [deploy.md](../deploy.md). The people who use Keyring have their own guide, the [walkthroughs](../guides/00-about.md).

## Rules for every SOP

- Replace each placeholder in angle brackets with your own value: `<vault>`, `<resource group>`, `<object id>`, `<subscription id>`, `<name>`, `<config vault>`, `<workspace>`. Never paste a secret value, token or key into a command you keep, a ticket or a chat.
- Keep Keyring's managed identity and app registration off user vault roles and access policies. Check inherited grants too. The templates grant the managed identity Key Vault Secrets User on the dedicated config vault. Audit delivery, mail, shared writes and private registry pulls can require other infrastructure permissions.
- Keyring's own calls (the federated credential, the audit sink and email) use its managed identity. Don't add a client secret, access key, connection string or second identity for them.
- The Event Grid webhook is protected by Event Grid's Entra token and an app role. Don't add a shared secret, a key in the URL or another way in.
- Run commands from a shell that doesn't save history, or clear it afterwards.
- Every test in Keyring runs against mock Azure services. Where a step has only been confirmed against those mocks, the SOP says "Not yet confirmed on a real tenant" and names the row in [real-vault-checklist.md](../real-vault-checklist.md). Record what you see in that row when you run it.

## Hand over a running installation

Record the following in the operations inventory. Use resource IDs and references to the protected parameter files. Leave credentials and secret values out.

- Record the tenant, subscription, resource groups, public or private address, DNS and proxy owner, and sign-in redirect URI. Identify the App Service plan and app, Container Apps environment and active revision, or VM and gallery image. Record the exact deployed digest or image version, source revision, deployment tool, replica count and last working configuration.
- Identify the Entra app registration and its client authentication method (SOP 3). The [delegated permissions](../../README.md#4-add-api-permissions) let people act as themselves. Check the incoming operator's own Reader and workspace access using SOPs 1 and 2. A user vault's roles determine the operations each person can perform.
- Match the runtime identity to its role assignments. The templates grant Key Vault Secrets User on the config vault for startup. Check only the extras in use against the table below. Record the workspace and diagnostic settings for both vault logs and Keyring's own activity, and who receives alerts.
- Have the new operator run SOP 11, locate the previous working build and talk through SOP 12 before taking over. If a resource or permission is missing, compare the actual deployment with its saved parameters and [deployment guide](../deploy.md) before changing access.

| Optional feature | Runtime identity access and purpose |
| --- | --- |
| Private registry | AcrPull on the registry to fetch the image |
| [Shared write claims](../deploy.md#concurrent-writes) | Storage Blob Data Contributor on the private `keyring-write-locks` container to coordinate writers. `writeLockAccount` defaults to empty and `replicas` to 1. Set the same account on every writer before scaling out |
| [Audit sink](../deploy.md#audit-sink) | Monitoring Metrics Publisher on the data collection rule to send events. Operators need their own Log Analytics Reader access to query them |
| [Email](../deploy.md#email) | The custom Keyring email sender role on the configured Communication Services resource to send notifications |

## Document control

| Item | Value |
| --- | --- |
| Version | 1.3 |
| Date | 31-12-2026 |
| Owner | Keyring maintainer |
| Review | After any release that changes deployment, settings or email |
| Status | Current |
| Evidence | [verification-evidence.md](../verification-evidence.md) |

## Contents

1. [Onboard a vault](#1-onboard-a-vault)
2. [Give people access, and take it away](#2-give-people-access-and-take-it-away)
3. [Rotate Keyring's client secret, or move to the managed identity](#3-rotate-keyrings-client-secret-or-move-to-the-managed-identity)
4. [Rotate the session secret](#4-rotate-the-session-secret)
5. [Set up the audit sink and confirm rows arrive](#5-set-up-the-audit-sink-and-confirm-rows-arrive)
6. [Connect Microsoft Sentinel and respond to a Keyring alert](#6-connect-microsoft-sentinel-and-respond-to-a-keyring-alert)
7. [Set up email through Azure Communication Services](#7-set-up-email-through-azure-communication-services)
8. [Set up Event Grid expiry delivery to the webhook](#8-set-up-event-grid-expiry-delivery-to-the-webhook)
9. [Turn on step-up and the reason gate](#9-turn-on-step-up-and-the-reason-gate)
10. [Turn on permanent deletes, and turn them back off](#10-turn-on-permanent-deletes-and-turn-them-back-off)
11. [Daily and weekly health checks](#11-daily-and-weekly-health-checks)
12. [Upgrade and roll back Keyring](#12-upgrade-and-roll-back-keyring)
13. [Remove Keyring](#13-remove-keyring)
14. [Run the real-tenant checklist](#14-run-the-real-tenant-checklist)
15. [Turn on sharing](#15-turn-on-sharing)
16. [Organise vaults into environment groups](#16-organise-vaults-into-environment-groups)
17. [Back up and restore Keyring and user vaults](#17-back-up-and-restore-keyring-and-user-vaults)

---

## 1. Onboard a vault

**Purpose.** Make a vault ready to use through Keyring: Azure RBAC, audit logs, people's roles through groups, and owner tags.

**When to run.** When a team asks to use Keyring with a vault, or a new vault is made.

**Who.** The vault's owner, with Owner, or User Access Administrator plus Contributor, on the vault or its resource group.

**Before you start.**

- The vault name, its resource group, and the Log Analytics workspace its audit logs should go to.
- An Entra group for each kind of access (readers, secrets officers, and so on), such as `kv-<vault>-secrets-officers`. Use groups, not people.
- The owners' addresses.

**Steps.**

1. Check the vault uses Azure RBAC. If it uses access policies, plan the move with the vault's users first, then switch it:

   ```sh
   az keyvault update -g <resource group> -n <vault> --enable-rbac-authorization true
   ```

2. Turn on soft delete (on by default for new vaults) and purge protection, unless the vault must allow permanent deletes:

   ```sh
   az keyvault update -g <resource group> -n <vault> --enable-purge-protection true
   ```

   Purge protection can't be turned off once on.

3. Send the vault's audit logs to Log Analytics:

   ```sh
   az monitor diagnostic-settings create --name keyvault-audit \
     --resource "$(az keyvault show -n <vault> --query id -o tsv)" \
     --workspace <workspace resource id> \
     --logs '[{"categoryGroup":"audit","enabled":true}]'
   ```

4. Give each group its role on the vault. For example:

   ```sh
   VAULT_ID=$(az keyvault show -n <vault> --query id -o tsv)
   az role assignment create --role "Key Vault Secrets Officer" \
     --assignee-object-id <group object id> --assignee-principal-type Group --scope "$VAULT_ID"
   az role assignment create --role "Reader" \
     --assignee-object-id <group object id> --assignee-principal-type Group --scope "$VAULT_ID"
   ```

   Pick roles from the README's role table. Give Reader too, so people see the vault in Keyring's list. Give Log Analytics Reader on the workspace to those who need the audit pages. Use PIM eligible assignments for officer roles where your organisation uses PIM.

5. Set the vault's owners:

   ```sh
   az tag update --resource-id "$VAULT_ID" --operation merge \
     --tags keyring-owners=<owner address>,<team address>
   ```

6. Ask the vault's teams to set **Owner** and **Notify** on their items in Keyring (walkthrough 03), or in bulk (walkthrough 07).

**Verification.**

- Open Keyring's **Vault health** and pick the vault: **Audit logs**, **Azure RBAC**, **Soft delete** and **Owners** pass.
- **Vaults** shows the owners and "On" under **Audit logs**.
- A member of each group can open the vault in Keyring. Role changes can take a few minutes.
- Keyring's own managed identity has no role on the vault: `az role assignment list --scope "$VAULT_ID" --assignee <Keyring identity principal id>` prints `[]`.

**A vault in another subscription.** Keyring needs no setting or redeployment for it, as long as the subscription is in the same Entra tenant. It lists each vault that the signed-in person can see, in every subscription (they need Reader on the vault or above it). Follow the steps above there, and check what else is set by subscription:

- Audit pages read the workspace that each vault's diagnostic setting names: give the people who use them Log Analytics Reader on it.
- Defender for Key Vault is turned on per subscription, and **Defender alerts** shows each one's state.
- Expiry emails: deploy `infra/alerts` for the vault (alerts.md). If you host Keyring with `expiry` yourself, add the subscription to `KEYRING_EVENTGRID_SUBSCRIPTIONS` (SOP 8).
- The guardrail policy in `infra/policy` is assigned per subscription.

A vault in another Entra tenant needs its own Keyring: one Keyring signs people in to one tenant.

---

## 2. Give people access, and take it away

**Purpose.** Add, change and remove people's access to vaults when they join, move or leave.

**When to run.** On each joiner, mover or leaver, and on each access review.

**Who.** Whoever manages the groups (Groups Administrator or the group's owner in Entra ID), or User Access Administrator on the vault for direct assignments.

**Before you start.** The person's object ID or sign-in name, and the groups for each vault.

**Steps.**

1. Joiner: add the person to the vault's groups:

   ```sh
   az ad group member add --group <group object id> --member-id <object id>
   ```

2. Mover: add them to the new groups, then remove them from the old ones:

   ```sh
   az ad group member remove --group <group object id> --member-id <object id>
   ```

3. For a leaver, first block sign-in and revoke sessions as described in [Closing access for a leaver](#closing-access-for-a-leaver). Remove them from every vault group, and remove any direct assignment. Run this in each subscription (`az account set -s <subscription>`), and look at every line: a role on a resource group or subscription reaches the vaults in it.

   ```sh
   az role assignment list --all --assignee <object id> \
     --query "[].{role:roleDefinitionName, scope:scope}" -o table
   az role assignment delete --assignee <object id> --role "<role>" --scope <scope>
   ```

4. For a leaver, remove all eligible assignments in PIM (**Azure resources**, the vault or resource group, **Assignments**).

5. For a mover, team change, credential reset or role reduction, record which access the person should keep. Remove only obsolete grants, including eligible roles. If access must end immediately, follow the containment procedure below, including the final step for returning staff.

**Verification.**

- Open **Access** on each vault in Keyring: it lists the group. Check the group's members in Entra ID. A person is listed only for a role given to them directly.
- For a leaver, run **Activity by one person** on **Audit** for the last 31 days and keep the CSV with the leaver record.

### Closing access for a leaver

Use the person's Entra object ID and tenant, including any guest identities. Record the UTC start time and assign an owner for each action. Keyring has no SCIM feed, SAML sign-in, local password or directory change listener. Disabling a user or changing their role does **not** terminate an existing Keyring session.

1. **Identity administrator.** Block sign-in in Entra and in the source directory if synchronised. Revoke sign-in sessions in Entra. Confirm both actions succeeded in the correct tenant. Follow Microsoft's [access revocation procedure](https://learn.microsoft.com/en-us/entra/identity/users/users-revoke-access). An existing application session or already issued access token can still work.
2. **Service operator.** For immediate containment, restrict ingress to responders while the identity and vault administrators work. Include private routes, old revisions and every replica. Check in-flight writes, then stop or replace **every** old process. This ends everyone's local sessions and discards pending work. A rolling restart can leave a sticky client on a live copy. Confirm no old process serves requests. Check interrupted writes before retrying them. A restart alone does not prevent a new sign-in.
3. **Access administrator.** For a leaver, remove all vault grants as in steps 3 and 4 above and remove the app assignment where applicable. For returning staff, remove only obsolete groups, roles, PIM eligibility and other grants. Verify the approved assignments remain. In both cases check nested groups, inherited grants, active and eligible PIM roles, item-level shares, vault access policies, other subscriptions and tools that reach the vault directly. Disable or replace affected credentials, including automation credentials. Reassign ownership and notification duties as needed.
4. **Vault owner.** Review Keyring, Entra and Key Vault logs for recent access, downloads, grants and pending changes. A gap in logging leaves access unknown. Rotate exposed secrets and replace affected keys or certificates under the service's recovery plan. Verify consumers switched before retiring the old credential.
5. **Incident lead.** Record each completion time, affected replicas, evidence of blocked sign-in, effective assignments and remaining exceptions. Check a pre-change test session on every route into the service using an authorised test account. A protected page must require sign-in and a stale form must make no change. Verify a fresh sign-in is refused for the disabled test identity. Never collect the leaver's cookies or password. Restore ingress only after these checks pass. Monitor for successful access after the cut-off and investigate any unexplained result.
6. **Identity administrator, returning staff only.** Once the incident lead confirms old sessions and obsolete grants are contained and any required credential reset is complete, lift the temporary sign-in block in the source directory and Entra. Verify a fresh sign-in can use approved access and cannot use the removed access. Record both results. Keep leaver accounts blocked.

| Access path | How long it can remain usable | Evidence of closure |
| --- | --- | --- |
| Browser session and server token cache | Until either session limit is reached or the process ends. **Status** shows durations. It cannot tell you when a particular session will end because activity moves the idle deadline. With the new examples the maximum is 12 hours from sign-in, even if active. A new sign-in starts a new clock. | All old processes stopped, old session refused on GET and POST, new sign-in blocked |
| Directory, Azure roles and tokens in other tools | Keyring cannot bound propagation or the lifetime of an independently issued token. Track expiry and verify denial at the resource. Local list and permission hints can remain for 60 seconds and five minutes respectively in a running session. | Check assignments and actual resource denial, including direct and inherited access. A missing row in a cached list is insufficient. |
| Open requests and links | Keyring has no persistent user socket or anonymous display link. A link back requires a live session. An accepted operation may finish, including work already sent to Azure. | Drain or stop the old processes, confirm the resulting resource state and reconcile audit records. |
| Already displayed, copied or downloaded data | No guaranteed recall time. An offline browser can retain a page. | Recover devices under agency policy, rotate credentials and verify the old credentials are retired. |

**Local drill, 1 January 2027.** Run `cargo test --locked --test integration -- leaver_ --nocapture --test-threads=1`. In one run, the Entra stand-in refused new grants while both existing sessions still answered. Starting from replacement of the in-memory router, both old cookies were refused on GET and POST by 3.55 ms and the fresh sign-in was refused by 5.35 ms. Separately, once the Key Vault stand-in returned a role denial, the next reveal returned 403 without the value in 6.81 ms while the session could still open **Status**. These are local request timings. They exclude the time to detect a departure, deploy a restart, propagate directory or role changes and expire independent tokens. Measure those separately during the agency's exercise. **Not yet confirmed on a real tenant.** Record the results in the **Leaver containment drill** row of the [real vault checklist](../real-vault-checklist.md).

### Password lockout and emergency access

**Agency's task.** Configure and test failed sign-in limits, recovery, alerts and any administrator-imposed blocks in Entra. Keyring receives the sign-in result and has no password counter or local unlock command. Its **Lock** button ends a browser session only.

Assign a named emergency identity and custodians under agency policy. Keep it out of routine use. Configure detection and alerts to the other administrators in Entra and the monitoring system. Verify they fire in an exercise. Optionally set `KEYRING_EMERGENCY_ACCOUNT_OID` (or template parameter `emergencyAccountOid` / `emergency_account_oid`) to the break-glass account's Entra object ID: Keyring then writes a dedicated `session.emergency_sign_in` audit event on sign-in, displays a `Needs action.` banner to signed-in users and on `/status` for that process lifetime, and sends a priority `health` email to `KEYRING_NOTIFY_ADMINS` when health notices are enabled. Because process state resets on restart, keep Entra ID sign-in alerting as the primary control. After use, review the logs, revoke sessions, rotate the credentials, restart Keyring once the incident closes, restore the emergency controls and retest.

---

## 3. Rotate Keyring's client secret, or move to the managed identity

**Purpose.** Replace the client secret Keyring uses to prove it is its app registration before it expires, or stop using a client secret at all.

**When to run.** Before `KEYRING_CLIENT_SECRET_EXPIRES`, when a health email says "Keyring's client secret expires soon", when someone who saw it leaves, or once to move to the managed identity.

**Who.** An owner of Keyring's app registration (or Application Administrator in Entra ID), with Key Vault Secrets Officer on Keyring's config vault. To redeploy, Owner, or User Access Administrator plus Contributor, on Keyring's resource group (every deployment sets a role assignment).

**Before you start.** With the managed identity already in use there is no client secret and nothing here applies.

**Steps to rotate the secret.**

1. In the app registration, **Certificates & secrets > New client secret**. Pick an expiry. The old secret keeps working meanwhile.

2. Put the new value in the config vault, with its expiry date:

   ```sh
   az keyvault secret set --vault-name <config vault> --name entra-client-secret \
     --value '<new value>' --expires '<expiry, such as 2027-05-01T00:00:00Z>'
   ```

3. Set `KEYRING_CLIENT_SECRET_EXPIRES` to the same date (`YYYY-MM-DD`) in your parameters, and redeploy (SOP 12, step 4), so the health emails go by the new date. A restart alone doesn't change the setting.

4. Have Keyring read the new secret. Everyone is signed out.

   - App Service keeps the old value for up to 24 hours unless it is asked to read it again:

     ```sh
     az rest --method post --url "$(az webapp show -g <resource group> -n <name> --query id -o tsv)/config/configreferences/appsettings/refresh?api-version=2022-03-01"
     az webapp restart -g <resource group> -n <name>
     ```

   - Container Apps finds the new version within 30 minutes and restarts Keyring itself. Wait for that.
   - Azure VM: `az vm restart -g <resource group> -n <name>-vm`.

5. Sign in to Keyring. Leave the old secret for a day before you delete it in the app registration, unless it was exposed: signing in works with either, so it doesn't show which one Keyring has. If sign-in stops once it is deleted, do step 4 again.

**Steps to move to the managed identity.** Follow deploy.md, "Moving an existing deployment to the managed identity": add the federated credential for Keyring's identity to the app registration, redeploy with `useFederatedCredential=true` (on Container Apps, first with `keepClientSecretEntry=true`, then again with `false`), check sign-in, then delete the client secret from the app registration and `entra-client-secret` from the config vault. Leave the app registration with delegated permissions only.

**Verification.**

- Sign-in works.
- `/healthz` says `ok`.
- With a secret: the config vault's `entra-client-secret` shows its new expiry on Keyring's **Expiry** page.
- With the managed identity: the app registration has no client secrets, and `ENTRA_CLIENT_SECRET` isn't set.

Confirmed on a real tenant (29-12-2026): sign-in with a new deployment using `useFederatedCredential = true` on Container Apps. Not yet confirmed on a real tenant: moving an existing client-secret deployment to the managed identity (`keepClientSecretEntry` two-step cutover). See "Sign-in" and "On-behalf-of" in the checklist's "Sign-in and tokens" section.

---

## 4. Rotate the session secret

**Purpose.** Replace `SESSION_SECRET`, which encrypts short-lived cookies.

**When to run.** When someone who could read it leaves, when it may have been exposed, or on your rotation schedule.

**Who.** Key Vault Secrets Officer on Keyring's config vault, and Contributor on Keyring's resource group.

**Before you start.** Pick a quiet time: the restart signs everyone out.

**Steps.**

1. Set a new value:

   ```sh
   az keyvault secret set --vault-name <config vault> --name session-secret --value "$(openssl rand -base64 48)"
   ```

2. Have Keyring read it (as in SOP 3, step 4).

**Verification.**

- `/healthz` says `ok`, and you had to sign in again.
- On App Service, the app's **Environment variables** page shows `SESSION_SECRET` as a resolved Key Vault reference.

---

## 5. Set up the audit sink and confirm rows arrive

**Purpose.** Send Keyring's own audit events to the `KeyringAudit_CL` table in a Log Analytics workspace, and give people the **Keyring activity** view.

**When to run.** Once, or when moving the table to another workspace.

**Who.** Owner, or User Access Administrator plus Contributor, on Keyring's resource group, and the same on the workspace's resource group (the template makes the table and the data collection rule there, and assigns Monitoring Metrics Publisher on the rule).

**Before you start.** The workspace's resource ID. It can be in any resource group or subscription you can deploy to.

Upgrade the table and data collection rule before updating the app. Decide which fields the workspace may retain. [Reduced audit records](../deploy.md#audit-sink) omit personal identifiers and names from new audit events. They disable the per-vault Keyring activity view and affect Sentinel rules. With reduced records, skip step 3 and verify the reveal by time, session reference and action.

**Steps.**

1. Set `auditWorkspaceId` to the workspace's resource ID in your parameters. Optionally set `auditRetentionInDays`, `auditTotalRetentionInDays` and `auditRequired`. For an archive, set `auditTotalRetentionInDays` here and never by hand on the table: each deployment writes it, and Azure deletes what is past a lower number.

2. Redeploy Keyring (SOP 12, step 4). The template makes the table, a data collection rule of kind `Direct`, and Monitoring Metrics Publisher on that one rule for Keyring's managed identity.

3. Give the people who should read **Keyring activity** Log Analytics Reader on the workspace.

4. Sign in to Keyring and reveal a test secret in a test vault.

**Verification.**

- On **Status**, check that **Last confirmed delivery** advances and **Waiting for confirmation** falls. Check each replica. Investigate any **Lost since start** against the console audit log. Earlier losses are unknown after restart.
- `/healthz/audit` shows `status=ok`, with `sent` rising.
- Compare `AuditTarget` on successive `settings.applied` events with the approved deployment record. Each startup writes a snapshot, even when unchanged. Use deployment history to identify the operator.
- Within a few minutes:

  ```kusto
  KeyringAudit_CL
  | where TimeGenerated > ago(1h) and Action == "secret.reveal"
  | project TimeGenerated, SessionRef, ActorUpn, ActorObjectId, Vault, ItemName, Outcome, WriterIdentityClientId
  ```

  shows your reveal with `WriterIdentityClientId` naming Keyring's managed identity. Full records also name you.
- With full records, the vault's audit page in Keyring has **Keyring activity**, showing the reveal.

Confirmed on a real tenant (29-12-2026): rows arriving in `KeyringAudit_CL`, the `Direct` data collection rule with no separate data collection endpoint, and the **Keyring activity** UI view. Not yet confirmed on a real tenant: degraded state on a lost role and `KEYRING_AUDIT_REQUIRED=true` blocking while degraded (see the checklist's "Deployment" section).

---

## 6. Connect Microsoft Sentinel and respond to a Keyring alert

**Purpose.** Add the parser, rules, hunting queries and workbook for `KeyringAudit_CL`, and handle an incident one raises.

**When to run.** Once SOP 5 is done and Sentinel is on for the workspace. Respond whenever an incident is raised.

**Who.** Microsoft Sentinel Contributor, Log Analytics Contributor and Workbook Contributor on the workspace's resource group. Responders need Microsoft Sentinel Responder.

**Before you start.** The workspace name, the table your vaults log to (`AzureDiagnostics` or `AZKVAuditLogs`), and Keyring's outbound IP addresses if you want the two rules that compare with Key Vault's log.

**Steps to deploy.**

1. Copy and fill in the parameters:

   ```sh
   cp infra/sentinel/main.example.bicepparam infra/sentinel/main.bicepparam
   # Edit: workspaceName, keyVaultTable, keyringOutboundIps, keyringConfigVaults
   # (Keyring's own config vault), and the enable... switches you want.
   az deployment group create -g <workspace resource group> \
     -f infra/sentinel/main.bicep -p infra/sentinel/main.bicepparam
   ```

   Every rule is created turned off unless its `enable...` parameter is `true`. Leave `enableUnmatchedSecretGet` off until its checklist row passes.

2. Check the parser with Microsoft's testers, as in sentinel.md.

**Steps to respond.**

1. Open the incident. Note the Account (object ID and sign-in name), the IP address and the rule.
2. In Keyring, run **Activity by one person** for that person, and open **Keyring activity** on the vaults named.
3. Ask the person whether it was them. If not, or for a forged request (`csrf`, `cross_site`): restart Keyring first, which ends every session in it, since a stolen one goes on working until its token runs out whatever Entra says. Then revoke their sessions in Entra ID, remove their access (SOP 2) and rotate anything they read.
4. Close the incident with what you found.

**Verification.** In Sentinel: the parsers `vimAuditEventKeyring` and `ASimAuditEventKeyring`, six hunting queries, the "Keyring audit" workbook, and the rules you turned on.

Not yet confirmed on a real tenant: every Sentinel step. See the "Sentinel:" rows in the checklist's "Deployment" section.

---

## 7. Set up email through Azure Communication Services

**Purpose.** Let Keyring send email notices, as its managed identity, through Azure Communication Services (ACS).

**When to run.** Once, before turning on any email notice.

**Who.** Owner, or User Access Administrator plus Contributor, on Keyring's resource group (the template creates a custom role and assigns it). For a custom domain, whoever manages its DNS.

**Before you start.**

- Choose `AzureManaged` (for a trial: low limits) or your own domain, such as `mail.example.com`.
- The admins' addresses, and the domains email may go to.

**Steps.**

1. Set the parameters: `notifyDomain`, `notifyTypes` (for example `health`), `notifyAdmins` and `notifyAllowedDomains`. For your own domain, also set `notifyDomainVerified` to `false` for this first deployment: Azure refuses to link a domain that isn't verified yet. Redeploy Keyring (SOP 12, step 4).

   The template makes the email resources in Keyring's resource group and gives Keyring's identity a role holding only Read and Write on the one Communication Services resource. No access key or connection string is used or output. Don't add one.

2. For your own domain: in the portal, open the Email Communication Service, the domain, **Provision domains**, and add the TXT, SPF and two DKIM records it shows, then **Verify** each. Add a DMARC record as your mail policy says. Then set `notifyDomainVerified` to `true` and redeploy. Until then Keyring runs, but its email is refused.

3. To send emails to people as well as admins, add the types you want to `notifyTypes`, separated by commas, and redeploy:

   - `access-requests`: **Request access** on the "You don't have access" page and on My access, emailed to the vault's `keyring-owners` or the admins (walkthrough 10). Keyring grants nothing.
   - `watched-reads`: an email to an item's `notify` addresses when its value is revealed, its private key downloaded, it is copied to another vault or rolled back. At most 4 an hour per item.
   - `destructive`: deletes, permanent deletes and bulk changes, to the vault's owners or the admins.
   - `role-use`: PIM roles turned on or off through Keyring, to the vault's owners or the admins, and to the admins as well for a role above the vault.

   **Set `notifyAllowedDomains` before you turn `watched-reads` on.** Anyone who can write an item's tags can put any address in `notify`, then read the item to send that address mail. With allowed domains set, Keyring emails only those domains, and only then does a watched-read email show the address the reader came from.

   To send watched-read emails to the item's `owner` as well, set `notifyOwnerOnRead` to `true` in the parameters and redeploy. Don't add `KEYRING_NOTIFY_OWNER_ON_READ` by hand: the next deployment removes it.

4. Make sure each onboarded vault has its `keyring-owners` tag (SOP 1, step 5). Without it, access requests, deletes, bulk changes and role use go to the admins.

5. Send a test health email: set `notifyBurstThreshold` to `3` and redeploy. Then open the **Delete** page of a test secret, type a wrong name and send it, four times. The admins get "Many refused requests in a short time". Set the threshold back afterwards. This is the checklist row "Health email: refusal burst link".

**Verification.**

- `/healthz/notify` shows `status=ok`, and `delivered` rises after a send.
- The email arrives from `DoNotReply@<your domain>`, subject `[Keyring] Health`, and its headers show `dkim=pass` and `spf=pass` for a custom domain.
- `KeyringAudit_CL` (if on) has a `notify.sent` row with no address in it.
- With `access-requests` on: as a test person with only Reader on a test vault, open a secret there, select **Request access** and **Send request**. The vault's owners get `[Keyring] Access request` and the test person gets their own copy. For somebody with no role on the vault at all, Azure doesn't tell Keyring who owns it, so the admins get it.
- With `watched-reads` on: put a test address in a test secret's **Notify**, reveal it, and the address gets `[Keyring] Watched item read`.

Confirmed on a real tenant on 18-11-2026: email from an Azure-managed domain, with the two-action role. Not yet confirmed: a custom domain, and the health and role use emails. See the "Email", "The two-action role is enough to send" and "Activity email:" rows in the checklist's "Deployment" section, and its "Access requests" section.

---

## 8. Set up Event Grid expiry delivery to the webhook

**Purpose.** Send a vault's near-expiry and expired events to Keyring, so Keyring emails them.

**Not with Keyring's templates.** This needs Event Grid to reach Keyring from the internet. Keyring's templates never allow that and refuse `expiry` in `notifyTypes` (threat T39, [deploy.md, Network access](../deploy.md#network-access)). For a template deployment, send expiry email with an action group instead ([alerts.md, Expiry alerts](../alerts.md#expiry-alerts)). This SOP is only for a Keyring you host yourself behind a front end that lets Event Grid through.

**When to run.** For each vault that should get expiry emails from Keyring, after SOP 7.

**Who.** For the one-off Entra steps (once per tenant): an owner of Keyring's app registration, or Application Administrator. For each vault: Contributor (or EventGrid Contributor) on the vault's resource group, and, while you create the subscription, the `AzureEventGridSecureWebhookSubscriber` app role on Keyring's service principal (removed again afterwards).

**Before you start.**

- `expiry` in `KEYRING_NOTIFY_TYPES`, and a front end of your own that lets Event Grid reach `/hooks/eventgrid` (Event Grid can't reach a private Keyring).
- Optionally a storage container for dead-lettering.

**Steps.**

1. Do the one-off Entra steps in [alerts.md](../alerts.md), "One-off Entra steps": the app role on Keyring's registration, Event Grid's service principal, and the role for Event Grid. Use placeholders such as `<Keyring's ENTRA_CLIENT_ID>`; never a secret.

2. Check whether the vault already has an Event Grid system topic, as alerts.md shows, and note its name.

3. Copy and fill in the parameters, then deploy:

   ```sh
   cp infra/alerts/keyring.example.bicepparam infra/alerts/keyring.bicepparam
   # Edit: vaultName, keyringBaseUrl, entraAudience, keyringRecipients and
   # existingSystemTopicName. Leave deadLetterContainerId empty the first time.
   az deployment group create --resource-group <vault resource group> \
     --template-file infra/alerts/main.bicep --parameters infra/alerts/keyring.bicepparam
   ```

4. Remove your own app role assignment, as alerts.md shows. Event Grid's stays.

5. Check `KEYRING_EVENTGRID_SUBSCRIPTIONS`, the list of Azure subscriptions whose vaults may send events to Keyring. Keyring's own templates refuse `expiry`, so set it yourself on the Keyring you host, with the ID of every subscription a watched vault is in:

   ```
   KEYRING_EVENTGRID_SUBSCRIPTIONS=<vault subscription id>,<another vault's subscription id>
   ```

   IDs are separated by commas, at most 50. An entry that isn't a GUID, an empty entry (such as a trailing comma) or more than 50 stops Keyring at start, naming the setting. An empty value is the same as unset: Keyring then accepts a vault in any subscription and warns at start. Don't leave it empty.

   An event from a vault in a subscription that isn't listed refuses the whole delivery with 400 and `reason_code` `subscription_not_allowed`, and Event Grid dead-letters it if a container is set. See alerts.md, "Which subscriptions may send".

**Verification.**

- The subscription `expiry-to-keyring` shows **Succeeded** in the portal.
- Keyring's audit has a `notify.webhook` event with `reason_code` `validation`.
- Set a test secret's expiry a few minutes ahead in a test vault: one email per event arrives, subject `[Keyring] Expiry: secret <name> in <vault>`, and audit shows `notify.webhook` with `queued` and a `notify.sent`.
- Keyring's start-up log has no warning that `KEYRING_EVENTGRID_SUBSCRIPTIONS` is unset.

Confirmed on a real tenant on 18-11-2026: the validation handshake and delivery. Not yet confirmed: the claims in Event Grid's token, the custom topic and the unlisted subscription. See "Event Grid delivers with Entra auth", "The claims Event Grid's token carries", "An expiry email arrives", "Which `aud` form arrives", "The `topic` a Key Vault event carries" and "A vault in an unlisted subscription is refused" in the checklist's "Deployment" section.

---

## 9. Turn on step-up and the reason gate

**Purpose.** Ask for a fresh or stronger sign-in before sensitive actions, and a reason (and ticket) before values are shown or anything is changed.

**When to run.** When your organisation decides to, usually piloted with one group first.

**Who.** Conditional Access Administrator (or Security Administrator) in Entra ID for the authentication context and policy; Owner, or User Access Administrator plus Contributor, on Keyring's resource group to redeploy.

**Before you start.** Entra ID P1 for an authentication context. The ticket pattern, if you use one, such as `(INC|CHG)[0-9]{7}`.

**Steps.**

1. In the Entra admin centre, **Entra ID > Conditional Access > Authentication contexts**, select **New authentication context**, name it (such as "Read secret values"), tick **Publish to apps**, and note its ID (`c1` to `c99`).

2. Make a Conditional Access policy targeting that context, with the grant you want (for example phishing-resistant MFA). Start it in **Report-only**.

3. Set `stepUpAuthContext` to the ID, and optionally `stepUpMaxAge` (minutes since the last sign-in). Before you set `stepUpMaxAge`, add the optional claim `auth_time` to the app registration's ID token (README, "Token configuration"). Without it nobody can meet the step-up, and every sensitive action ends at "Couldn't confirm it's you".

4. Set `requireReason` to `reveal` (values and private keys) or `all` (every change too), and optionally `reasonTicketPattern`.

5. Redeploy Keyring (SOP 12, step 4). A bad value stops Keyring at start rather than turning the check off.

6. Check the sign-in logs, then turn the policy on.

**Verification.**

- Show a test secret's value in Keyring as someone in the policy: Keyring shows **Confirm it's you**, you sign in again, and come back to the same step. Keyring's log has `step_up_required`, then `session.sign_in`, then `secret.reveal`.
- The **Value** panel asks for **Reason** (and **Ticket**). The `secret.reveal` event carries them.

These are Keyring's checks, not Key Vault's: the Azure CLI and portal aren't limited. For a hard control, also apply Conditional Access to Azure Key Vault itself.

Not yet confirmed on a real tenant: the step-up round trip. See the four "Step-up:" rows in the checklist's "Sign-in and tokens" section, and "Reason in the workspace" and "Reason and step-up together" in "Deployment".

---

## 10. Turn on permanent deletes, and turn them back off

**Purpose.** Allow **Permanently delete** in Keyring for a set time, for example to destroy secrets a policy says must go.

**When to run.** Only when a permanent delete is needed and approved. Turn it off again straight after.

**Who.** Owner, or User Access Administrator plus Contributor, on Keyring's resource group. The person deleting needs the officer role for the item.

**Before you start.** The approval, and the list of items. Vaults with purge protection can't be purged before their retention period ends, whatever Keyring allows.

**Steps.**

1. Set `allowPurge = true` and redeploy (SOP 12, step 4). Keyring's home page says "Permanent deletes are turned on for this Keyring."
2. Have the approved person delete and permanently delete each item (walkthrough 02).
3. Set `allowPurge = false` and redeploy.

**Verification.**

- The home page no longer shows the notice.
- Audit (across vaults) **Deletes, purges and recoveries** lists only the approved purges, and Keyring's events show `secret.purge`, `certificate.purge` or `key.purge` for each.
- A deleted item's page no longer has **Permanently delete**, and its old address shows **Permanent delete is turned off**. A purge form sent from a tab that was already open is refused, with `reason_code` `purge_disabled`.

---

## 11. Daily and weekly health checks

**Purpose.** Catch a failing audit sink, failing email, expiring credentials and badly set up vaults before they matter.

**When to run.** The daily checks each working day; the weekly ones each week.

**Who.** The Keyring operator. Reader and Key Vault Reader on the vaults (Keyring's config vault too), Security Reader or Reader on their subscriptions, and Log Analytics Reader on Keyring's workspace and each one that the vaults log to.

**Before you start.** Keyring's address.

**Daily steps.**

1. Open `/healthz`, `/healthz/audit` and `/healthz/notify`. Each should say `ok` (or `status=off` where not used). A 503 means degraded: follow the health email's advice, or SOP 5 or 7.
2. Read any `[Keyring] Health` email: sink failing or recovered, many refused requests, client secret expiring.
3. Open Keyring's **Expiry** page for **Expired** and **Next 7 days**, and tell the owners.

**Weekly steps.**

1. Open **Vault health** and work through **What to look at**. **Expiring soon** and **Old values** follow `KEYRING_EXPIRY_WARN_DAYS` (default 30) and `KEYRING_STALE_AFTER_DAYS` (default 365): set them, or `expiryWarnDays` and `staleAfterDays` in the Bicep parameters, to match your rotation policy.
2. Open **Defender alerts**. Any subscription showing **Off** has no threat detection on its vaults: ask whoever looks after Defender for Cloud to turn on the Key Vault plan. Triage open High and Medium alerts in Defender for Cloud.
3. Run **Refused requests** across vaults for the last 7 days, and look at anyone unexpected.
4. Check Keyring's own config vault on **Expiry**: `entra-client-secret` (if used) shouldn't be close to expiry.
5. Check the image digest is still the release you meant to run (SOP 12).
6. With sharing on (SOP 15) and no PIM licensing: open the access review (walkthrough 14) on each vault and look for **Overdue share**. Ask the sharer to revoke it, or revoke it yourself.

**Verification.** Record the date and anything found in your operations log.

Probe `/healthz/audit` and `/healthz/notify` from inside your network (both answer 503 while degraded), or alert on Keyring's logs, so a degraded state is noticed without email. Azure Monitor's availability tests come from the internet, which the templates never let in. Not yet confirmed on a real tenant: the health emails. See "Health email: audit sink failing" and "Health email: refusal burst link" in the checklist's "Deployment" section.

---

## 12. Upgrade and roll back Keyring

**Purpose.** Run a new Keyring version, and roll back cleanly to the previous pinned version if an issue appears after deployment.

**When to run.** For a security fix as soon as possible; otherwise on your change schedule. Run the rollback steps immediately if `/healthz`, `/healthz/audit`, `/healthz/notify`, or sign-in fails after an upgrade.

**Who.** Owner, or User Access Administrator plus Contributor, on Keyring's resource group (every deployment sets a role assignment), and push rights on your registry if you build the image.

**Before you start.**

- Read [CHANGELOG.md](../../CHANGELOG.md) (especially **Upgrading from 1.0.0** if upgrading from `v1.0.0`) for breaking template guards (such as mandatory `allowedIpRanges` or private ingress), changed settings, and anything that needs a Sentinel or template rerun.
- Record the currently deployed image digest (or VM Compute Gallery image version) and keep a copy of the working parameter file together with its matching template revision and audit retention settings. Record the current health counters for comparison.
- Pick a quiet time. Finish imports and certificate uploads first. A restart signs everyone out, discards previews, and can lose queued audit events or notices still waiting after the 10-second shutdown flush. Reload edit forms and check the outcome of interrupted writes before retrying.
- If `writeLockAccount` is configured for multiple replicas, drain old revisions/replicas before enabling the new version so overlapping writers do not share different build versions.

**Upgrade steps.**

1. Build and push the image by digest, or verify a published release or archive offline following [Check a Keyring delivery before import](../assurance/verify-release.md) (for a quick online digest check of a published registry image, you can also run `gh attestation verify`):

   ```sh
   gh attestation verify oci://ghcr.io/jusso-dev/keyring@sha256:<digest> \
     --repo jusso-dev/keyring \
     --signer-workflow jusso-dev/keyring/.github/workflows/release.yml \
     --source-ref refs/tags/v<version>
   ```

2. If the audit sink is enabled and `KeyringAudit_CL` gained new columns (such as `EventSequence`, `CorrelationId`, `ActorKind` and `AuditTarget`), upgrade the table schema and data collection rule **before** upgrading the app so the older DCR does not reject new batches. (The combined App Service and Container Apps Bicep stacks order the audit module before the app automatically; apply the audit module first when managing the DCR separately, on VMs or in Terraform.)

3. Set `image` to `<registry>/keyring@sha256:<digest>` in your parameters.

4. Preview, then deploy. On an Azure VM, a new image or a changed setting means replacing the VM: follow [infra/vm/README.md](../../infra/vm/README.md#changing-a-setting-or-the-image), "Changing a setting or the image", instead.

   ```sh
   az deployment group what-if -g <resource group> -f infra/<app-service or container-apps>/main.bicep -p <your parameters file>
   az deployment group create -g <resource group> -f infra/<app-service or container-apps>/main.bicep -p <your parameters file>
   ```

5. If `CHANGELOG.md` notes Sentinel rule or parser changes, redeploy `infra/sentinel/main.bicep` after upgrading Keyring.

**Rollback steps.**

Keyring has no separate vault database to migrate. Rolling back the app does not undo vault changes. Finish pending imports and certificate uploads before switching. Check interrupted writes in Azure and reconcile any undelivered audit events or email.

1. Drain writers before switching versions. Before going back to 1.0.0, run only one replica because that version ignores `KEYRING_WRITE_LOCK_ACCOUNT`. If zone redundancy requires more than one instance, plan a compatible single-instance deployment before switching traffic. Note that 1.0.0 also silently ignores `KEYRING_SESSION_IDLE_MINUTES` (relaxing idle timeout back to 60 minutes), `KEYRING_SESSION_MAX_MINUTES`, `KEYRING_AUDIT_MINIMISE` (emitting full unminimised audit records), `KEYRING_PROTECTIVE_MARKING` (dropping markings from pages, CSVs, JSON and mail), `KEYRING_EMERGENCY_ACCOUNT_OID` (stopping break-glass sign-in alerts and banners), and `KEYRING_EXPIRY_WARN_DAYS` (reverting to 30 days). On an Azure VM using `KEYRING_MANAGED_IDENTITY_MODE=imds`, `v1.0.0` **fails to start** (exit 1) because it requires `IDENTITY_ENDPOINT` and `IDENTITY_HEADER`. Rolling back to `1.0.0` also loses `/status`, `/about`, `/healthz/audit` `in_flight`/`last_confirmed`, and `KEYRING_AUDIT_REQUIRED` gating on purges and reveal-limit loosening. Check the [upgrade notes](../../CHANGELOG.md#upgrading-from-100) for all settings and behaviours the old image ignores. Keep required network restrictions and current audit retention in place throughout.
2. Restore the previous `image` (or `galleryImageId` on an Azure VM) while keeping the **current** deployment templates and security safeguards (`allowedIpRanges`, disabled `AppServiceHTTPLogs`, `customDomains`, `auditTotalRetentionInDays`, and the upgraded `KeyringAudit_CL` / DCR schema). Do **not** redeploy `v1.0.0` Bicep templates when rolling back the image, or you risk reopening public ingress, re-enabling HTTP logs, or deleting archived `KeyringAudit_CL` rows.
3. Preview the rollback with `what-if` or `terraform plan` and the adjusted parameters. Stop if the preview would remove network restrictions, lower retention or replace an unexpected resource.
   - **App Service / Container Apps:** use the same what-if and create steps as above. In Terraform, review the plan before applying it.
   - **Azure VM:** replace the VM with a compatible previous Compute Gallery image version (`galleryImageId`) that supports IMDS, keeping the existing config vault and managed identity intact.
4. If `KeyringAudit_CL` gained new columns during the upgrade, leave the table schema as-is; older Keyring builds simply omit the newer columns and Log Analytics accepts the rows. Do not lower `auditTotalRetentionInDays` during a rollback, or Azure deletes archived rows beyond the lower retention window.
5. Check `/healthz`, `/healthz/audit`, and `/healthz/notify`, sign in, and verify a vault list and secret detail page load cleanly.

**Verification.**

- `/healthz` says `ok`; sign in and open a vault, **Status** (`/status`), and **About** (`/about`, confirming package version, image version, source commit and protective marking).
- Reopen a saved item link with the same account. Check one known setting on the running site, such as a required owner on **Edit details**, without submitting a change. Compare the effective settings with the saved parameters if anything differs. The [upgrade notes](../../CHANGELOG.md#upgrading-from-100) list the new defaults and the settings 1.0.0 ignores.
- The running image's `org.opencontainers.image.revision` label (and `/about`) matches the commit you expected.
- Check `/healthz/audit` and `/healthz/notify` on each copy. An intentionally unused service returns only `status=off`. Unexpectedly off means check the deployed settings. For an enabled audit sink expect `status=ok`, `sent > 0`, `last_confirmed` populated (not `unknown`), and `in_flight=0`, and confirm delivery using SOP 5 or 7. `failed_attempts` counts failures since the process started and can stay nonzero after recovery. Investigate increases or a 503 response with SOP 11.

---

## 13. Remove Keyring

**Purpose.** Take Keyring away cleanly.

**When to run.** When Keyring is retired.

**Who.** Owners of Keyring's resource group and app registration. Involve the workspace owner if the installation uses Log Analytics or Sentinel.

**Before you start.** [Preserve local evidence](../assurance/recovery.md#1-protect-the-evidence-before-restart-or-deletion) and complete the [retirement inventory](../assurance/recovery.md#retire-the-service). Save object IDs, assignment IDs and scopes before deleting identities. Drain traffic and preserve required evidence under the retention policy. Check legal holds before deleting a table or backup.

**Steps.**

1. Delete each vault's `expiry-to-keyring` Event Grid subscription (alerts.md, the end of "Expiry emails from Keyring").
2. Retire dedicated Sentinel rules, saved searches and workbooks. Confirm that shared resources still serve their other users.
3. Preserve console logs, the VM journal where applicable and any required exports. Check the deployed audit settings before removing permissions.
   - If the audit sink was enabled, locate its Log Analytics workspace by resource ID. Confirm final ingestion, record the last delivery and preserve the audit table before retiring dedicated ingestion rules and endpoints. **Terraform:** before running `terraform destroy` on the Keyring stack, detach `KeyringAudit_CL` from Terraform state (`terraform state rm 'module.audit_sink[0].azapi_resource.audit_table[0]'`) so Terraform does not delete the table (even when the workspace lives in another resource group; the module also sets `prevent_destroy = true`).
   - If the audit sink was off, record that fact. Retirement can proceed without a workspace. Preserve any earlier audit records and separately configured diagnostic logs under the retention policy.
4. Remove dedicated role assignments and access policies, including grants outside the resource group. Remove the Event Grid app role assignment, federated credentials and consent grants. Review outstanding user shares with each vault owner.
5. If the group contains a retained workspace, archive or any shared resource, keep the group and remove only approved individual resources. Delete a dedicated group only after the records owner has authorised disposal of everything inside it. Record the config vault's soft-delete and purge-protection deadline.
6. Remove the dedicated service principal and app registration. Complete the remaining external checks in the retirement inventory.

**Verification.**

- Keyring's address no longer answers.
- Confirm absence in the correct tenant using saved object IDs. A failed lookup or an empty search by display name is insufficient.
- For each saved principal and subscription, run `az role assignment list --subscription "$SUBSCRIPTION" --all --assignee-object-id "$PRINCIPAL" --fill-principal-name false -o json`. Require a successful empty array for a retired dedicated principal. Check management groups separately. [Deleting an identity can leave grants behind](https://learn.microsoft.com/en-us/azure/role-based-access-control/role-assignments). Missing read rights leave this check open.

---

## 14. Run the real-tenant checklist

**Purpose.** Confirm on a real tenant and real vaults what Keyring's tests only check against mock Azure services.

**When to run.** After the first deployment, after any release that changes sign-in, Azure calls, deployment or email, and before relying on a feature marked "not yet confirmed on a real tenant".

**Who.** An administrator with a test tenant or test resource group: Key Vault Administrator on two test vaults, Reader on their resource group, and the roles each section asks for (PIM needs Entra ID P2 or Governance).

**Before you start.**

- Two test vaults: one Standard with soft delete and no purge protection, one with purge protection. Nothing in them that matters: some rows delete, purge or disable.
- Test people: one with each role the rows name.

**Steps.**

1. Open [real-vault-checklist.md](../real-vault-checklist.md) and pick the sections you need.
2. For each row, do what it says and compare with "Expected".
3. Write the result in the row's **Result** column: `ok`, or what Azure actually did. Keep tenant IDs, object IDs, names and messages that identify your tenant out of it.
4. Where a result differs, open an issue naming the row, and change the mock in `tests/support/` to match, with a test.
5. Add a line to **Record of runs** with the date (DD-MM-YYYY), who, the Keyring commit and notes.
6. Run the automated rows where you can (see [real-vault-automation.md](../real-vault-automation.md)).
7. Delete and purge the test vaults afterwards.

**Verification.** The rows you ran have a result, and a pull request with the updated checklist (and any mock fixes) is open.

---

## 15. Turn on sharing

**Purpose.** Let people share one secret with a colleague or a security group until a date, from the secret's page (walkthrough 16).

**When to run.** When your organisation decides people may share single secrets through Keyring. Pilot it on a test vault first.

**Who.** An owner of Keyring's app registration and a Privileged Role Administrator (or Global Administrator) in Entra ID to grant admin consent; Owner, or User Access Administrator plus Contributor, on Keyring's resource group to change its settings; Microsoft Sentinel Contributor on the workspace for the alert rule.

**Before you start.**

- Know whether your tenant has Entra ID P2 (PIM). It decides whether shares end by themselves (see below).
- Decide the longest a share may last, from 1 to 365 days. The default is 30.
- Turn on step-up and the reason gate first (SOP 9), so a share needs the same confirmation and reason as a reveal.

**What a share is.** Keyring gives the person or group the Key Vault Secrets User role on that one secret, as the person sharing, with their own token. Only someone Azure lets create a role assignment on the secret can share: Owner, User Access Administrator, or Key Vault Data Access Administrator (which can be limited by a condition to assigning only Key Vault Secrets User). Where your organisation has PIM (Entra ID P2), Key Vault Data Access Administrator isn't enough: Keyring asks PIM for the share, which that role can't. Keyring's managed identity makes no assignment and needs no new permission. Azure holds the assignment or PIM request. Configured audit destinations can retain share events.

- **With PIM licensing**, a share is a PIM assignment with an end date, and Azure removes the access at the end of that day.
- **Without PIM licensing**, Keyring makes a plain role assignment. Azure does NOT remove it on the end date. Keyring shows it as **Overdue** on the secret's **Shared with** section and in the access review until someone revokes it.
- **When a PIM setting refuses the request** (multifactor sign-in, a shorter time, a ticket), the share is refused. There is no fallback to a plain assignment.

**Steps.**

1. In Keyring's app registration, open **API permissions > Add a permission > Microsoft Graph > Delegated permissions**, and add `User.ReadBasic.All` and `GroupMember.Read.All`. Or run:

   ```sh
   az ad app permission add --id <Keyring's ENTRA_CLIENT_ID> --api 00000003-0000-0000-c000-000000000000 \
     --api-permissions <User.ReadBasic.All permission id>=Scope <GroupMember.Read.All permission id>=Scope
   ```

2. Select **Grant admin consent for** your tenant. `GroupMember.Read.All` needs admin consent. Keyring calls Graph as the signed-in person, so they find only who they could find themselves. Without consent, the picker says so and people can't be picked.

3. Set `sharing` to `true`, and `shareMaxDays` if you want other than 30. To email the person shared with and the sharer, add `shares` to `notifyTypes`. Then redeploy (SOP 12, step 4). A setting added by hand is removed by the next deployment.

   A `KEYRING_SHARE_MAX_DAYS` outside 1 to 365 stops Keyring at start.

4. Recommended: check step-up (`stepUpAuthContext` or `stepUpMaxAge`) and `requireReason` (`reveal` or `all`) are set (SOP 9). Sharing then asks for the same confirmation and reason as a reveal.

5. Turn on the Sentinel rule `rules/shares.kql` (SOP 6): set `enableShares = true`, and optionally `shareThreshold` (default 5) and `shareWindowMinutes` (default 60), and redeploy `infra/sentinel`. It alerts on a share to a guest account, or more than `shareThreshold` shares by one person in the window. It needs the audit sink (SOP 5).

6. Tell the vault owners: without PIM licensing, shares stay until revoked. Add a check for **Overdue** shares to the access review (walkthrough 14) and the weekly checks (SOP 11).

**Verification.**

- A secret's page on an RBAC vault has **Share** and a **Shared with** section. A vault on access policies has no **Share**.
- As a test person with User Access Administrator on a test vault, share a test secret with a second test person until tomorrow. The page says which way it was made. In the portal, the secret's **Access control (IAM)** shows one Key Vault Secrets User assignment at the secret's scope.
- The second person can read the value. After **Revoke**, they can't (Azure can take a few minutes).
- Keyring's audit has `share.grant` and `share.revoke`, and `KeyringAudit_CL` (if on) has the same.
- As someone with only Key Vault Secrets Officer, a share is refused naming the roles that can share.

Not yet confirmed on a real tenant: every sharing step, including the PIM end date, the plain fallback, revoke, the Graph search with and without consent, and the guest alert. See the "Sharing a secret" section of [real-vault-checklist.md](../real-vault-checklist.md).

---

## 16. Organise vaults into environment groups

**Purpose.** Tag each workload's Key Vaults (`dev`, `test`, `staging`, `prod`) so Keyring's **Environments** matrix and **Across environments** panel group them automatically in promotion order.

**When to run.** When onboarding a workload with multiple environments, or migrating folders from Delinea Secret Server onto per-environment Key Vaults.

**Who.** The vault or resource group owner (Contributor or Tag Contributor on each vault).

**Before you start.**

- The list of Key Vault resource IDs for one workload (for example `kv-payments-dev`, `kv-payments-test`, `kv-payments-prod`).
- The agreed workload name (e.g. `payments`) and environment names (`dev`, `test`, `uat`, `staging`, `preprod`, `prod`, `dr`).
- Separate Entra ID security groups per environment so non-production officers do not hold standing write access in production.

**Steps.**

1. Tag each vault with its workload group and environment label:

   ```sh
   for pair in "kv-payments-dev:dev" "kv-payments-test:test" "kv-payments-prod:prod"; do
     vault="${pair%%:*}"
     env="${pair##*:}"
     VAULT_ID=$(az keyvault show -n "$vault" --query id -o tsv)
     az tag update --resource-id "$VAULT_ID" --operation merge \
       --tags app=payments env="$env"
   done
   ```

   Keyring also recognises `keyring-group`, `application`, `service`, `workload` and `system` for the group, and `keyring-env`, `environment` and `stage` for the environment. Vaults following `<prefix>-<env>` naming are grouped automatically even before tags are added.

2. Verify least-privilege RBAC across the environments:
   - Grant the engineering team **Key Vault Reader** (names and properties only) across `dev`, `test` and `prod` so they can spot missing or drifting secrets in **Environments** without viewing production values.
   - Grant **Key Vault Secrets Officer** directly on `dev` and `test`, and as a **PIM eligible** role (with approval) on `prod`.

3. Ask the workload owner to review parity in Keyring's **Environments** page (`/environments`) and archive a baseline **Download CSV** parity report.

**Verification.**

- **Vaults** shows the **Environment** badge on each vault (`prod` highlighted).
- **Environments** displays the workload tab with vaults ordered `dev` -> `test` -> `prod`.
- Opening any secret in `kv-payments-dev` shows the **Across environments** panel with `kv-payments-test` and `kv-payments-prod`.
- A developer without `prod` Secrets Officer who uses **Set across environments** sees `dev` and `test` succeed and `prod` cleanly reported as **Refused** with a link to **My access**.

---

## 17. Back up and restore Keyring and user vaults

Use the [single-server exercise](../assurance/recovery.md) to practise interruption, recovery and version reconciliation before testing your installation.

**Purpose.** Protect Keyring's configuration and audit history, and recover user vault items or rebuild Keyring after accidental deletion or regional failure.

**When to run.** Back up configuration on every deployment change; test a restore drill at least once before go-live and annually thereafter.

**Who.** Keyring operator (**Contributor** + **User Access Administrator** on Keyring's resource group, plus on the audit workspace's resource group when the audit sink is enabled, and **User Access Administrator** on any private ACR or `writeLockAccount` storage account); Entra app registration owner or **Application Administrator** (for federated credentials or client secrets); vault owner (**Key Vault Administrator**, or the item-specific **Key Vault Secrets Officer**, **Key Vault Crypto Officer**, or **Key Vault Certificates Officer** roles) for user vault backups.

**What does and does not need backing up.**

| Asset | Stored where | Backup approach |
| --- | --- | --- |
| Active Keyring sessions and transient runtime state | Process RAM only | None; after a restart or host loss, users sign in again. Pending certificate uploads and secret imports in progress, unflushed audit sink rows (up to 10,000 events if the sink was degraded), queued emails not yet accepted by ACS, the 24-hour Event Grid dedupe cache (one duplicate expiry email may follow a rebuild), in-memory rate-limit, refusal-burst and anonymous-audit omission (`anonymous_audit`) counters, the in-memory emergency break-glass sign-in banner and count (`emergency_used`), single-replica local write claims, and client-secret expiry reminder step state are lost and start fresh on the rebuilt host |
| Keyring IaC templates, Bicep `.bicepparam` or Terraform `.tfvars` | Private ops Git repo (no secrets) | Version control; commit every setting change |
| Entra app registration (redirect URIs, delegated permissions, optional `auth_time` claim, `appRoles`, `signInAudience`, federated credential subjects) | Entra ID | Export non-secret manifest (`az ad app show --id <clientId>`) and federated credentials (`az ad app federated-credential list --id <clientId>`), or manage in Terraform (`infra/terraform/modules/entra-app`) |
| Keyring config vault secrets (`session-secret`, optional `entra-client-secret`) | Config Key Vault (soft delete 90 days + purge protection) | Re-generatable at restore (`openssl rand -base64 48` for `session-secret`; new client secret or federated credential in Entra); never export plaintext values to disk |
| Keyring audit trail (`KeyringAudit_CL`) | Log Analytics workspace | Configure `auditRetentionInDays` + `auditTotalRetentionInDays` (up to 12 years archive) or Azure Monitor continuous export to immutable storage |
| User secrets, certificates and keys | User Azure Key Vaults | Soft delete + purge protection (90 days), plus `az keyvault secret/key/certificate backup` encrypted blobs (restorable only within the same Azure subscription and geography) |

**Backup steps.**

1. Commit your Bicep parameters or Terraform `.tfvars` (with no secrets) and record the running image digest in your private operations repository.
2. Export non-secret snapshots of the Entra app registration and its federated identity credentials:

   ```sh
   az ad app show --id <clientId> --query '{displayName:displayName,signInAudience:signInAudience,identifierUris:identifierUris,web:web,api:api,appRoles:appRoles,optionalClaims:optionalClaims,requiredResourceAccess:requiredResourceAccess}' > entra-app-snapshot.json
   az ad app federated-credential list --id <clientId> > entra-federated-credentials.json
   ```

3. For user vaults that require offline point-in-time recovery beyond soft delete, back up items as Azure-encrypted blobs (never decrypted locally):

   ```sh
   az keyvault secret backup --vault-name <vault> --name <secret> --file <secret>.blob
   az keyvault key backup --vault-name <vault> --name <key> --file <key>.blob
   az keyvault certificate backup --vault-name <vault> --name <cert> --file <cert>.blob
   ```

   Store `.blob` files in an access-controlled storage account in the same Azure geography.

**Restore steps.**

If only the server failed, follow [server replacement](../assurance/recovery.md#2-choose-the-recovery-path). Keep surviving identities and vaults. Preserve the journal before deleting a VM.

1. **Rebuilding Keyring itself** (resource group lost or new region):
   - Choose a fresh `configVaultName` (a deleted purge-protected config vault reserves its old name for 90 days).
   - After creating the fresh RBAC-enabled config vault, grant yourself **Key Vault Secrets Officer** on that config vault before running `az keyvault secret set` (as in [deploy.md step 4](../deploy.md#4-set-the-secrets)), and remove your own grant afterwards if no longer needed. If `configVaultPrivateEndpointSubnetId` is set, run `az keyvault secret set` from inside that VNet (public access on the config vault is disabled).
   - **Terraform with an existing audit workspace:** set `create_audit_table = false` so Terraform points the new DCR at the surviving `KeyringAudit_CL` table instead of attempting to recreate it.
   - **Container Apps:** temporarily override `customDomains` to `[]` (old environment `certificateId` values are invalid in a new environment), run the two-step deploy from [deploy.md](../deploy.md#3-deploy) — first with `configOnly=true`, then set a fresh random `session-secret` (`openssl rand -base64 48`), grant `AcrPull` (if private ACR) and add a federated identity credential for the new managed identity's `principalId` on the Entra app registration (or set a fresh `entra-client-secret`), then deploy again with `configOnly=false`. Re-bind your custom domain and certificate in the new environment, then restore `customDomains` in parameters.
   - **App Service:** deploy `infra/app-service/main.bicep`, set `session-secret` in the new config vault, grant `AcrPull` (if private ACR) and configure the federated credential (or `entra-client-secret`), then refresh Key Vault references and restart the app ([Making Keyring read a changed secret](../deploy.md#making-keyring-read-a-changed-secret)).
   - **Azure VM:** confirm the Compute Gallery image version is replicated to the target region (`replication_regions` in `infra/vm/packer/keyring.pkr.hcl`), deploy `infra/vm/main.bicep`, set `session-secret` in the new config vault, configure the federated credential (or `entra-client-secret`), and confirm `keyring.service` starts cleanly via IMDS.
   - **Shared write-lock storage (`writeLockAccount` set):** grant **Storage Blob Data Contributor** on `<writeLockAccount>/blobServices/default/containers/keyring-write-locks` to the rebuilt managed identity's `principalId` (and allow the new subnet/IP on the storage firewall), otherwise reads succeed while every write fails closed with HTTP 503.
   - **Custom email domain (`notifyDomain` other than `'AzureManaged'`):** override `notifyDomainVerified=false` (Terraform `notify_domain_verified = false`) on the first deploy, add the new domain's DNS verification/SPF/DKIM records, then redeploy with `true`.
   - **Sentinel (`infra/sentinel/main.bicep`):** update `keyringConfigVaults` with the new `configVaultName` (and `keyringOutboundIps` if outbound IPs changed) and redeploy so the audit-gap and unmatched-read analytic rules do not raise false alerts.
   - Update custom DNS and reverse proxy targets if the host address changed. [Verify recovery](../assurance/recovery.md#3-verify-recovery-before-admitting-traffic), including sign-in and a controlled write.
   - For federation, compare the saved and current managed identity `principalId` values. Keep the credential if unchanged. If either ID is unknown, stop and confirm with the identity owner. Only if the IDs differ, the replacement works and no remaining installation needs the old identity, remove the credential whose subject matches the retired principal ID.
2. **Restoring a deleted user vault item:**
   - Within the vault's soft-delete window (7 to 90 days): recover directly in Keyring under **Deleted secrets / certificates / keys**, or via CLI:

     ```sh
     az keyvault secret recover --vault-name <vault> --name <secret>
     az keyvault key recover --vault-name <vault> --name <key>
     az keyvault certificate recover --vault-name <vault> --name <cert>
     ```

   - From an encrypted backup blob (if the item was purged or moved to a new vault in the same subscription and geography):

     ```sh
     az keyvault secret restore --vault-name <target-vault> --file <secret>.blob
     az keyvault key restore --vault-name <target-vault> --file <key>.blob
     az keyvault certificate restore --vault-name <target-vault> --file <cert>.blob
     ```

     `restore` fails with **409 Conflict** if an active or soft-deleted item of the same name already exists in `<target-vault>`. Restoring a certificate `.blob` automatically restores its backing key and secret; do not restore the backing key or secret separately.

**Verification.**

- Run a restore drill against a throwaway vault: back up a test secret, delete and purge it, restore from the `.blob` file, and confirm Keyring displays its versions, tags, and value unchanged.
- Confirm Keyring's rebuilt instance passes `/healthz` (`200 ok`), a full sign-in, a vault read, **and one controlled write in a test vault** (verifying `writeLockAccount` when enabled) without any manual portal edits.
- If the audit sink is enabled, verify `/healthz/audit` returns `HTTP 200` with `status=ok`, `sent > 0`, `last_confirmed` populated (not `unknown`), `in_flight=0`, and `dropped_protected=0` (with `failed_attempts` and `dropped_rejected` not increasing), and confirm the test write's `event_id` lands in `KeyringAudit_CL` before admitting traffic. Also verify `/healthz/notify` (`status=ok` or intentionally `status=off`).
