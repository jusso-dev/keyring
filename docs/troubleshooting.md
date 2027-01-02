# Troubleshooting

Most problems show a plain message in Keyring that says what's wrong and who to ask. This page goes a little further.

## Starting up

| What you see | What to do |
| --- | --- |
| `Keyring can't start: missing environment variables` | Set the listed variables. Locally, load `.env` into your shell first (`(set -ae; . ./.env; exec cargo run)` so syntax or quoting mistakes stop startup). In Azure, check the app settings and that the config vault secrets exist |
| `KEYRING_... isn't a setting Keyring has, so it does nothing`, a warning in the log | The name is misspelt, or belongs to another version. Until it's put right, whatever it was meant to turn on is off |
| `SESSION_SECRET is not valid` | Use at least 32 random characters with at least 8 distinct characters, for example `openssl rand -base64 48`. Placeholders, repeated characters, and unresolved App Service Key Vault references are refused |
| `ENTRA_CLIENT_SECRET is not valid` | Replace the placeholder value with your app registration's client secret **Value**, or unset `ENTRA_CLIENT_SECRET` to use `KEYRING_MANAGED_IDENTITY_CLIENT_ID` |
| `KEYRING_STALE_AFTER_DAYS is not valid` | Use a whole number of days from 1 to 3650, such as `365`. Leave it unset for the default, 365 |
| `KEYRING_EXPIRY_WARN_DAYS is not valid` | Use a whole number of days from 1 to 365, such as `30`. Leave it unset for the default, 30 |
| `KEYRING_LOG_LEVEL is not valid` | Use `error`, `warn`, `info`, `debug` or `trace`. `off` and filter strings such as `info,keyring=trace` are refused |
| `KEYRING_LOG_FORMAT is not valid` | Use `text` or `json` |
| `KEYRING_STEP_UP_AUTH_CONTEXT is not valid` | Use the authentication context's ID, `c1` to `c99`, from Entra ID, Conditional Access, Authentication contexts |
| `KEYRING_STEP_UP_MAX_AGE is not valid` | Use a whole number of minutes from 1 to 720 |
| "Couldn't confirm it's you" after signing in again | Entra let the sign-in through without the authentication context. Check the context is published to apps and that a Conditional Access policy targets it. If the page says that Entra ID didn't say when you signed in, add the optional claim `auth_time` to the ID token (README, app registration step 3). See [deploy.md](deploy.md#step-up-before-sensitive-actions) |
| `KEYRING_TRUSTED_PROXY_HOPS is not valid` | Use a whole number from 0 to 8. 1 on App Service or Container Apps. See [deploy.md](deploy.md#client-address) |
| Every audit event has the same `client_ip` | That is the platform's front end. Set `trustedProxyHops` (`KEYRING_TRUSTED_PROXY_HOPS`) to 1. See [deploy.md](deploy.md#client-address) |
| App Service shows a Key Vault reference error on the settings page | The managed identity can't read the config vault. Check it has Key Vault Secrets User on the config vault, and that the vault is reachable (private endpoint and DNS if public access is off) |
| `/healthz` doesn't answer | Check the container logs ([where they are](deploy.md#where-they-go)). App Service needs `WEBSITES_PORT=3000`, which the template sets |
| A setting you added in the portal is gone after a deployment | The templates list every setting. Use the `apiScope` and `logLevel` parameters instead (see [deploy.md](deploy.md#parameters)) |
| Internal Container Apps: the address doesn't resolve or times out from the VNet | The environment's default domain needs a private DNS zone with a wildcard record for its `staticIp`. See [deploy.md](deploy.md#internal-container-apps) |
| VM: `keyring.service` fails before Keyring starts, in `fetch-config-secrets.sh` | On a first run, the secrets aren't in the config vault yet: see [infra/vm/README.md](../infra/vm/README.md#first-run). Otherwise read the log with `az vm run-command invoke -g <rg> -n <name>-vm --command-id RunShellScript --scripts "journalctl -u keyring --no-pager \| tail -50"`. `KEYRING_CONFIG_VAULT_URI` and `KEYRING_MANAGED_IDENTITY_CLIENT_ID` must be set in `/etc/keyring/keyring.env`; the identity must be attached to the VM and have Key Vault Secrets User on the config vault; the vault must be reachable from the VM's subnet (private endpoint and DNS) |
| VM: Keyring stops at start with "KEYRING_MANAGED_IDENTITY_CLIENT_ID is not valid: needs IDENTITY_ENDPOINT" | Set `KEYRING_MANAGED_IDENTITY_MODE=imds`. The platform default needs `IDENTITY_ENDPOINT` and `IDENTITY_HEADER`, which only App Service and Container Apps set |
| You can't tell whether the client secret is still in use | The `keyring listening` line has `credential="client secret"` or `credential="managed identity"`. With both set, it is the client secret: remove `ENTRA_CLIENT_SECRET` to stop using it |
| The log doesn't say which build is running | The `keyring listening` line has `version`, plus `image` and `commit` from the Docker image's `VERSION` and `VCS_REF` build arguments. `-` means the image was built without them |
| Audit events or email from the last few seconds before a restart are missing | Keyring needs up to 55 seconds to stop (20 for requests in flight, 10 each for activity lookups, email and the audit sink, plus up to 5 for a final protected-drop alarm). The templates give it 60 (`terminationGracePeriodSeconds`, `WEBSITES_CONTAINER_STOP_TIME_LIMIT`, `TimeoutStopSec`); a shorter limit set by hand kills it before the queues are sent |
| Form posts say "This request didn't come from Keyring" | `APP_BASE_URL` doesn't match the address in the browser, often because of a proxy in front. See the README, "Behind a proxy" |

## Signing in

| What you see | What to do |
| --- | --- |
| Entra says the redirect URI doesn't match (AADSTS50011) | The redirect URI must be exactly `APP_BASE_URL` + `/auth/callback`. Check `https`, the host, any port, and no trailing slash |
| Entra says the client secret is wrong (AADSTS7000215) | Use the secret's **Value**, not its Secret ID. Check it hasn't expired |
| Entra says the client secret has expired (AADSTS7000222) | Make a new client secret and put it in the config vault. See [Rotating secrets](deploy.md#rotating-secrets) |
| Entra can't find the application (AADSTS700016) | `ENTRA_CLIENT_ID` is wrong, or `ENTRA_TENANT_ID` is a different tenant from the app registration's |
| Entra can't find the resource (AADSTS500011) | The Application ID URI isn't set on **Expose an API**, or `ENTRA_API_SCOPE` names a different one |
| Entra says the person isn't assigned to the app (AADSTS50105) | The app's enterprise application has **Assignment required** on. Assign the person, or a group they're in, under **Users and groups** |
| After signing out you're left on Microsoft's "You signed out" page | Add `APP_BASE_URL` + `/auth/signed-out` as a **Web** redirect URI in the app registration |
| "Your organisation needs to approve Keyring" | An admin needs to select **Grant admin consent** on the app's API permissions page |
| Audit across vaults lists vaults or workspaces it couldn't read | Each says why: no diagnostic setting, no Reader role on the vault to see its settings, or no Log Analytics Reader on the workspace. "Not read in time" means it took too long; open that vault's own audit page |
| "Your organisation needs to approve Keyring" on the audit page only (AADSTS65001) | The app registration is missing the delegated **Log Analytics API > Data.Read** permission, or it hasn't been consented to. Add it and grant admin consent |
| "Microsoft sign-in didn't finish" | Entra stopped the sign-in. Try again; if it keeps happening, check the app registration and its redirect URI |
| "Microsoft sign-in didn't finish" with the code `invalid_scope` | The `access_as_user` scope isn't exposed, or `ENTRA_API_SCOPE` doesn't match it |
| "Please sign in again" while using Keyring | Your organisation wants a fresh sign-in, for example for MFA or a conditional access policy. Sign in again |
| "Sign-in expired" straight after signing in | Sign-in took over 10 minutes, was started in another tab, the browser blocked cookies, or you opened a different host (such as `127.0.0.1`) than `APP_BASE_URL` |
| Signed out after a restart or deployment | Expected. Sessions are only in memory |
| Signed out after a break | Check **Status** for both limits. New installation examples set 15 minutes idle and 12 hours total. Background checks do not count. Save before the total limit, even if you chose **Stay signed in** |
| Signed out at random with more than one copy running | Turn on sticky sessions (session affinity). Container Apps does this for `replicas` over 1 |

## Vaults and access

| What you see | What to do |
| --- | --- |
| The vault list is empty, or a vault you can use isn't in it | Azure lists a vault to people with Reader on the subscription, resource group or vault. New role assignments take a few minutes. Roles such as Key Vault Secrets User don't include it, but the vault still opens: type its name under **Open a vault by its name** |
| "You don't have access" | The page names the role to ask for, for example Key Vault Secrets User. For access-policy vaults, ask for the matching access policy |
| "You don't have access" to a vault's secrets, though you were given one of them | A role on one secret doesn't let you list the vault. Type its name in **Open one secret by its name** on that page, or open it from **My shares**. The same goes for one certificate or key |
| "This vault is blocked from here" | The vault's firewall doesn't allow Keyring's address, or its public access is off and Keyring doesn't find its private endpoint. See [private-vaults.md](private-vaults.md#what-people-see-when-it-isnt-set-up) |
| "Can't reach this vault" | Nothing answered at the vault's name. Check the name. If it's right, the vault's private address isn't in private DNS, or Keyring's network has no route to it: see [private-vaults.md](private-vaults.md#what-people-see-when-it-isnt-set-up) |
| "Keyring can't tell if that worked" | Key Vault gave no clear answer to a change (a server error or a lost connection), so it may have been made. Select **Check it now** before you try again. If nothing changed, another try may say "A change to this is still going through" for up to 5 minutes |
| "A change to this is still going through" | Keyring makes one change to an item at a time. Usually a button was pressed twice: the first press did it, so select **Check it now**. It also shows for up to 5 minutes after a change that got no clear answer, in case that one is still going through |
| "Keyring can't make changes right now" | With several copies of Keyring, changes in progress are kept in the storage account `KEYRING_WRITE_LOCK_ACCOUNT` names, and it didn't answer or refused. Check that the account and `keyring-write-locks` container exist, that Keyring's managed identity has **Storage Blob Data Contributor** on that container, and that the network lets Keyring reach it. Keyring's log has what storage answered. For a stuck claim (up to 5 minutes for normal writes, 1 hour for a pending certificate), see [Concurrent writes](deploy.md#concurrent-writes) |
| `/healthz/audit` returns `503 status=degraded` or "Auditing is unavailable", or `dropped_protected` is non-zero | Check the counters on `/healthz/audit` (`dropped_protected`, `dropped_rejected`, `dropped_queue_full`, `in_flight`, `last_confirmed`) and **Status** (`/status`). On cold start, a `401`/`403` (missing **Monitoring Metrics Publisher** on the DCR), `400` (schema/stream mismatch), `404` (wrong or deleted DCR), or unreachable endpoint degrades immediately and blocks `KEYRING_AUDIT_REQUIRED=true` actions until the first HTTP 204 confirms delivery. On an established sink, any refused batch (`400`/`404`/`413`) is put back on the queue, probed by its first row, halved until settled, and grown back by doubling after each accepted batch (both while running and during the 10-second shutdown grace; rows still unsent or refused when the shutdown grace runs out are counted—including any in-flight protected rows—and remain in stdout); a single row is dropped once only if it is refused alone repeatedly, a full-schema `audit.sink_probe` row (filling every column of `KeyringAudit_CL`, taking no sequence number) is accepted with HTTP 204, and the row is refused alone immediately with no retry wait in between; failure state stays active until the refused batch is settled. Any non-zero `dropped_protected` logs an `ERROR` alarm and emails `KEYRING_NOTIFY_ADMINS` (with `health` on: immediately on the first drop, then at most hourly with the running total, plus one separate 5-second final attempt after sink shutdown if shutdown dropped protected records—whose own `notify.*` row is written to stdout only); reconcile missing records against Keyring's stdout console log |
| `/healthz/notify` returns `503 status=degraded` or **Status** warns on **Email notifications** | Check `/healthz/notify` (`failed`, `unknown`, `failed_attempts`), Keyring's stdout logs, the ACS resource role (`CommunicationServices/Read` + `Write`), and verified sender domain; queued messages retry automatically once ACS recovers |
| **Keyring activity** says the audit workspace wasn't found or `KeyringAudit_CL` is on an unsupported plan | Confirm `KEYRING_AUDIT_WORKSPACE_ID` points at an existing workspace, your account holds **Log Analytics Reader** on it, and `KeyringAudit_CL` is on the **Analytics** table plan (not Basic or Auxiliary) |
| Sharing picker can't search people or groups | Add delegated Microsoft Graph `User.ReadBasic.All` and `GroupMember.Read.All` with admin consent (or type the recipient's object ID directly) |
| "Azure asked Keyring to slow down" | Key Vault throttles busy vaults. Keyring already waits and retries a couple of times. Wait a minute, then try again |
| Expiry dashboard or search lists vaults it couldn't read | Each one says why. Usually a missing role or a private vault. "Took too long to answer" means the vault took over 20 seconds, and "Not read in time" that the page reached its one minute limit; pick that vault on its own to see it |
| Search or the expiry dashboard doesn't show a change made outside Keyring | Each vault's list is kept for a minute in your session. Wait a minute and search again. Changes made in Keyring show straight away |
| "The page was out of date" after sending a form | You signed in again after you opened it, usually in another tab. Nothing was changed. Go back, refresh the page and try again |
| "You were signed out before that was saved, so nothing changed" | The session ended (idle or total limit) while the form was open. Sign in again and enter it again |

## Certificates and keys

| What you see | What to do |
| --- | --- |
| "Key Vault couldn't open the file" when uploading | Wrong password, an expired certificate (Key Vault doesn't take one in a .pfx) or a damaged file. Check the password and the expiry date, or re-export the .pfx |
| "This PEM file has a certificate but no private key" | Put the private key in the same file, or upload a .pfx |
| "The private key is in an RSA key format" (or "an EC key format") | Key Vault only takes an unencrypted PKCS #8 key (`BEGIN PRIVATE KEY`). Convert it with `openssl pkcs8 -topk8 -nocrypt -in key.pem -out key.pk8.pem` and put the new key in the file with the certificate |
| "The private key in this PEM file doesn't belong to its certificate" | The key is for a different certificate. Find the key that was made with this certificate's request |
| "Key Vault couldn't read this PEM file" | Key Vault refused it after the preview. It needs the certificate and an unencrypted PKCS #8 key that belongs to it. "Key Vault said:" under the form gives its reason |
| "Key Vault said:" under a form | Key Vault refused what was sent (a 400) and this is its own reason, cut to 500 characters. It usually names the field and the rule. What you typed is kept, so fix that field and send it again |
| "The private key can't be downloaded" | The certificate's policy keeps the key in Key Vault. You can still download the public .cer |
| A new self-signed certificate shows "Being created" | Key Vault is still making it, which usually takes a few seconds. Refresh the page |
| A new CA certificate stays "Waiting for the issuer" | The CA hasn't signed it yet. Check the issuer set up on the vault, and the CA's own portal. To give up on it, select **Cancel this request** on the certificate's page. The CA may still issue it, so check there if you pay for each one |
| Only "Self" is offered as the issuer | You can't list the vault's issuers (that needs Key Vault Certificates Officer), or the vault has none set up. The page says which. Issuers are set up in the Azure portal |
| "This key belongs to a certificate" | Key Vault made this key for the certificate of the same name and manages it, so Keyring won't delete, rotate, disable or set a rotation policy on it. Make the change on the certificate's page instead |
| "This vault can't make HSM-protected keys" | The vault is Standard tier. Untick HSM, or use a Premium vault |
