# Deploying Keyring

This guide takes you from nothing to a running Keyring in Azure, on App Service, Container Apps or a hardened Azure VM (Trusted Launch or Confidential VM), using either Bicep (`infra/`) or Terraform (`infra/terraform/`). Allow about an hour the first time.

Nothing in this repository deploys anything by itself. You run each step.

## Before you start

Decide whether the agency authorises [protective markings](assurance/markings.md) for this installation. The setting defaults to off. Check CSV consumers, mail handling and printed output before enabling it.

You'll need:

- An Azure subscription and a resource group you can deploy to (Contributor, plus User Access Administrator or Owner so the template can give Keyring's identity read access to its own config vault).
- Permission to create an app registration in Entra ID, and an admin who can grant consent.
- The Azure CLI with Bicep (`az bicep install`).
- A container registry Keyring's image can be pulled from, or a public image.

Decide:

- **App Service, Container Apps or Azure VM.** App Service is simplest. Container Apps suits teams already using it, and supports an internal-only environment and zone redundancy. For VM-only estates, Azure Compute Gallery golden images, or Confidential VMs (AMD SEV-SNP encrypted memory for in-memory OBO sessions), see [infra/vm/README.md](../infra/vm/README.md).
- **Bicep or Terraform.** Every hosting target ships in both Bicep (`infra/app-service/`, `infra/container-apps/`, `infra/vm/`, plus Azure Policy guardrails in `infra/policy/`) and modular Terraform (`infra/terraform/`, including an optional `modules/entra-app` module to automate the Entra app registration and federated credential). See [infra/terraform/README.md](../infra/terraform/README.md).
- **Who can reach it.** Choose an App Service private endpoint, an internal Container Apps environment or a private VM behind your proxy. App Service and Container Apps also support a public endpoint restricted by `allowedIpRanges`. Verify private DNS, proxy rules and access from both allowed and excluded networks after deployment. See [Network access](#network-access).
- **Private vaults.** If any vaults people need are private, Keyring must run inside a network that can reach them. Read [private-vaults.md](private-vaults.md) first.
- **The address people will use**, for example `https://keyring.example.com`. You need it for the app registration. Keyring must be at the root of that host; it can't run under a path such as `/keyring`.

## 1. Build and push the image

Azure runs `linux/amd64` images. Build for that platform even on an Apple Silicon Mac, or the container won't start ("exec format error"):

```sh
docker buildx build --platform linux/amd64 \
  --build-arg VERSION=<version> --build-arg VCS_REF=$(git rev-parse HEAD) \
  -t <registry>/keyring:<version> --push .
docker buildx imagetools inspect <registry>/keyring:<version>   # note the sha256 digest
```

Use the image by digest (`<registry>/keyring@sha256:...`) in the templates, so a deployment always runs exactly what you tested.

**Building in Azure Container Registry (`az acr run`).** `Dockerfile` uses BuildKit features (`--mount=type=cache` and `COPY --chmod=0555`), which plain `az acr build` does not enable by default. To build on ACR's `linux/amd64` agents instead of locally, pass a task YAML with `DOCKER_BUILDKIT=1` and the `VERSION` / `VCS_REF` build args:

```yaml
# acr-task.yaml (keep outside git or remove after running)
version: v1.1.0
steps:
  - build: -t {{.Run.Registry}}/keyring:<version> --build-arg VERSION=<version> --build-arg VCS_REF=<commit> -f Dockerfile .
    env:
      - DOCKER_BUILDKIT=1
  - push:
      - {{.Run.Registry}}/keyring:<version>
```

```sh
az acr run -g <rg> -r <registry name> -f acr-task.yaml .
```

### Or use a published image

Check the [release history and limits](../SECURITY.md#verifying-an-image). Follow the [offline verification guide](assurance/verify-release.md) in `--registry` mode before deploying a published image. Use the verified digest from the successful publishing run.

```
ghcr.io/jusso-dev/keyring@sha256:<digest>
```

There is no `latest` tag. If the package is public, Azure Container Apps and App Service can pull it without registry credentials. If you copy it into a private registry, preserve the complete index and confirm that the destination digest matches before deployment.

**Private Azure Container Registry:** the app pulls with its managed identity. Set `useManagedIdentityForRegistry = true` (App Service) or `registryServer = '<name>.azurecr.io'` (Container Apps), and give the identity `AcrPull` on the registry. The identity exists after the config-only deploy in step 3, so on Container Apps grant AcrPull between the two runs. On App Service, which has one run, deploy, grant it, then restart the app:

```sh
az role assignment create --role AcrPull \
  --assignee-object-id <identityPrincipalId output> --assignee-principal-type ServicePrincipal \
  --scope "$(az acr show -n <registry name> --query id -o tsv)"
```

## 2. Register the app in Entra ID

Follow [Entra app registration in the README](../README.md#entra-app-registration). For a deployment, register two **Web** redirect URIs:

- `https://<your-host>/auth/callback`, for sign-in
- `https://<your-host>/auth/signed-out`, so Entra sends people back to Keyring after they sign out

Note the tenant ID and client ID. For the proof of identity, choose between a client secret and the app's managed identity (step 2 of the README, options A and B). With a client secret, note its value too. With the managed identity, the federated credential needs the identity's principal ID, which exists only after the first deployment (step 3), so add it then and set `useFederatedCredential` for the final deployment.

## 3. Deploy

Copy the example parameters next to the template and fill them in. The copy must stay in the template's folder, because its `using './main.bicep'` line is relative to the file. `.gitignore` keeps `*.bicepparam` files (other than the examples) out of git, since yours will hold your tenant's IDs and names. They hold no secrets. If you don't have a custom domain yet, set `appBaseUrl` to the address the app will get (`https://<name>.azurewebsites.net` for App Service), or deploy once, read the `defaultHostName` or `fqdn` output, then set it and deploy again.

App Service:

```sh
cp infra/app-service/main.example.bicepparam infra/app-service/main.bicepparam
# Edit: name, image, clientId, appBaseUrl, configVaultName, and logAnalyticsWorkspaceId (see Logs below)
# Edit: allowedIpRanges to your office or VPN egress, or set inboundPrivateEndpointSubnetId and allowedIpRanges = [] (see Network access)
az deployment group create -g <rg> -f infra/app-service/main.bicep -p infra/app-service/main.bicepparam
```

App Service starts the app straight away. Until step 4 sets the secrets, Keyring refuses to start (it won't run with an unresolved Key Vault reference), so expect it to show as unhealthy until then.

Container Apps reads the secrets when it creates the app, so deploy in two runs:

```sh
cp infra/container-apps/main.example.bicepparam infra/container-apps/main.bicepparam
# Edit: name, image, clientId, appBaseUrl, configVaultName, ingress
# Edit: allowedIpRanges to your office or VPN egress, or set ingress = 'internal' and allowedIpRanges = [] (see Network access)

# First run: only the config vault and identity.
az deployment group create -g <rg> -f infra/container-apps/main.bicep -p infra/container-apps/main.bicepparam -p configOnly=true
# Now do step 4 (set the secrets), and AcrPull if you use a private registry.
# Second run: the app.
az deployment group create -g <rg> -f infra/container-apps/main.bicep -p infra/container-apps/main.bicepparam
```

This creates:

| Resource | Why |
| --- | --- |
| Config vault | Holds Keyring's client secret and session secret. RBAC, soft delete and purge protection on |
| Managed identity | The templates grant access to the config vault for secret references. Check for inherited roles and access policies on user vaults. Calls to those vaults use the signed-in person's token |
| App Service plan and web app, or Log Analytics, Container Apps environment and app | Runs the container on port 3000, with `/healthz` probes and HTTPS only |
| Optional private endpoints, VNet integration | See [private-vaults.md](private-vaults.md) |

Until the secrets are set in step 4, the app has nothing to start with.

### Network access

Keyring is a console for secrets, so it must only be reachable from networks you trust (threat T39 in the [threat model](threat-model.md)). The Bicep and Terraform templates stop deployment if an IPv4 range is wider than /16. App Service and Container Apps require a private ingress configuration or a list of trusted public ranges. The VM requires the reverse proxy's source range. The operator must also verify the effective access paths, including any upstream proxy.

| Host | Private (recommended) | Trusted IP ranges |
| --- | --- | --- |
| App Service | `inboundPrivateEndpointSubnetId` (and `appPrivateDnsZoneId`): public access is turned off | `allowedIpRanges`: everything else is refused, the deployment (SCM) site included |
| Container Apps | `ingress = 'internal'` with `infrastructureSubnetId` | `ingress = 'external'` with `allowedIpRanges` |
| VM | The template gives the VM no public IP. The NSG allows only `allowedProxySourcePrefix`, your reverse proxy's own range (required: one IPv4 CIDR, /16 or narrower), and Azure's load balancer probe | Put the trusted-range rule on your front end (Application Gateway, Front Door) |

`allowedIpRanges` takes one IPv4 CIDR per entry, /16 or narrower (a /32 for one address), with no commas. Review all ranges together and test from a network outside the list. Terraform has the same rules as `allowed_ip_ranges` and `inbound_private_endpoint_subnet_id`.

Sign-in still works over a private address: the browser goes to Entra ID and comes back, and Keyring's own calls go out to Azure. Only one feature needs inbound traffic from the internet, Keyring's own expiry emails through Event Grid, so the templates refuse `expiry` in `notifyTypes`. Send expiry emails with an action group instead ([alerts.md](alerts.md#expiry-alerts), `notifyVia = 'actionGroup'`); it needs no access to Keyring.

### Internal Container Apps

With `ingress = 'internal'` the environment only gets a private address in your VNet. That is settled when the environment is made: Azure [can't change its network type afterwards](https://learn.microsoft.com/azure/container-apps/networking), so on a deployment that is external, or has no subnet, setting `ingress` or `infrastructureSubnetId` fails. Delete the app and its environment first (`az containerapp delete -g <rg> -n <name>`, then `az containerapp env delete -g <rg> -n <name>-env`), then deploy again. The config vault, with the secrets, and the identity stay. The new environment has another default domain and address, so set `appBaseUrl` to it if you use the default host name, and redo the redirect URIs, DNS records and certificate that name the old one. Keyring is down in between.

 The app still accepts traffic from outside the environment, so browsers in that VNet (or networks peered with it, or connected over VPN) can reach it; the internet can't.

The environment's default domain, for example `<random>.<region>.azurecontainerapps.io`, has no public DNS record. People's machines need a private DNS zone of that name with a wildcard record pointing at the environment's address. Either:

- set `privateDnsVnetId` to the VNet people's DNS is resolved in (often a hub VNet), and the template creates and links the zone, or
- do it yourself from the `defaultDomain` and `staticIp` outputs (`default_domain` and `static_ip` in Terraform):

  ```sh
  az network private-dns zone create -g <rg> -n <defaultDomain>
  az network private-dns record-set a add-record -g <rg> -z <defaultDomain> -n '*' -a <staticIp>
  az network private-dns link vnet create -g <rg> -z <defaultDomain> -n keyring-vnet -v <VNet ID> -e false
  ```

With a custom domain, point its DNS name at `staticIp` instead, in whatever DNS serves that name inside your network.

### Parameters

App Service (`infra/app-service/main.bicep`):

| Parameter | What it's for | Default |
| --- | --- | --- |
| `name` | Short name used in resource names. On App Service the site is `<name>.azurewebsites.net`, and with email the resource `<name>-acs` too, so nobody else on Azure may have it | Required |
| `image` | Image by digest | Required |
| `useFederatedCredential` | Sign in with the managed identity in place of a client secret (README step 2, option B). Add the federated credential to the app registration first. Container Apps has it too | `false` |
| `replicas`, `writeLockAccount` | Copies to run, and the existing storage account for shared write claims that more than one needs. See **Concurrent writes** below | `1`, empty |
| `zoneRedundant` | Spread the plan over availability zones. Needs a Premium v2 or v3 plan and at least 2 `replicas` (3 in some regions) | `false` |
| `useManagedIdentityForRegistry` | Pull from a private ACR with the app's identity | `false` |
| `clientId` | App registration's client ID | Required |
| `appBaseUrl` | Public URL, matching the redirect URI | Required |
| `sessionIdleMinutes`, `sessionMaxMinutes` | [Session limits](#session-limits) for all users, in whole minutes | New examples use 15 and 720. Omit both to keep 60 and 720 |
| `protectiveMarking` | Sets `KEYRING_PROTECTIVE_MARKING`: `UNOFFICIAL`, `OFFICIAL`, `OFFICIAL: Sensitive` or `PROTECTED` (see [Protective markings](assurance/markings.md)) | Empty (off) |
| `emergencyAccountOid` | Sets `KEYRING_EMERGENCY_ACCOUNT_OID`: optional Entra object ID (GUID) of a break-glass account to audit (`session.emergency_sign_in`), flag on signed-in pages and email admins when `health` notices are on | Empty (off) |
| `configVaultName` | Globally unique vault name | Required |
| `tenantId` | Entra tenant | The subscription's tenant |
| `location` | Region | The resource group's |
| `skuName` | Plan size. Basic (`B1`) and above support VNet integration and private endpoints | `P0v3` |
| `allowPurge` | Allow permanent deletes | `false` |
| `apiScope` | Sets `ENTRA_API_SCOPE`, if your app registration's scope isn't `api://<clientId>/access_as_user` | None |
| `logLevel` | Sets `KEYRING_LOG_LEVEL` | None (`info`) |
| `logFormat` | Sets `KEYRING_LOG_FORMAT`: `text` or `json` (see Logs) | None (`text`) |
| `trustedProxyHops` | Sets `KEYRING_TRUSTED_PROXY_HOPS` (see Logs, "Client address") | `1` |
| `stepUpAuthContext` | Sets `KEYRING_STEP_UP_AUTH_CONTEXT` (see Step-up) | None (off) |
| `stepUpMaxAge` | Sets `KEYRING_STEP_UP_MAX_AGE` in minutes (see Step-up) | `0` (off) |
| `requireReason` | Sets `KEYRING_REQUIRE_REASON`: `off`, `reveal` or `all` (see Reasons) | None (`off`) |
| `reasonTicketPattern` | Sets `KEYRING_REASON_TICKET_PATTERN` (see Reasons) | None (no ticket) |
| `passwordPolicy` | Sets `KEYRING_PASSWORD_POLICY` (see Password policy) | None (no policy) |
| `requireOwner` | Sets `KEYRING_REQUIRE_OWNER=true`: no item created or edited without an owner (see Owners) | `false` |
| `sharing` | Sets `KEYRING_SHARING=true`: Share on a secret's page. Needs the Microsoft Graph permissions in the README's app registration step 4 | `false` |
| `shareMaxDays` | Sets `KEYRING_SHARE_MAX_DAYS`, the longest a share may last (1 to 365). `0` keeps Keyring's default of 30 | `0` |
| `eventGridAudience`, `eventGridSubscriptions` | No effect: they are for `expiry` in `notifyTypes`, which this template refuses. On a Keyring you host another way, set `KEYRING_EVENTGRID_AUDIENCE` and `KEYRING_EVENTGRID_SUBSCRIPTIONS` yourself (see [alerts.md](alerts.md#expiry-emails-from-keyring)) | Audience empty, subscriptions default to the deployment subscription |
| `staleAfterDays` | Sets `KEYRING_STALE_AFTER_DAYS`, the days before the "Not changed in over a year" badge. `0` leaves it unset | `0` (365 days) |
| `expiryWarnDays` | Sets `KEYRING_EXPIRY_WARN_DAYS`, the days before expiry when an item counts as expiring soon. `0` leaves it unset | `0` (30 days) |
| `logAnalyticsWorkspaceId` | Send the container's output to this workspace (see Logs) | None (7 days on the app's own storage) |
| `auditWorkspaceId` | Turn on the audit sink, writing to `KeyringAudit_CL` in this workspace, in any resource group or subscription, and the audit page's Keyring activity view, which reads it (see Logs, "Audit sink" and "Keyring activity") | None (off) |
| `auditRetentionInDays` | How many days `KeyringAudit_CL` keeps rows for queries (30 to 730) | `365` |
| `auditTotalRetentionInDays` | How many days it keeps them in all, with an archive after the others: up to 730, or a whole number of years as Azure counts them (1095, 1460, 1826, 2191, 2556, 2922, 3288, 3653, 4018 or 4383). Set it here and not by hand: each deployment writes both, and Azure deletes what is past a lower one | As `auditRetentionInDays` (no archive) |
| `auditRequired` | Sets `KEYRING_AUDIT_REQUIRED`: refuse reveals, private key downloads, copies to another vault, shares, revokes, reveal-limit loosening and permanent deletes while the sink is degraded. Needs `auditWorkspaceId` | `false` |
| `auditMinimise` | Sets `KEYRING_AUDIT_MINIMISE=true`: omit actor, vault and item identifiers from stdout and `KeyringAudit_CL` (disables per-vault Keyring activity). Needs `auditWorkspaceId` | `false` |
| `notifyDomain` | Turn on email through Azure Communication Services: `AzureManaged` for an Azure-managed domain, or your own domain name, such as `mail.example.com` (see [Email](#email)) | None (off) |
| `notifyDataLocation` | Where ACS keeps its data at rest | `Australia` |
| `notifyDomainVerified` | Only for your own domain: `false` for the first deployment, then `true` once its DNS records are verified (see [Email](#email)) | `true` |
| `notifyTypes` | Sets `KEYRING_NOTIFY_TYPES`. Needs `notifyDomain` | None (no type on) |
| `notifyAdmins` | Sets `KEYRING_NOTIFY_ADMINS`. Needs `notifyDomain` | None |
| `notifyAllowedDomains` | Sets `KEYRING_NOTIFY_ALLOWED_DOMAINS`. Needs `notifyDomain` | None (any domain) |
| `notifyRatePerHour`, `notifyBurstThreshold` | Set `KEYRING_NOTIFY_RATE_PER_HOUR` and `KEYRING_NOTIFY_BURST_THRESHOLD`. `0` leaves each unset. Need `notifyDomain` | `0` (20) |
| `notifyAuditRecipients`, `notifyOwnerOnRead` | Set `KEYRING_NOTIFY_AUDIT_RECIPIENTS=true` and `KEYRING_NOTIFY_OWNER_ON_READ=true`. Need `notifyDomain` | `false` |
| `clientSecretExpires` | Sets `KEYRING_CLIENT_SECRET_EXPIRES`, the client secret's expiry date as `YYYY-MM-DD`. Not with `useFederatedCredential` (see [Rotating secrets](#rotating-secrets)) | None |
| `vnetIntegrationSubnetId` | Outbound VNet integration, to reach private vaults | None |
| `inboundPrivateEndpointSubnetId`, `appPrivateDnsZoneId` | Private inbound access only, over your VNet, VPN or ExpressRoute | None: then `allowedIpRanges` is required |
| `allowedIpRanges` | Without a private endpoint: the trusted CIDR ranges that may reach Keyring. See [Network access](#network-access) | None |
| `configVaultPrivateEndpointSubnetId`, `vaultPrivateDnsZoneId` | Make the config vault private. Needs `vnetIntegrationSubnetId` too (the deployment stops if not) | None |
| (config vault audit log) | Not a parameter: the config vault's audit log goes to `auditWorkspaceId`, or else `logAnalyticsWorkspaceId`, so a read of the session secret is recorded. Container Apps and the VM use `auditWorkspaceId` | Off with neither |
| `tags` | Tags on everything | None |

Container Apps (`infra/container-apps/main.bicep`) has the same required parameters, plus:

| Parameter | What it's for | Default |
| --- | --- | --- |
| `ingress` | `external` (public address, trusted ranges only) or `internal` (private address in the VNet only) | `external` |
| `allowedIpRanges` | With `external`: the trusted CIDR ranges that may reach Keyring. Required with `external`. See [Network access](#network-access) | None |
| `privateDnsVnetId` | With `internal`: create the private DNS zone for the environment's default domain, linked to this VNet | None |
| `registryServer` | Private ACR login server, pulled with the app's identity | None (public image) |
| `configOnly` | Deploy only the config vault and identity (first of two runs) | `false` |
| `infrastructureSubnetId` | Put the environment in your VNet. Needed for `internal` and for private vaults | None |
| `customDomains` | Your domain names and their certificates, once they are bound (see [step 5](#5-point-your-address-at-it)): `[{ name, bindingType: 'SniEnabled', certificateId }]` | None |
| `keepClientSecretEntry` | Keep the old client secret's entry for one deployment while moving to the managed identity (see [Moving an existing deployment](#moving-an-existing-deployment-to-the-managed-identity)) | `false` |
| `writeLockAccount` | Existing storage account for shared write claims. Required with multiple replicas. See **Concurrent writes** below. | empty |
| `replicas` | Copies to run. Sessions are in memory, so more than 1 turns on sticky sessions | `1` |

Container Apps takes `sessionIdleMinutes`, `sessionMaxMinutes`, `protectiveMarking`, `emergencyAccountOid`, `allowPurge`, `tenantId`, `location`, `tags`, `apiScope`, `logLevel`, `logFormat`, `trustedProxyHops`, `stepUpAuthContext`, `stepUpMaxAge`, `requireReason`, `reasonTicketPattern`, `passwordPolicy`, `requireOwner`, `sharing`, `shareMaxDays`, `eventGridAudience`, `eventGridSubscriptions`, `staleAfterDays`, `expiryWarnDays`, `auditWorkspaceId`, `auditRetentionInDays`, `auditTotalRetentionInDays`, `auditRequired`, `auditMinimise`, `clientSecretExpires`, `useFederatedCredential`, `zoneRedundant`, `configVaultPrivateEndpointSubnetId`, `vaultPrivateDnsZoneId` and the `notify*` parameters too, but not `skuName`, `logAnalyticsWorkspaceId` or the other App Service network parameters. It always sends logs to the workspace it creates.

Both templates list every app setting, so a setting added by hand in the portal is removed by the next deployment. Use the parameters instead.

### Session limits

For a new installation, copy the supplied example. Bicep uses `sessionIdleMinutes` and `sessionMaxMinutes`. Terraform uses `session_idle_minutes` and `session_max_minutes`. For a direct install, use these app settings.

```dotenv
KEYRING_SESSION_IDLE_MINUTES=15
KEYRING_SESSION_MAX_MINUTES=720
```

Each value must be a whole number of minutes from 1 to 10080. The idle limit cannot exceed the maximum. Background refreshes do not reset the idle timer. The maximum runs from sign-in, even while someone is active.

**Upgrading.** Keyring keeps no install history. If both settings are absent, the previous limits still apply (60 minutes idle and 720 minutes total). If you set only a maximum below 60 minutes, the idle limit falls to match it. To adopt the shorter idle limit on upgrade, set `sessionIdleMinutes = 15` in the Bicep parameter file, `session_idle_minutes = 15` in Terraform variables or `KEYRING_SESSION_IDLE_MINUTES=15` for a direct install. A later App Service deployment can remove a manual setting if the template input is absent.

After deployment, sign in and open **Status**. Compare both limits, including any **Longer than recommended** warning. Record the reason and owner for an extension. These are installation settings. A user cannot change them. Changes require a restart, which ends all active sessions. See [leaver and account procedures](admin/admin-sops.md#closing-access-for-a-leaver).

## 4. Set the secrets

Give yourself Key Vault Secrets Officer on the new config vault:

```sh
az role assignment create --role "Key Vault Secrets Officer" --assignee <your sign-in name> \
  --scope "$(az keyvault show -n <configVaultName> --query id -o tsv)"
```

Role assignments can take a few minutes. Then set the two secrets:

```sh
az keyvault secret set --vault-name <configVaultName> --name entra-client-secret --value '<client secret value>'
az keyvault secret set --vault-name <configVaultName> --name session-secret --value "$(openssl rand -base64 48)"
```

If you deployed with `useFederatedCredential` set to `true`, there is no client secret. Set only `session-secret`, and make sure the federated credential from the README (step 2, option B) is on the app registration.

Run these from a shell that doesn't save history, or clear it afterwards. If you made the config vault private, run them from a machine inside the VNet (its public access is off).

App Service: restart so it reads the secrets. If you're using the managed identity, first add the federated credential (README step 2, option B), then run the App Service deployment from step 3 again with `useFederatedCredential` set to `true`. A restart alone keeps the old settings, which still point at an `entra-client-secret` you never set, so Keyring wouldn't start.

App Service keeps what it last read from the vault for up to 24 hours, a restart included, so ask it to look again first:

```sh
az rest --method post --url "$(az webapp show -g <rg> -n <name> --query id -o tsv)/config/configreferences/appsettings/refresh?api-version=2022-03-01"
az webapp restart -g <rg> -n <name>
```

Container Apps: go on to the second deployment run in step 3.

## 5. Point your address at it

Add a custom domain and certificate for `appBaseUrl` (**Custom domains** in either service), or use the default host name the deployment printed. On Container Apps, then set the template's `customDomains` to the same name and certificate: a deployment replaces the whole ingress, so without it the next one takes the domain off. The Terraform stack has no setting for this: add an `azurerm_container_app_custom_domain` for the app beside it, and read the next plan before you apply it (whether the provider keeps a domain that was bound by hand hasn't been tried). If you change `appBaseUrl`, run step 3 again and add `https://<that host>/auth/callback` and `https://<that host>/auth/signed-out` as redirect URIs in the app registration. They must match exactly.

If a reverse proxy or gateway sits in front, `appBaseUrl` must be the address the browser uses, not the one the proxy calls: Keyring takes its own address from the setting, never from a header. Set `trustedProxyHops` to `2` as well, so audit events have the browser's address and not the gateway's (see [Client address](#client-address)).

## 6. Check it

1. Open `https://<your-host>/healthz`. It should say `ok`.
2. Open `https://<your-host>/` and sign in. Check your name on **Home**. A bookmark can return you directly to the page you requested.
3. Select **Vaults**. Check that a test vault appears. Reader on the vault, resource group or subscription lets you find it.
4. Select **Open** beside that vault. Check the **Secrets** list. Reading metadata also needs data access, such as Key Vault Reader on an RBAC vault. If the vault appears but the list is refused, check the signed-in user's role and the vault network settings. You do not need to reveal a value.

While signed in, open `/status` to compare the effective idle and maximum limits with 15 and 720 minutes. Choose **Lock** (`POST /auth/lock`) to end the local session and check that Keyring requires a fresh sign-in. **Sign out** also requests Entra sign-out.

See [Getting started](guides/01-getting-started.md#find-your-way-around) for pictures of Home and the vault list.

If something's wrong, see [troubleshooting.md](troubleshooting.md).

## Logs

Keyring writes to standard output, one line per entry:

- one line per request: method, path (never the query string), status and time taken. A 5xx is logged at `warn`
- one **audit event** for each thing a person does through Keyring: every reveal, private key download, create, change, delete, recover and purge, sign-in, failed sign-in, sign-out and session expiry. Refusals and failures get one too: a 403 from Key Vault, a refused form token, a cross-site post, a typed name that didn't match, a purge while purge is off. These are Keyring's own audit events, written by `src/audit/mod.rs`. They are not Key Vault's audit log, which the audit pages read

Secret values, tokens, passwords, headers, query strings and Azure's error messages are never logged. Vault and item names are. Set the level with `logLevel` (`KEYRING_LOG_LEVEL`). Audit events are written at every level, so `warn` or `error` can't drop them. Keyring won't start with any other level, including `off`.

### Format

`logFormat` (`KEYRING_LOG_FORMAT`) is `text` (the default) or `json`.

- `text`: `key=value` lines, as before. An audit event reads `audit kind=audit schema_version=1 time=... action=secret.reveal outcome=success ...`. Free text (user agent, UPN, reason, ticket) is quoted and escaped, so it can't start a new line.
- `json`: one JSON object per line, for every line. Each has `time`, `level`, `kind` and `message`. Audit events have `"kind":"audit"`; everything else has `"kind":"log"`. Use `json` if you query the logs: Container Apps and App Service console tables can then parse each line.

### Audit event fields

Schema version 1. Fields with no value are left out. [Six example rows](audit-samples.json) show the reduced JSON sent over HTTPS for sign-in, refused sign-in, vault selection, a grant, a CSV export and a blocked reveal. Data is fictional. Order by `KeyringInstance` and `EventSequence` within a run. Use UTC time across runs and deduplicate retried batches by `EventId`. Creation order can differ from arrival order. A gap warrants investigation but cannot prove a loss on its own.

The product is Keyring, identified by `KeyringVersion` and `KeyringInstance`. The destination workspace and writer identify the installation. Use `ActorTenantId` when known. Map `success` to done, `refused` and `denied` to refusals by Keyring and Azure respectively, and `failed` to failure. Missing source or actor information is unknown. A background job has no browser address.

What changes the version: adding an optional field, one that is left out of the event when it isn't set, is backward compatible and keeps the version, so a query filtering on `schema_version == 1` still sees every row. Renaming or removing a field, or changing a field's meaning or type, is a new version, with a CHANGELOG line. `tests/audit_events.rs` enforces this: the field names version 1 shipped with are pinned and must all still be written under the same names, fields added since are listed separately, and a field in neither list fails the test, so an addition is always a deliberate change. A column added to `KeyringAudit_CL` after the table first shipped is read with `column_ifexists` in the Sentinel parser. Fields added to version 1 so far: `event_sequence`, `correlation_id`, `actor_kind` and `audit_target`; `role`, `role_scope` and `role_duration`; `notify_type`, `notify_recipient_count` and `notify_recipients`; `notify_event_count`; `reveal_limit_from` and `reveal_limit_to`; and `share_principal_id`, `share_principal_type`, `share_until` and `share_path`.

| Field | What it holds |
| --- | --- |
| `kind` | `audit` |
| `event_sequence` | Increasing number in this process, starting at 1 (`0` on synthetic `audit.sink_probe` rows, which take no sequence number and leave no gap). Column `EventSequence` |
| `correlation_id` | Request number shared by related rows within a process, or the event ID for independent work. Column `CorrelationId` |
| `actor_kind` | `user`, `service` or `unknown`. Column `ActorKind` |
| `audit_target` | Route template without submitted values, a startup policy summary or the action code when there is no route. Column `AuditTarget` |
| `schema_version` | `1` |
| `time` | UTC, RFC 3339 with milliseconds |
| `event_id` | A random UUID for this event |
| `action` | What was done (list below) |
| `outcome` | `success`; `denied` (Azure, Entra or PIM said no); `refused` (Keyring's own check said no); `failed` (anything else) |
| `reason_code` | Azure's error code, such as `ForbiddenByRbac`, or Keyring's reason: `csrf`, `cross_site`, `typed_name_mismatch`, `purge_disabled`, `managed_item`, `tag_limit` (the change, copy, rollback, import or upload would take an item past Key Vault's 15 tags), `no_session` (on GET or HEAD, a sign-in redirect for a protected link, including bookmarks and email links. On a form post, no live session to process the form), `invalid_request` (a bad name, field or form; a form that was sent already; or a change left undone because somebody changed the item after the page was shown), `stale_sign_in`, `id_token_rejected`, on `notify.*` events `status_unknown`, `delivery_failed`, `delivery_canceled`, `rejected`, `gave_up`, `gave_up_maybe_sent`, `recipient_rate_limited`, `queue_full` and `shutdown` (see [Email](#email)), on `notify.webhook` `queued`, `repeat`, `no_recipients`, `validation`, `queue_full`, `email_failed` and `email_pending` (the email wasn't accepted, or not yet, so Event Grid sends the event again), `recipient_rate_limited`, `rate_limited`, `not_json`, `too_large`, `not_events`, `too_many_events`, `bad_validation`, `bad_event`, `bad_topic`, `subscription_not_allowed`, `stale_event`, `bad_recipients` and the token codes `token_missing`, `token_malformed`, `token_algorithm`, `token_signature`, `token_issuer`, `token_audience`, `token_tenant`, `token_expired`, `token_caller`, `token_role` and `token_not_app_only`, or `keys_unavailable` when Entra's signing keys couldn't be fetched to check the token, or `key_unknown` when they were fetched less than five minutes ago and don't have its key (see [Expiry emails from Keyring](alerts.md#expiry-emails-from-keyring)), `step_up_required` (a sensitive action stopped to ask the person to confirm it's them, see [Step-up](#step-up-before-sensitive-actions)), `step_up_not_met` (that sign-in came back without what was asked for), `audit_unavailable` (`KEYRING_AUDIT_REQUIRED` is on and the audit sink is degraded), `reason_required` (a reason or ticket was asked for and not given, or didn't meet the rules, see [Reasons](#a-reason-before-a-value-is-shown)), `password_policy` (a typed or imported password didn't meet `KEYRING_PASSWORD_POLICY`; which rule isn't recorded, see [Password policy](#password-policy)), `rate_limited` (on `access.request`: the person asked for the same role on the same vault within the hour, nothing sent; on `request.refused`: the signed-in person already had 16 concurrent in-flight protected requests across their sessions, refused with HTTP 429 and `Retry-After: 5`; on a change: ten tries at the same item in half a minute came to nothing, so Key Vault isn't asked until it is over), `owner_required` (`KEYRING_REQUIRE_OWNER` is on and an item would have been saved, imported or copied without an owner; no address is recorded, see [Owners](#owners)), `reveal_limited` (the item's `keyring-reveal` tag refused a reveal, copy, copy to another vault or private key download, or a bulk change named that tag; nothing about the value is recorded, see the README's Reveal limits), on `share.grant` `share_to_self`, `share_date` (the end date was in the past or past `KEYRING_SHARE_MAX_DAYS`), `share_principal` (not a user or security group Graph found in the tenant) and `share_not_allowed` (a reveal limit on the secret, or a vault with access policies), and `pim_refused` when PIM said no (see [Sharing a secret](#sharing-a-secret)). Also `PendingApproval`, with outcome `success`, on a role, share or revoke that PIM holds until somebody approves it: the request was made, and the approval happens in Azure, with no event of its own here. Also `outcome_unknown` (the change was sent and Azure gave no clear answer, so it may have been made: check Key Vault's log by `kv_request_id`), `item_busy` (another change to the item was in progress, or the shared write claims couldn't be reached, so nothing was sent), `partly_written` or `none_written` (an import, or a value set across environments), `eligibility_changed` (a role's terms changed since the form was opened), `not_applied` (Key Vault took a certificate's new renewal setting and kept the old one), `no_private_key` (a private key download of a version whose stored file has no key in it), `no_change` (nothing to do: a role that was on already, or an item in a bulk change that was as asked), `mfa_still_needed`, on `access.request` `queue_full`, `shutdown`, `recipient_rate_limited`, `no_recipients` and `not_sent`, `timeout`, `server_error`, `cancelled` (Keyring stopped waiting for one item of a bulk change, an import or a value set across environments; check Key Vault's log by `kv_request_id` for whether the call went through. A browser that hangs up doesn't cancel anything: the request runs to its end and is logged as what happened), `network`, `unreadable`, `sign_in_again`, `consent_needed`, `entra_unreachable`, `own_identity` (Keyring couldn't get its own credential from its managed identity), or Entra's OAuth error code on a failed sign-in. Never Azure's message |
| `actor_oid`, `actor_tid` | The person's Entra object ID and tenant ID, from the verified ID token. The same IDs as in Entra's sign-in logs and Key Vault's diagnostic log |
| `actor_upn` | The person's sign-in name, if the ID token has one |
| `session_ref` | A keyed hash of the session ID, so one session's events join up. The cookie value is never logged. The key comes from `SESSION_SECRET`, so it changes when that is rotated |
| `client_ip` | The browser's address. See "Client address" below |
| `user_agent` | The browser's user agent, cut to 256 characters |
| `vault`, `item_kind`, `item_name`, `item_version` | What was acted on. `item_version` is the version read on a reveal, private key download or copy read (`secret.copy.read`), restored from on a rollback, changed on a detail, enable/disable or per-item bulk update (`*.bulk_update`), or written by a create, new value, per-item import (`secret.import`), copy write (`secret.copy.write`), per-vault multi-environment set, upload or rotate (`certificate.create` has no version at request time because Key Vault issues certificates asynchronously) |
| `kv_request_id` | The `x-ms-client-request-id` Keyring sent on its last Key Vault call for this request, or for a reveal or a private key download on the read of the value itself. Joins the event to Key Vault's diagnostic log |
| `reason`, `ticket` | Why the person did it, and the ticket they named, when `KEYRING_REQUIRE_REASON` asked (see [Reasons](#a-reason-before-a-value-is-shown)). The reason has line breaks, tabs, escape and other control characters replaced by a space and is 5 to 200 characters. The ticket matched `KEYRING_REASON_TICKET_PATTERN` and is at most 64 characters. Both are escaped like any other free text in either format. Absent when no reason was asked for. On `role.activate` they are the PIM justification, cleaned the same way and at most 200 characters, and the ticket system and number |
| `role`, `role_scope`, `role_duration` | On `access.request`: the role definition GUID asked for and, when the vault's resource ID was read, the vault's or item's ARM ID; `item_kind` and `item_name` name the item when the request is for one, and `reason` and `ticket` are as typed, cleaned as for other reasons. On `role.activate` and `role.deactivate`: the role definition GUID, the ARM scope it was turned on or off at, and (activate only) the time asked for in ISO 8601, such as `PT1H30M`. Added in schema version 1 as optional fields, so older readers can ignore them |
| `notify_type`, `notify_recipient_count`, `notify_recipients` | On `notify.sent` and `notify.failed`: the notification type (such as `expiry`), how many recipients the email had, and, only with `KEYRING_NOTIFY_AUDIT_RECIPIENTS=true`, their addresses separated by commas. `notify_type` is also on `notify.webhook`. Added in schema version 1 as optional fields |
| `share_principal_id`, `share_principal_type`, `share_until`, `share_path` | On `share.grant` and `share.revoke`: the object ID shared with or revoked from, `user`, `guest` or `group` (on a revoke a guest is a `user`: Azure says no more), the end date (`YYYY-MM-DD`, grant only), and `pim` or `plain` for how the share was made. `role` is the Key Vault Secrets User GUID and `role_scope` the secret's ARM scope. Columns `SharePrincipalId`, `SharePrincipalType`, `ShareUntil` and `SharePath`. Added in schema version 1 as optional fields. Never a display name or an address |
| `notify_event_count` | On `notify.webhook`: how many events the Event Grid delivery held, when Keyring got far enough to read them. Column `NotifyEventCount`. Added in schema version 1 as an optional field |
| `reveal_limit_from`, `reveal_limit_to` | On a save that asked to change an item's `keyring-reveal` tag: what it was and what was asked for (read them with `outcome`: a refused or failed save has them too and changed nothing), each `unset`, `copy-only`, `none` or `other` (a value Keyring didn't write, never quoted). Columns `RevealLimitFrom` and `RevealLimitTo`. Added in schema version 1 as optional fields |
| `keyring_version` | Keyring's version |
| `instance` | A random ID for this run of Keyring |

Actions: `secret.reveal`, `secret.create`, `secret.set`, `secret.update`, `secret.enabled.set`, `secret.rollback`, `secret.delete`, `secret.recover`, `secret.purge`, `secret.import`, `secret.bulk_update`, `secret.copy.read`, `secret.copy.write`, `secret.multi_env_set`, `certificate.download_private_key`, `certificate.upload`, `certificate.create`, `certificate.pending.cancel`, `certificate.renewal.set`, `certificate.enabled.set`, `certificate.update`, `certificate.delete`, `certificate.recover`, `certificate.purge`, `certificate.bulk_update`, `key.create`, `key.rotate`, `key.rotation_policy.set`, `key.enabled.set`, `key.update`, `key.delete`, `key.recover`, `key.purge`, `key.bulk_update`, `role.activate` and `role.deactivate` (a PIM role turned on or off from Keyring, see the README's role table), `access.request` (a person asked the vault's owners for a role, see [Access requests](#access-requests)), `share.grant` and `share.revoke` (see [Sharing a secret](#sharing-a-secret); a share Keyring refuses is `share.grant` with outcome `refused` and a reason code, as every other refusal is, rather than a separate `share.refused` action), `session.sign_in`, `session.emergency_sign_in`, `session.sign_in_failed`, `session.sign_in_required`, `session.sign_out`, `session.expired`, `settings.vault.set`, `settings.applied`, `audit.sink_probe` (a harmless synthetic probe row carrying every column of `KeyringAudit_CL` — respecting `KEYRING_AUDIT_MINIMISE` — with `EventSequence = 0` so it leaves no sequence gap, sent only when isolating a repeatedly refused audit row so an outdated rule refusing reveal, share, role, notify or reveal-limit columns cannot pass the check; never represents a user action), `export.csv`, `request.refused` for a refusal without a more specific action, `notify.sent` and `notify.failed` for each email (see [Email](#email)), and `notify.webhook` for each request to `/hooks/eventgrid` that reaches the token check, whatever the outcome, except requests with a bad token over the 60 a minute counter (see [Expiry emails from Keyring](alerts.md#expiry-emails-from-keyring)). `notify.webhook` has no user identity, `session_ref`, `user_agent` or address fields: the caller is Event Grid, checked by its Entra token.

`secret.import` is written once for the import request, and once more for each secret it writes, with that secret's `item_name` and its own outcome. `secret.multi_env_set` is written once for a value set across environments, and a `secret.create` or `secret.set` for each vault it goes to.

`secret.bulk_update`, `certificate.bulk_update` and `key.bulk_update` work the same way: one event for the request (`success`, or `failed` or `denied` with `partly_changed` or `none_changed`), and one for each item Keyring reached Key Vault for, with its `item_name` and its own outcome. An item already as asked is `success` with `no_change`; a certificate's backing secret or key is `refused` with `managed_item`; an item already at 15 tags is `refused` with `tag_limit`. The review page before it writes none.

A copy to another vault writes two events. `secret.copy.read` is the request's own, on the source vault and name, with the version read: `success` once the value was read, even if the write then failed. `secret.copy.write` is on the target vault and name, with the new version, or `denied` or `failed` with Key Vault's code. A refusal before the read (form token, step-up, reason, `audit_unavailable`, a target vault you can't see, a deleted target name) is a `secret.copy.read` event only, and no value was read. Key Vault's log may still show Keyring reading the secret's properties to check its reveal limit. The reason and ticket go on both.

`session.sign_in_failed` normally has no verified identity. A step-up with a verified ID token can identify the user even when it fails the additional check (`step_up_not_met`). Entra's own sign-in log has the rest. `session.expired` is written when a session ends other than by signing out. With no `reason_code` it ran out of time, and Keyring found or swept it, up to a minute later. `replaced` means the same browser signed in again, as every step-up does, and `too_many_sessions` that a new sign-in needed the room.

Normal page views leave a request line. The following actions also leave audit evidence.

- `export.csv` covers GET requests to every server CSV route and the executive report in CSV format. Success means Keyring returned CSV. It cannot prove the file was saved or that every source was available. Check the coverage rows. HEAD, successful HTML or JSON reports and browser-only downloads are outside this action.
- `settings.vault.set` records explicit selection of a vault for this session. `settings.applied` records effective limits and selected security policy at each successful process start, even if unchanged. Compare the snapshots with authorised deployment records. Keyring has no prior configuration database and cannot identify the administrator who changed deployment inputs. Existing events cover changes to reveal limits, certificate renewal and key rotation.
- `session.sign_in_required` records a protected GET or HEAD redirected for sign-in with `no_session`. The first anonymous visit to the home page is exempt. The refusal workbook panel, hunting query and burst emails exclude these redirects.
- `request.refused` covers rejected requests without a more specific action, including forms without a session, cross-site posts, rate limits and rejected page views. Read the outcome. `refused` means Keyring refused the request. `denied` means Azure denied it. The Sentinel rule for denials across vaults excludes this action. A missing page alone produces no event.

**Anonymous event limit.** Each process records the first 60 unsuccessful requests without a verified session or user per fixed minute, including sign-in redirects. This limits audit volume only. Request responses and request log lines are unchanged. Excess events reach neither audit output. **Status** shows the cumulative omissions separately from delivery losses. A warning reports each affected window's count on the next anonymous failure after the window closes or on graceful shutdown. Restart resets the counters. Signed-in refusals are uncapped. Event Grid has separate counters. Review the request log when investigating a burst, since the limited audit stream can understate its size.

### Client address

App Service and Container Apps put a front end in front of Keyring, so the address Keyring sees is the front end's. `trustedProxyHops` (`KEYRING_TRUSTED_PROXY_HOPS`) says how many proxies add to `X-Forwarded-For`. Keyring takes the address that many entries from the right of that header.

| Where Keyring runs | Value |
| --- | --- |
| App Service | `1` (the templates' default) |
| Container Apps ingress | `1` (the templates' default) |
| Another proxy (Front Door, Application Gateway) in front of either | `2` |
| Nothing in front, or run locally | `0` (Keyring's own default) |

With `0` Keyring ignores the header and records the socket peer, which behind a proxy is the proxy. Too high a value lets a browser choose the address recorded, by sending its own `X-Forwarded-For`. Confirm the value with the real-vault checklist.

### Where they go

| Host | Where | Table |
| --- | --- | --- |
| Container Apps | The Log Analytics workspace the template creates (`<name>-logs`) | `ContainerAppConsoleLogs_CL` (or `ContainerAppConsoleLogs` if the environment uses diagnostic settings) |
| App Service, with `logAnalyticsWorkspaceId` | That workspace, through a diagnostic setting | `AppServiceConsoleLogs`. The front end's own request log, `AppServiceHTTPLogs`, is left off: it records query strings, which hold search text, filters and names people looked up to share with, and it has a column for cookies |
| App Service, without it | The app's own file system, kept 7 days. See them with `az webapp log tail` or download with `az webapp log download`, from a network in `allowedIpRanges` or one that reaches the private endpoint: both go through the deployment (SCM) site, which the templates close to the rest, Cloud Shell included | None |
| VM | The systemd journal on the VM's own disk. See it with `az vm run-command invoke -g <rg> -n <name>-vm --command-id RunShellScript --scripts "journalctl -u keyring --no-pager \| tail -50"`. It goes when the VM is replaced, as for every new setting or image | None |

Without a workspace, App Service's file log or the VM's journal is the only record of who revealed what, and it doesn't last. Use a workspace for anything you'd want to look back on: on a VM that is the [audit sink](#audit-sink), `auditWorkspaceId`.

### Audit sink

The audit sink also sends Keyring's own audit events straight to a custom table, `KeyringAudit_CL`, in a Log Analytics workspace, through the [Azure Monitor Logs Ingestion API](https://learn.microsoft.com/azure/azure-monitor/logs/logs-ingestion-api-overview). It is separate from the console log tables above, keeps its own retention, and gives Sentinel typed columns. It works on any host where Keyring has its managed identity's local token service: App Service, Container Apps and Azure VMs today.

Three things are easy to mix up:

- **Keyring's own audit events**: what Keyring writes for each action (`src/audit/mod.rs`), always to standard output.
- **The audit sink**: the same events, also sent to `KeyringAudit_CL`. Optional.
- **Key Vault's audit log**: what Key Vault writes for every call it receives, which Keyring's audit pages read as you.

**Turning it on with the templates.** Set `auditWorkspaceId` to the resource ID of a workspace that exists: a Sentinel workspace in any resource group or subscription you can deploy to, or the one the Container Apps template makes. For that one, deploy without `auditWorkspaceId` first, then set it and deploy again. `infra/modules/audit-sink.bicep` then makes, in that workspace's resource group:

- the `KeyringAudit_CL` table, kept for `auditRetentionInDays` (default 365), and for as long as `auditTotalRetentionInDays` in an archive
- a data collection rule of kind `Direct`, so no separate data collection endpoint is needed, with a stream for the table and a transform that sets `TimeGenerated` from the event's `time`
- **Monitoring Metrics Publisher** on that one rule for Keyring's managed identity (`<name>-id`). Nothing else, and no role for any person

and sets `KEYRING_MANAGED_IDENTITY_CLIENT_ID`, `KEYRING_AUDIT_INGESTION_ENDPOINT`, `KEYRING_AUDIT_DCR_ID`, `KEYRING_AUDIT_STREAM`, `KEYRING_AUDIT_REQUIRED`, `KEYRING_AUDIT_MINIMISE` and `KEYRING_AUDIT_WORKSPACE_ID` on the app. Whoever deploys needs to be able to assign roles on the rule and to make the table and the rule (Owner, or User Access Administrator plus Contributor, on that resource group). Role assignments can take a few minutes to apply, so the first events may be retried until it does.

**Upgrade the table and data collection rule before the app.** Add `EventSequence` (long), `CorrelationId`, `ActorKind` and `AuditTarget` (strings) with the supplied templates. The updated Sentinel parser tolerates historical rows without these columns. Confirm ingestion with a test event. An outdated rule can reject an entire batch.

**Reduced records for agency ingestion.** With the sink configured, set `auditMinimise = true` in Bicep, `audit_minimise = true` in Terraform or `KEYRING_AUDIT_MINIMISE=true` directly. This removes actor object ID, sign-in name, user agent, vault and item names, versions, role details, recipient and share IDs, share dates, reasons and tickets from both audit outputs. Reason codes, time, source IP, tenant, session reference, correlation fields and writer remain. Treat those as sensitive metadata. Restrict console and workspace access. Request lines can still contain paths. This setting applies to new records and leaves older records unchanged.

The default remains full records for compatibility. Reduced records cannot support the per-vault Keyring activity view, identity lookups or rules that rely on omitted fields. Keyring hides that view when reduced records are on. Review Sentinel rules and existing retention before enabling it. The following field descriptions apply to full records.

**Who writes and who is named.** Keyring writes every row as its managed identity, and nothing else: no client secret, no second app registration, and never the signed-in person's token. Where a person is known, a full row names them in `ActorObjectId`, `ActorTenantId` and `ActorUpn`, taken from Keyring's verified session at the moment of the action. Fields without a verified value are omitted. Background work and refused sign-ins can have no known user. `WriterIdentityClientId`, `KeyringInstance` and `KeyringVersion` name the writer. Only Keyring's identity can add rows, and no identity Keyring has can read, change or delete them.

**Columns.** The schema version 1 fields as columns: `TimeGenerated` (from `time`), `EventId`, `EventSequence`, `CorrelationId`, `ActorKind`, `AuditTarget`, `SchemaVersion`, `Action`, `Outcome`, `ReasonCode`, `ActorObjectId`, `ActorTenantId`, `ActorUpn`, `SessionRef`, `ClientIp`, `UserAgent`, `Vault`, `ItemKind`, `ItemName`, `ItemVersion`, `KvRequestId`, `Reason`, `Ticket`, `Role`, `RoleScope`, `RoleDuration`, `NotifyType`, `NotifyRecipientCount`, `NotifyRecipients`, `NotifyEventCount`, `RevealLimitFrom`, `RevealLimitTo`, `SharePrincipalId`, `SharePrincipalType`, `ShareUntil`, `SharePath`, plus the writer columns. A workspace set up before a column was added needs the template run again, to avoid dropped fields or rejected batches. The list lives in `COLUMNS` in `src/audit/sink.rs`, and a test fails if the module or the event fields drift from it.

**Sending.** One background task sends a batch every 5 seconds, or as soon as 500 events are waiting, gzipped and under the API's 1 MB a call. A 429 or 5xx is retried with backoff, honouring `Retry-After`. A 401 or 403 (the identity lost its role) gets a fresh token and is retried. So does a web page in place of an answer, even with a 200: a proxy that blocks the endpoint hasn't kept the events. When any other 4xx (such as 400, 404 or 413) or a redirect refuses a batch, Keyring puts the whole batch back on the queue, sends its first row as a probe, and once HTTP 204 confirms it sends the rest while halving any sub-batch refused again and doubling the recovery batch size back up to 500 after each accepted batch (handling transient refusals, proxy body-size limits, and poison-row bursts without dropping good rows from a refused batch while running or when isolated during shutdown). A single row is dropped and counted in `dropped_rejected` only when it is refused alone repeatedly, a full-schema `audit.sink_probe` row (filling every column of `KeyringAudit_CL` with harmless synthetic values, respecting `KEYRING_AUDIT_MINIMISE`, and taking no sequence number so `EventSequence = 0`) is accepted with HTTP 204, and that row is then refused alone immediately with no retry wait in between; queued rows behind it are then sent at once. An endpoint check is never judged by another queued row (`rows[1]`), so a rule that refuses only reveal, share, role or reveal-limit columns fails the probe, drops nothing and closes `KEYRING_AUDIT_REQUIRED=true` after a minute; and re-testing the row immediately after an accepted probe (resetting the count from zero if the retest meets any `429`/`5xx`/unreachable wait) ensures a short outage ending during or after the check never drops a good record. Up to 10,000 events wait in memory; past that the oldest is dropped and counted, or the new one when the oldest is a reveal, copy, share or download that `KEYRING_AUDIT_REQUIRED` let through on the promise of its event. Events with nobody signed in are dropped from 9,000, so a flood of them can't push out the rest. Dropping any reserved or sensitive audit record (reveal, private key download, copy, share, revoke, reveal-limit loosening or purge — including any protected row in flight when shutdown grace expires) increments `dropped_protected`, logs an `ERROR` alarm, and triggers a health email to `KEYRING_NOTIFY_ADMINS` when health notices are enabled (immediately on the first drop, then at most once an hour with the running total, plus one separate 5-second final attempt after sink shutdown if shutdown dropped additional protected records). On shutdown (SIGTERM), Keyring finishes queued email (`Notifier::shutdown`, up to 10 seconds) while the audit sink is still open so every `notify.sent`, `notify.failed` and `status_unknown` audit row reaches Log Analytics, then flushes the audit sink for up to 10 seconds — halving refused batches and isolating poison rows without sleeping between a single row's first and second refusals, retrying straight away unless Azure's own `Retry-After` hasn't passed — and if sink shutdown dropped any protected record makes one separate 5-second final attempt to email `KEYRING_NOTIFY_ADMINS` (that final alarm's own `notify.*` row is written to standard output only because the audit sink has already closed); anything that couldn't be sent is counted and logged. Every event is also on standard output, so nothing is lost from the console log while the sink is down. Only status codes and counts are logged, never a row or token.

**Signed-in Status.** Last confirmed delivery is the UTC time this process received HTTP 204 from ingestion. Other 2xx responses are retried. Acceptance does not prove indexing or retention. Waiting includes queued events and the batch being sent or retried. Lost counts queue overflow, permanent rejection and shutdown drops, excluding retries. Reconcile drops against console records and investigate a growing backlog. Inspect each replica separately. The previous process’s counts and delivery time are unknown after a restart. Delivery stays unknown until a batch is confirmed. Off means the app has no direct sink.

**Health.** `/healthz/audit` needs no sign-in and shows only `status=ok`, `status=degraded` or `status=off`. Only an enabled integration includes counts and delivery time since start (`queued`, `in_flight`, `last_confirmed`, `sent`, `dropped_queue_full`, `dropped_rejected`, `dropped_protected`, `dropped_at_shutdown`, `failed_attempts`). `in_flight` counts events currently being sent or retried so a failing batch popped from the queue does not look empty; `last_confirmed` is the UTC RFC 3339 time of the last HTTP 204 acceptance or `unknown` before the first confirmed batch; `dropped_protected` counts dropped reserved or sensitive records (reveals, private key downloads, copies, shares, revokes, reveal-limit changes and purges) that raised an `ERROR` alarm. It answers 503 while degraded: while the startup probe is pending or has failed before the first HTTP 204 confirmation (including a 400 or 404), once an established sink has been failing for over a minute with no settled recovery since, or when its queue is full. After any 400, 404 or 413 rejection, Keyring keeps the whole batch on the queue, probes with the first row, halves any sub-batch refused again, and keeps failure state active until the entire refused batch is settled (so a single-row 204 cannot mask an unsettled batch or a broken rule). A row is counted once in `dropped_rejected` only when it is refused alone both before and immediately after (with no retry wait in between) a full-schema `audit.sink_probe` row is accepted with HTTP 204 (so a rule refusing reveal, share, role or reveal-limit columns fails the probe, drops nothing and degrades, while one malformed row cannot close a healthy idle site). Probe it from inside your network: the templates never let Azure Monitor's availability tests in, as those come from the internet. Or alert on Keyring's logs and turn on the [health emails](#health-notices). `/healthz` stays a liveness check and doesn't change.

**Requiring it.** With `auditRequired` (`KEYRING_AUDIT_REQUIRED=true`), Keyring refuses reveals, private key downloads, copies to another vault, sharing or revoking a share, loosening a reveal limit, and permanent deletes while the sink is degraded, with a page that says auditing is unavailable. Revoke in Azure if you can't wait. A rollback goes ahead, since it shows the old value to nobody. The refusal is itself an audit event (`reason_code` `audit_unavailable`). Off by default.

### Keyring activity

With `KEYRING_AUDIT_WORKSPACE_ID` set to the resource ID of the workspace that holds `KeyringAudit_CL` (the templates set it from `auditWorkspaceId`), each vault's audit page has two views: **Key Vault's log**, as before, and **Keyring activity**, the table's rows for that vault (`/v/<vault>/audit/keyring`). It shows what Keyring refused before Key Vault was asked, and the reason and ticket a person gave (#205), which Key Vault's log can't.

- It is read as the signed-in person, with their own Log Analytics token, the same as Key Vault's log. Keyring's managed identity can only write to the table and is never used to read it. Each person needs **Log Analytics Reader** on that workspace (or a table-level read role on `KeyringAudit_CL`); without it, the view says so and what to ask for.
- The same time ranges, filters (item, action, person), escaping and 500-row limit as the rest of the audit page.
- Without the setting, the view and its link aren't there, and nothing else changes.

Use a different workspace from the sink only if the table is copied there; Keyring reads the one you name.

**Sentinel.** `infra/sentinel` adds an ASIM parser, analytic rules (all off by default), hunting queries and a workbook for this table. See [sentinel.md](sentinel.md).

**Other hosts.** On an Azure VM or VMSS, set `KEYRING_MANAGED_IDENTITY_MODE=imds` and the sink gets its token from the Instance Metadata Service; `infra/vm/main.bicep` sets this up. AKS workload identity gets tokens another way and isn't supported yet. Hosts without a managed identity can't use the sink; their events still go to standard output.

```kusto
KeyringAudit_CL
| where TimeGenerated > ago(1d) and Action == "secret.reveal"
| project TimeGenerated, ActorUpn, ActorObjectId, Vault, ItemName, Outcome, ClientIp, WriterIdentityClientId
```

### Example queries

Who revealed secret values in the last week. With `json`:

```kusto
// Container Apps: ContainerAppConsoleLogs_CL and Log_s.
// App Service: AppServiceConsoleLogs and ResultDescription.
ContainerAppConsoleLogs_CL
| where TimeGenerated > ago(7d)
| extend e = parse_json(Log_s)
| where tostring(e.kind) == "audit" and tostring(e.action) == "secret.reveal"
| project TimeGenerated, actor_oid = tostring(e.actor_oid), vault = tostring(e.vault),
    item = tostring(e.item_name), outcome = tostring(e.outcome), client_ip = tostring(e.client_ip)
| order by TimeGenerated desc
```

With `text`:

```kusto
ContainerAppConsoleLogs_CL
| where TimeGenerated > ago(7d)
// What a browser or a person sent (user_agent, ticket, reason) is last on
// the line. Leave it out, or it could name fields of its own.
| extend fields = extract(@"^(.*?)( user_agent=| ticket=| reason=|$)", 1, Log_s)
| where fields has "kind=audit" and fields has "action=secret.reveal"
| extend actor_oid = extract(@"actor_oid=(\S+)", 1, fields), vault = extract(@"vault=(\S+)", 1, fields),
    item = extract(@"item_name=(\S+)", 1, fields), outcome = extract(@"outcome=(\S+)", 1, fields)
| project TimeGenerated, actor_oid, vault, item, outcome
| order by TimeGenerated desc
```

Reveals and private key downloads with their reasons and tickets (`KEYRING_REQUIRE_REASON`), with `json`:

```kusto
ContainerAppConsoleLogs_CL
| where TimeGenerated > ago(7d)
| extend e = parse_json(Log_s)
| where tostring(e.kind) == "audit"
    and tostring(e.action) in ("secret.reveal", "certificate.download_private_key")
| project TimeGenerated, actor_upn = tostring(e.actor_upn), vault = tostring(e.vault),
    item = tostring(e.item_name), outcome = tostring(e.outcome), reason_code = tostring(e.reason_code),
    reason = tostring(e.reason), ticket = tostring(e.ticket)
| order by TimeGenerated desc
```

A refused one has `outcome` `refused` and `reason_code` `reason_required`, and no reason.

Everything Keyring refused or Azure denied in the last day, with `json`:

```kusto
ContainerAppConsoleLogs_CL
| where TimeGenerated > ago(1d)
| extend e = parse_json(Log_s)
| where tostring(e.kind) == "audit" and tostring(e.outcome) in ("refused", "denied")
| summarize count() by tostring(e.actor_oid), tostring(e.action), tostring(e.reason_code)
```

An event joined to Key Vault's own log row by `kv_request_id`, with `json`. Key Vault records the caller's `x-ms-client-request-id` as its correlation ID: the `CorrelationId` column in both `AZKVAuditLogs` and `AzureDiagnostics`. That column is still to be confirmed on a real vault (see the real-vault checklist):

```kusto
let keyring = ContainerAppConsoleLogs_CL
| where TimeGenerated > ago(1d)
| extend e = parse_json(Log_s)
| where tostring(e.kind) == "audit" and isnotempty(e.kv_request_id)
| project TimeGenerated, action = tostring(e.action), kv_request_id = tostring(e.kv_request_id),
    client_ip = tostring(e.client_ip);
AZKVAuditLogs
| where TimeGenerated > ago(1d)
| join kind=inner keyring on $left.CorrelationId == $right.kv_request_id
| project TimeGenerated, action, OperationName, ResultSignature, CallerIpAddress, client_ip
```

Key Vault's own diagnostic logs (what the audit view reads) are separate and record every call, whether it came through Keyring or not.

## Email

> **ACS Email is being retired.** Microsoft ends it on 30 September 2028, and since 23 October 2026 has limited it for customers who had no Communication Services resource before then ([Microsoft's guide](https://learn.microsoft.com/azure/communication-services/acs-retirement-and-breaking-changes-guide)). Keyring has no other way to send email yet. Expiry email through `infra/alerts` and an action group doesn't use your ACS resource.

Optional. Keyring can send email notices through Azure Communication Services (ACS), as its managed identity. Each kind of notice (expiry, access requests, watched reads, deletes and bulk changes, role use, health) is added by its own change. So far: `expiry`, pushed by Event Grid to `/hooks/eventgrid` (see [Expiry emails from Keyring](alerts.md#expiry-emails-from-keyring)), access requests to a vault's owners (see [Access requests](#access-requests)), and health notices to the admins (see [Health notices](#health-notices)), watched reads, deletes and bulk changes, and role use (see [Activity emails](#activity-emails)), and shares (see [Sharing a secret](../README.md#sharing-a-secret)).

**Turning it on with the templates.** Set `notifyDomain` to `AzureManaged` or to your own domain name. `infra/modules/notify.bicep` then makes, in Keyring's own resource group (so they aren't shared with any other workload):

- an Email Communication Service and one domain: an Azure-managed one (`<random>.azurecomm.net`) or yours
- a Communication Services resource linked to that domain
- a custom role, **Keyring email sender (`<name>`)**, holding exactly two actions, `Microsoft.Communication/CommunicationServices/Read` and `Microsoft.Communication/CommunicationServices/Write`, assigned directly to Keyring's managed identity on that one Communication Services resource

and sets `KEYRING_MANAGED_IDENTITY_CLIENT_ID`, `KEYRING_NOTIFY_ACS_ENDPOINT`, `KEYRING_NOTIFY_SENDER` (`DoNotReply@<domain>`) and, from `notifyTypes`, `notifyAdmins` and `notifyAllowedDomains`, the matching settings on the app. Whoever deploys needs to be able to create role definitions and assign roles in the resource group (Owner, or User Access Administrator plus Contributor).

**Why that role.** Azure has no "send email" permission under `Microsoft.Communication`, so Read and Write on the Communication Services resource is the narrowest role that can send (Microsoft's managed identity email sample uses the same pair). Write also lets the holder change that one resource's settings, such as its linked domains. The role has no `ListKeys` or `RegenerateKey`, no Email Service permission, no data action and no wildcard. It's assigned to the identity directly, not through an Entra group: group assignments don't work for managed identities with ACS. Keyring uses no access key, connection string or SMTP password, and the templates never read or output one.

**A custom domain takes two deployments.** Azure refuses to link a domain before it is verified, and the domain is made by the first deployment. Deploy first with `notifyDomainVerified` set to `false` (`notify_domain_verified` in Terraform), verify the domain as below, then deploy again with `true`. Until then Keyring runs, but its email is refused. In the portal, open the Email Communication Service, then the domain, then **Provision domains**, and add the TXT record it shows (domain ownership), the SPF record (`v=spf1 include:spf.protection.outlook.com -all`, merged with any SPF record you already have) and the two DKIM CNAME records, then select **Verify** for each. Add a DMARC record (`_dmarc.<domain>` TXT, `v=DMARC1; p=quarantine; rua=mailto:<your report address>`) as your mail policy says. Mail from an unverified domain is refused. An Azure-managed domain needs none of this, but its sender address can't be changed and it has the low limits below.

**ACS's own limits.** By default, per subscription: an Azure-managed domain sends at most 5 emails a minute and 10 an hour (fixed); a custom domain 30 a minute and 100 an hour, which a support request can raise once the domain's failure rate is under 1%. At most 50 recipients an email and 10 MB a request. Over a limit, ACS answers 429 with `Retry-After`: Keyring waits, for up to 65 minutes an email, and those behind it wait too, so some come late. They wait in memory: what is still waiting when Keyring restarts is lost, but for expiry emails, which Event Grid asks for again. Keyring's own rate limit below is per recipient, so a busy deployment on a managed domain will meet ACS's limit first: use a custom domain for anything beyond a trial.

**Settings.**

| Variable | What it's for |
| --- | --- |
| `KEYRING_NOTIFY_ACS_ENDPOINT` | The Communication Services resource's endpoint, `https://<resource>.<geography>.communication.azure.com`. HTTPS, on `communication.azure.com`, with nothing after the host. Needs `KEYRING_MANAGED_IDENTITY_CLIENT_ID`: email is sent only as that identity. Every other `KEYRING_NOTIFY_*` setting is refused without it |
| `KEYRING_NOTIFY_SENDER` | Needed with the endpoint. The sender, a `DoNotReply@<verified domain>` address. One plain address: no display name |
| `KEYRING_NOTIFY_TYPES` | Which notices are on, separated by commas: `expiry`, `access-requests`, `watched-reads`, `destructive`, `role-use`, `health`, `shares`. Default: none |
| `KEYRING_NOTIFY_ADMINS` | Addresses, separated by commas, for health and fallback notices. At most 20 |
| `KEYRING_NOTIFY_ALLOWED_DOMAINS` | Domains, separated by commas. Every recipient must be in one, exactly (a subdomain is a different domain). Admins must be too. Default: any domain |
| `KEYRING_NOTIFY_RATE_PER_HOUR` | Emails an hour to one recipient for one type, 1 to 1000. Default 20 |
| `KEYRING_NOTIFY_AUDIT_RECIPIENTS` | `true` to put recipients' addresses on the `notify.*` audit events. Off by default: addresses are personal data |
| `KEYRING_NOTIFY_OWNER_ON_READ` | With `watched-reads` on: `true` to send watched-read emails to the item's `owner` as well as its `notify` addresses. Off by default. See [Activity emails](#activity-emails) |
| `KEYRING_EVENTGRID_AUDIENCE` | With `expiry` in the types: the `aud` the Event Grid token on `/hooks/eventgrid` must have, compared exactly. An app ID URI (`api://...` or `https://...`) or a GUID. Default: `api://<ENTRA_CLIENT_ID>`. Refused without `expiry` |
| `KEYRING_EVENTGRID_SUBSCRIPTIONS` | With `expiry` in the types: subscription IDs (GUIDs), separated by commas, at most 50, whose Key Vaults may send expiry events to `/hooks/eventgrid`. Compared in any case. An event from a vault in another subscription refuses the delivery with `subscription_not_allowed`. Unset, or set to an empty value, accepts any subscription, with a warning at start; set it. The host templates refuse `expiry`, so this is only for a Keyring you host another way. Refused without `expiry` |
| `KEYRING_NOTIFY_BURST_THRESHOLD` | With `health` on: more than this many refused or denied requests from one person or address in 15 minutes is a burst, 1 to 1000. Default 20. See [Health notices](#health-notices) |
| `KEYRING_CLIENT_SECRET_EXPIRES` | With `ENTRA_CLIENT_SECRET` only: the secret's expiry date, `YYYY-MM-DD` (Keyring can't read it from Entra). Keyring refuses to start with a malformed date, or with this set and no client secret (signing in with the managed identity has no secret to expire). Without email and `health` on, it is only logged at start |

Each address is parsed strictly: one `name@domain`, no display name, quotes, spaces, commas or line breaks. Keyring refuses to start on one that isn't.

**What an email holds.** The subject is `[Keyring]`, the type, and the item when there is one, such as `[Keyring] Expiry: secret db-password in kv-prod`, so mail rules can route it. The body (plain text and HTML) has a heading, a few lines, the item and vault, who and when, and a link to the item in Keyring. Never a secret value, token, private key or Azure error message. The reason a person typed is only ever in an access request (see [Access requests](#access-requests)). Any free text has control and invisible characters taken out, and the HTML part is escaped. Only `to` recipients are used, never cc or bcc. Open and click tracking is off.

**Sending.** One background task sends each email with `POST /emails:send?api-version=2025-09-01` and a token for `https://communication.azure.com` from Keyring's managed identity. Each email gets a `Repeatability-Request-Id` and `Repeatability-First-Sent`, and once a try may have got through, every one after it sends the same ID, time and body, so ACS can tell a retry from a new email. After a clear no (a 429, 401 or 403) nothing was sent, so the next try has a new ID: ACS [answers the same one with the same no](https://learn.microsoft.com/rest/api/communication/repeatable-requests) for five minutes. A 429, 408 or 5xx is retried with backoff, honouring `Retry-After`; a 409 means ACS is still working on the first try and is checked again the same way; a 401 or 403 gets a fresh token and one more try, and a second one drops the email. ACS only remembers a request for five minutes, so an email that may have got through and wasn't accepted by then is given up (a 412 means the same), and is never sent again under a new ID, which could send it twice. An expiry email is the exception: Event Grid is told that it didn't go, and asks again for a day, so one that ACS did take after all can come twice. Any other refusal drops it. After nothing but 429s, nothing is with ACS, so the email isn't given up for 65 minutes: its limits are by the hour. Otherwise a `Retry-After` past the five minutes gives it up without asking again. Once accepted, Keyring checks its result at most three times and counts it as delivered, failed or unknown. Up to 1,000 emails wait in memory; security-critical alerts (`health`, `destructive` and `role-use`) are sent ahead of routine notices (`expiry`, `access-requests`, `watched-reads` and `shares`), use their own 10,000-entry rate-limit map, and preempt routine notices backed off on ACS 429. After at most 8 consecutive priority alerts, Keyring sends one waiting routine notice (preferring `expiry` and `access-requests` in FIFO order so neither starves the other behind `watched-reads` or `shares`). When the queue is full, a priority alert evicts the oldest `watched-reads` or `shares` notice first, then the oldest `expiry` notice (which Event Grid retries on 503 for up to 24 hours), and an `access-requests` notice only last (since no caller retries it automatically) rather than dropping the priority alert; every evicted or dropped email logs a `warn`, increments `dropped_queue_full` on `/healthz/notify`, and writes a `notify.failed` audit event with `reason_code=queue_full`. On shutdown, Keyring sends what is queued for up to 10 seconds.

**Audit.** Each email gets one audit event: `notify.sent` (`success`, or `status_unknown` when its result wasn't known after three checks) or `notify.failed` (`delivery_failed` or `delivery_canceled` from ACS, `rejected`, `gave_up`, `gave_up_maybe_sent` when a try may have reached ACS, even if a later one was refused, `queue_full`, `recipient_rate_limited` once an hour for each person over their limit, or `shutdown`), with `notify_type`, `notify_recipient_count` and the item. A failed result's message from Azure is never read into an event, email or log line: only the status.

**Health.** `/healthz/notify` needs no sign-in and shows `status=ok`, `status=degraded` or `status=off`. Only an enabled integration includes counts since start (`queued`, `delivered`, `failed`, `unknown`, `dropped_queue_full`, `dropped_at_shutdown`, `rate_limited`, `not_allowed`, `invalid`, `failed_attempts`). No addresses. It answers 503 while degraded: sending has been failing for over a minute with no success. With nothing to send there is no success to clear it, so it also ends once nothing has failed for an hour.

### Access requests

With `access-requests` in `KEYRING_NOTIFY_TYPES`, a "You don't have access" page from a Key Vault RBAC refusal (`ForbiddenByRbac`) that offers no PIM **Activate** gets **Request access**, and My access lists **Request** for each Key Vault role the person neither holds nor is eligible for. Without it, both pages are exactly as before.

The form at `/v/{vault}/my-access/request` names the role (fixed by the page), the scope (the item the person was on, or the whole vault), a reason (5 to 200 characters, cleaned as for [reasons](#a-reason-before-a-value-is-shown)) and an optional ticket (matched against `KEYRING_REASON_TICKET_PATTERN` when that is set). It works whatever `KEYRING_REQUIRE_REASON` says. Form token, origin check and vault binding as on every form; no step-up.

| What | Where it comes from |
| --- | --- |
| To | The vault's `keyring-owners` ARM tag, read as the person from Resource Graph. When it names nobody, or the vault can't be read in time, `KEYRING_NOTIFY_ADMINS`. A vault Resource Graph doesn't list for the person, as with no role on it yet, goes to the admins too when Key Vault shows that it is in this organisation; any other name is "not found" and nothing is sent |
| Copy | The requester's sign-in name from their session, when it is one plain address. Never an address from the form. It is a separate email with its own wording and no links, so it never shows who the owners or admins are |
| Allow-list and rate limit | `KEYRING_NOTIFY_ALLOWED_DOMAINS` and `KEYRING_NOTIFY_RATE_PER_HOUR` apply to every recipient, the requester included |
| Limit | One request per person, vault and role an hour, and at most 10 live requests for one person across every vault and role, in memory, for at most 10,000 at once. A full map refuses new requests rather than forgetting live ones. Over the limit: `refused` with `rate_limited`, nothing sent, and it counts towards the [refusal burst](#health-notices) |

**What the email holds.** The subject `[Keyring] Access request`. Fixed text saying Keyring keeps no request (and, unless sharing can grant it, that Keyring can't grant access itself); the requester's sign-in name, the role's name, the vault, the scope (for `Key Vault Certificate User` on a certificate, noting the private key lives in the secret of the same name), the time; links to the Azure portal (the vault's secrets, certificates or keys list for one item so an owner grants access on that item's own IAM page, or the vault's **Access control (IAM)** page for the whole vault — built from `https://portal.azure.com` and the vault's ARM resource ID from Resource Graph, checked as a Key Vault resource ID, or the portal's vault list when that wasn't read) and to Keyring's Access view for the vault. With `KEYRING_SHARING=true`, a request for Key Vault Secrets User on one secret links first to that secret's Share page in Keyring, explains that without PIM Azure won't end the access on the end date (Keyring marks it Overdue and someone revokes it), and the requester's separate copy says an owner shares the secret from Keyring or gives them the role in Azure. The reason and ticket are each in their own labelled field, and only when a mail client couldn't turn them into a link: a reason is quoted only when it has no `@`, no full stop with a letter or digit straight after it (`word.tld`, `www.x`, `10.0.0.1`), no colon with anything but a space after it (`https:`, `mailto:`), no two slashes in a row, and no phone number (seven digits together, dates aside), look-alike characters (full-width and ideographic stops, colons, at signs and slashes, and characters that Unicode folds into them, such as `⒈`) included. A ticket is quoted only when it matched `KEYRING_REASON_TICKET_PATTERN` (or, with no pattern set, is up to 32 letters, digits, `-`, `_`, `#` and `/`) and passes the same check, phone numbers aside. Otherwise the field says one was given and is in Keyring's audit log. The audit event always has the full reason and ticket.

**What the person sees.** "Access request submitted" names the role, vault and chosen scope without promising delivery. The same receipt appears whether the email was queued, had no allowed recipients, or hit a recipient's hourly rate limit, so the page never reveals whether the vault has owners or whether a specific owner is rate-limited. If Keyring's global email queue is full or Keyring is restarting (which reveals nothing about owners), Keyring returns HTTP 503 ("Keyring couldn't send your request right now") and releases the requester's hourly rate-limit slot so they can try again rather than waiting for an approval that was never sent. The vault list already shows the `keyring-owners` tag to anyone who can see the vault, so naming them on the form would show nothing new, but the form doesn't.

### Activity emails

Three types, each on only when named in `KEYRING_NOTIFY_TYPES`. Each sends when the action succeeded. A denied or refused action sends nothing. A failed one sends only when Azure gave no clear answer to a delete, purge, bulk change or role change, which the email says, or when a bulk change changed some of its items. The trigger is the audit event in memory, so it works with the audit sink off.

| Type | Actions | Who gets it |
| --- | --- | --- |
| `watched-reads` | `secret.reveal`, `certificate.download_private_key`, `secret.copy.read`, `secret.rollback` | The item's `notify` addresses, and its `owner` with `KEYRING_NOTIFY_OWNER_ON_READ=true`. An item with neither sends nothing. Read from the tags Keyring already had from the read, with no extra call |
| `destructive` | `secret.delete`, `certificate.delete`, `key.delete`, `secret.purge`, `certificate.purge`, `key.purge`, and `secret.bulk_update`, `certificate.bulk_update`, `key.bulk_update` | The vault's owners from its `keyring-owners` ARM tag, or `KEYRING_NOTIFY_ADMINS` when it has none or it can't be read. A bulk change is one email for the request, listing up to 50 changed item names and then "and N more"; one that changed some items and not others still sends, for the ones that changed. When Azure gave no clear answer the change may have been made, so the email is sent and says that |
| `role-use` | `role.activate` and `role.deactivate`. A role that needs approval sends nothing, as Azure turns it on later and Keyring doesn't see it: use PIM's own alerts for those | The vault's owners, or the admins, as above. With the role's name, the scope and the duration |

The person who acted isn't emailed about their own action (compared by mailbox, so case and `+tag` don't matter), unless they are the only address left. Each email says who (their sign-in name, or "an unnamed person" when it isn't one plain address), what (fixed words), when, the client address (only when it parses as an IP address) and links to the vault's audit view (Keyring activity when `KEYRING_AUDIT_WORKSPACE_ID` is set). It never holds a value, a token, a reason, a PIM justification, a description, a tag value or Azure's message: it says a reason or justification was given and that it is on the event in Keyring's audit log. A ticket is shown only when it matches `KEYRING_REASON_TICKET_PATTERN`.

**Set `KEYRING_NOTIFY_ALLOWED_DOMAINS` before turning `watched-reads` on.** Anyone who can write an item's tags can put any address in `notify` and then read the item to send that address mail. Besides the per-recipient limit (`KEYRING_NOTIFY_RATE_PER_HOUR`), one item sends at most 4 watched-read emails an hour. The fourth says it is the last for up to an hour; later reads in that time are in the audit log only. The last email one person can have within the hour says so in the same way, whatever items it was about, and the first one Keyring doesn't send them after it is in the audit log as `notify.failed` with `recipient_rate_limited`. A watched-read email names who read the item. It gives the address they came from only when `KEYRING_NOTIFY_ALLOWED_DOMAINS` is set, since otherwise whoever writes the `notify` tag chooses who learns it. A ticket is shown only when it is letters, digits, `-`, `_` and `#`. A role turned on at a scope above the vault (a resource group or subscription) is sent to the admins as well as the vault's owners.

**A watcher can be taken off first.** Whoever can change an item's tags can take an address out of `notify`, in Keyring or outside it, and a read after that tells nobody who was removed. In Keyring any change that writes the item's tags can do it (Edit details, a bulk change, Set a new value, Set across environments, an import with a `notify` column, a copy onto it with Tags ticked), so look for `secret.update`, `secret.bulk_update`, `secret.set`, `secret.import` and `secret.copy.write`, or `certificate.update` and `certificate.bulk_update`; the events don't say which tags changed. To hear of every read of a secret whatever its tags say, use the log alert for a watched secret ([Access alerts](alerts.md#access-alerts)): it works from Key Vault's own log.

The vault's owners are read from Resource Graph as the signed-in person, after the request has answered, in a task with a 10 second limit, so the action is never slowed or failed by it.

### Health notices

With `health` in `KEYRING_NOTIFY_TYPES`, Keyring emails `KEYRING_NOTIFY_ADMINS` (and nobody else) when it is in trouble itself. Each email has the subject `[Keyring] Health`. With `health` on and no admins, nothing is sent and a line at start says so.

| Email | When | What to do |
| --- | --- | --- |
| **Keyring's audit sink is failing** | The audit sink has been degraded (see [Audit sink](#audit-sink)) for over five minutes. Says how many events were dropped since then and how many are waiting | Check Keyring's identity still has Monitoring Metrics Publisher on the data collection rule, and that the ingestion endpoint can be reached. `/healthz/audit` shows the current state. With `KEYRING_AUDIT_REQUIRED` on, reveals, private key downloads, copies to another vault, shares, revokes, reveal-limit loosening and permanent deletes are refused until it recovers |
| **Keyring's audit sink has recovered** | The sink is sending again after an incident that was emailed. Says roughly how long it failed and how many events were dropped in that time | Nothing, unless events were dropped: those are missing from `KeyringAudit_CL` but are still in Keyring's standard output log |
| **Protected audit records were dropped from Keyring's audit sink** | Immediately on the first drop (on the next 30-second health check, without waiting five minutes and even when the sink is not degraded), then at most once an hour with the newly dropped and running totals, plus one separate 5-second final attempt after sink shutdown if shutdown dropped additional protected records (that final alarm's own `notify.*` audit row is on standard output only) | Reconcile the missing event(s) against Keyring's standard output console log immediately and inspect `/status` and `/healthz/audit` (`dropped_protected`, `dropped_rejected`, `dropped_queue_full`, `dropped_at_shutdown`) |
| **Many refused requests in a short time** | More than `KEYRING_NOTIFY_BURST_THRESHOLD` (default 20) requests refused or denied from one person, or, with nobody signed in, from one client address, within 15 minutes. A bulk change or an import counts once, however many items it had. Names the person by sign-in name (or "an unnamed caller") or the address, the count, and the reason codes seen (such as `step_up_required`, `typed_name_mismatch` or Azure's `ForbiddenByRbac`). Links to that person's activity report, which has what Key Vault refused. What Keyring refused itself, and everything with nobody signed in, is only in Keyring's own audit log | Look in the report and in Keyring's audit log, and check whether it was them: a script with the wrong access, someone looking for what they can reach, a stolen session, or a scanner. You won't get another email about the same person or address until they have had no refusal for 15 minutes |
| **Keyring's client secret expires soon** | `KEYRING_CLIENT_SECRET_EXPIRES` is 30, 14, 7 or 1 days away, or today. One email at each step, tried again each hour until the email service accepts it | Make a new client secret, set `ENTRA_CLIENT_SECRET` and `KEYRING_CLIENT_SECRET_EXPIRES`, and restart (see [Rotating secrets](#rotating-secrets)), or move to the managed identity |
| **Keyring's client secret has expired** | The day after the date. One email | As above. Nobody can sign in until it is replaced |
| **Emergency account signed in to Keyring** | The Entra account configured in `KEYRING_EMERGENCY_ACCOUNT_OID` signed in | Confirm the sign-in was authorised for an active incident, review Keyring, Entra ID and Key Vault audit logs, rotate the emergency account credentials after use and restart Keyring once the incident closes |

"The audit sink is failing" is tried again each hour too, for as long as it fails, until the email service accepts it. Each copy of Keyring watches for itself, so with more than one `replicas` you get one email from each.

These counters live in memory. After a restart Keyring may send the current step of the secret's expiry once more and starts each count afresh. A sink incident that began before the restart counts from when Keyring first sees it degraded.

When email itself can't be sent, there is no email about it. Keyring logs one `warn` line when sending starts failing and one `info` line when it works again, and `/healthz/notify` answers 503 meanwhile. Point an HTTP probe at `/healthz/notify` and `/healthz/audit` if you need to hear about either without email.

Refusals are counted in memory as each audit event is written, so this works with the audit sink off. Only recorded `refused` and `denied` events count. Sign-in redirects and email's own `notify.*` events are excluded. At most 10,000 people and addresses are tracked at once: past that, new ones aren't counted until older ones go quiet, and a `warn` line says so. At most 10 burst emails about people go out in an hour, whoever they are, and 5 about addresses, on top of the per-recipient rate limit: requests with nobody signed in can't use up the emails about people. The last of each says that it is, and a burst that found no room is emailed once there is some, if it is still going on. The emails never hold a secret value, token, Azure error message or the reason a person typed: only fixed text, counts, dates, reason codes, the sign-in name or address, and a link Keyring built from `APP_BASE_URL`.

## Step-up before sensitive actions

Keyring can ask for a stronger or more recent sign-in before it reveals a secret value, downloads a certificate with its private key, rolls a secret back, copies a secret to another vault, shares one or takes a share back, turns a PIM role on, loosens a reveal limit or purges anything. The person sees "Your organisation asks you to confirm it's you before showing values.", signs in with Microsoft again, and comes back to the same confirmation step. Nothing runs until they confirm again.

Two optional settings, which can be used alone or together. With neither, nothing changes.

- `stepUpAuthContext` (`KEYRING_STEP_UP_AUTH_CONTEXT`): a Conditional Access authentication context ID, `c1` to `c99`. Keyring asks Entra for it with the OpenID Connect `claims` parameter, `{"id_token":{"acrs":{"essential":true,"value":"c1"}}}`, and reads the answer from the `acrs` claim of the verified ID token. Needs Entra ID P1.
- `stepUpMaxAge` (`KEYRING_STEP_UP_MAX_AGE`): minutes since the person last entered their credentials (the ID token's `auth_time`). Older than that, and Keyring sends them to sign in with `prompt=login` and `max_age`. Works without Conditional Access. **Add the optional claim `auth_time` to the ID token first** (README, app registration step 3, or the Terraform module, which adds it): without it no sign-in is ever recent enough, and every sensitive action ends at "Couldn't confirm it's you".

A bad value (`c0`, `c100`, `15m`) stops Keyring at start rather than turning the check off.

**This is a check Keyring makes, not Key Vault.** Key Vault doesn't know about it, so anyone with access can still read the same values with the Azure CLI or the portal. It raises the bar for someone holding a stolen Keyring session cookie, but only while that session's own sign-in doesn't meet the settings. Once a person has confirmed it's them, their session meets an authentication context until it ends (at most `KEYRING_SESSION_MAX_MINUTES` minutes after sign-in), so a cookie stolen after that passes too. Set `stepUpMaxAge` as well to make it lapse sooner. To make Key Vault itself need the stronger sign-in, use a Conditional Access policy on Azure Key Vault (or Azure management) as a cloud app as well.

### Create the authentication context

1. In the Entra admin centre, go to **Entra ID > Conditional Access > Authentication contexts** and select **New authentication context**.
2. Give it a name people will understand, such as "Read secret values", and a description. Tick **Publish to apps**.
3. Note its ID (`c1` to `c99`). That is the value for `stepUpAuthContext`.

### Create a Conditional Access policy for it

1. Go to **Entra ID > Conditional Access > Policies** and select **New policy**.
2. **Users**: the people who use Keyring, or a pilot group first.
3. **Target resources**: choose **Authentication context** and pick the one you made.
4. **Grant**: what a sensitive action needs, for example **Require authentication strength** (phishing-resistant MFA) or **Require device to be marked as compliant**.
5. **Session**: optionally **Sign-in frequency**, **Every time**, so the context is only met by a sign-in made just now.
6. Start in **Report-only**, check the sign-in logs, then turn it on.

Then set `stepUpAuthContext` and redeploy. Test with an account in the policy and one outside it.

If Entra can't let the person through (an unregistered method, a device that isn't compliant), the sign-in page says the organisation's sign-in rules weren't met, with the AADSTS code. If Entra lets the sign-in through but `acrs` doesn't have the context (for example the context isn't published to apps), Keyring refuses it with "Couldn't confirm it's you" and a link back to the confirmation step. It doesn't send the person round again. Both write an audit event: `step_up_required` when an action is stopped to ask, and `step_up_not_met` on a `session.sign_in_failed` event when the sign-in came back without it.

Not yet confirmed on a real tenant: whether Entra puts `acrs` in the ID token (which is what Keyring reads), the AADSTS code it returns when the policy can't be met, and that `max_age` gives a fresh `auth_time`. See the step-up rows in [real-vault-checklist.md](real-vault-checklist.md).

## A reason before a value is shown

Keyring can ask for a reason, and optionally a ticket reference, before it shows a value or changes anything. The reason and ticket go on the action's audit event, so the log says why as well as who.

- `requireReason` (`KEYRING_REQUIRE_REASON`): `off` (the default), `reveal` (before a secret value is shown, copied to another vault or shared, a certificate is downloaded with its private key, or a reveal limit is loosened), or `all` (those, and every create, change, enable or disable, rotation, rollback, delete, recover and purge).
- `reasonTicketPattern` (`KEYRING_REASON_TICKET_PATTERN`): a regular expression the ticket must match, such as `(INC|CHG)[0-9]{7}`. It is always matched against the whole ticket (Keyring wraps it in `^(?:...)$`), and the ticket is at most 64 characters. Keyring only checks the shape. It doesn't call any ticket system. Leave it unset to ask for a reason only. Setting it while `requireReason` is `off` stops Keyring at start.

A bad value (`on`, `reveals`, a pattern that doesn't compile, or one over 200 characters or with large counted repeats) stops Keyring at start rather than turning the check off.

The reason is 5 to 200 characters, counted in characters, not bytes. Line breaks, tabs, the escape character and other control or invisible formatting characters become a single space before the reason is checked and logged, so a reason can't start a new log line, colour a terminal or forge a field in either log format. The form tells people not to type secrets, passwords or personal details into it. Treat the logged reason as free text a person typed: anyone who can read Keyring's logs can read it.

The reveal button and the confirmation pages show the reason field. Any other form that reaches an action needing a reason without one (for example the Show value buttons on the versions page) gets a page asking for it, which posts the same form again. Secret values are never carried to that page: a create, "Set a new value" or "Set across environments" form is shown again itself, with everything that was typed but the value. The check runs after the form token and step-up checks and before any value is read. A step-up sign-in brings the person back to the confirmation step, where they give the reason again: it is never put in an address. A missing or bad reason writes an audit event with `reason_required`.

**This isn't a hard control.** Key Vault doesn't know about it. Anyone with access can still read the same value with the Azure CLI or the portal, and no reason. It's for the Keyring path and for audit.

## Password policy

`passwordPolicy` (`KEYRING_PASSWORD_POLICY`) sets rules for a password a person types or pastes into Keyring. It is one line of comma-separated parts, such as `min=14,upper,lower,digit,symbol,max-repeat=3,common`. Names are matched in any case and spaces around a part are ignored.

| Part | What it asks for | Default when left out |
|---|---|---|
| `min=N` | At least N characters, 1 to 256. Counted in characters (Unicode scalar values), not bytes, so `ü` or `日` is one. Only visible characters count: letters, numbers, punctuation, symbols and spaces. Invisible ones (control and format characters such as zero-width spaces and joiners, the soft hyphen and the byte order mark, fillers, private-use and unassigned code points), combining marks (such as the accent in a decomposed `é`) and line breaks aren't counted. A value may hold them; they just don't count | No minimum |
| `upper` | An upper case letter, in any alphabet | Not needed |
| `lower` | A lower case letter, in any alphabet | Not needed |
| `digit` | A digit, 0 to 9 | Not needed |
| `symbol` | A punctuation mark or symbol, such as `!`, `#`, `%` or `€` (Unicode categories P and S). Invisible characters, combining marks, spaces and unassigned code points are never a symbol | Not needed |
| `max-repeat=N` | No character more than N times in a row, 1 to 64. Characters that don't count are left out first, so an invisible character between two letters doesn't break up a run | No limit |
| `common` | Not on Keyring's built-in list of about 1,000 common passwords, compared in lower case with characters that don't count left out, so `password` followed by a zero-width space or a line break is still `password` | Not checked |

Unset means no policy: the forms behave as they did before. An unknown part, a part given twice, a number out of range, a value on a part that doesn't take one, or an empty part stops Keyring at start rather than turning the check off. 256 is the generator's longest password, so a policy can always be met by a generated value.

**Where it applies.** Every route that saves a new value into a Password secret (the plain type, with no Keyring content type) or the `password` field of a Login secret: Create a secret, Set a new value, Set across environments, and import from a file. On Set a new value the type comes from the secret's content type in Key Vault, never from the form, so a post can't dodge the check by naming another type. Import only ever writes plain secrets: a row with one of Keyring's own content types (`application/vnd.keyring.`) is refused whether or not a policy is set, and typed secrets are made on the Create form. Each row that would be written is checked as a Password, including a row that gives a new value to an existing Login or other typed secret, which becomes a plain secret. A row that misses the policy is skipped and named in the preview with "Its value doesn't meet Keyring's password policy.", which names no rule; the rest of the file is imported as usual, and the preview says once what the policy asks for. Edit details never sends a typed secret's content type, and refuses a Keyring content type typed onto a plain secret. So no route turns a secret into a Login without its password being checked.

**Every plain value counts as a Password.** With a policy on, anything typed into a plain secret's Value box, or imported, is checked, even when it isn't a password. A PEM block fails `max-repeat=3` (its five dashes in a row), and a connection string or token may miss a class rule. For those, choose the type that fits on the Create form (SSH private key, API key or Database), which the policy doesn't check, or set the value with the Azure CLI.

**Where it doesn't.** Database, API key and SSH private key secrets, including their password, key and passphrase fields: those are machine credentials or keys, often set by another system. Copy to another vault: it moves a value Keyring already holds, with its type. Rollback: it restores an old value as it was. Values from Keyring's generator are checked like any typed value. Its defaults (24 characters, lower, upper, digits and symbols) meet the example policy above nearly every time; a run of four of one character in a row is possible but rare, and if a generated value misses a rule the form says which and Generate makes another.

**What people see.** The form says what the policy asks for under the field before anyone types, and that the Azure CLI and portal don't apply it. The browser only gets a `minlength` hint; the check runs on the server, in memory, when the form is sent. A value that misses a rule gets an error on that field naming each rule it missed, in the rule's own words: never the value, its length or how close it came. A value on the common list gets the same message whatever the entry. The value box is empty again after any error, as on every field error, and the form asks the person to type it again.

**What is logged.** Nothing about the value. A refused create or set writes its audit event with `outcome` `refused` and `reason_code` `password_policy`, and no field says which rule failed. On an import, each refused row gets its own `secret.import` event with its name, `outcome` `refused` and `reason_code` `password_policy`, and nothing is sent to Key Vault for it. Those events are written when the import is confirmed, with the rest of its events. The preview writes no audit event, as before, so a file in which no row can be imported has no Import button and leaves no event: nothing was written to the vault. The list lookup is a hash set lookup on the whole lower-cased value, and every rule is checked on every submit, so the time taken doesn't depend on which rule failed or which entry matched.

**This isn't a hard control.** Key Vault doesn't know about it. Anyone with access can set any value with the Azure CLI, the portal or an SDK. It's for the Keyring path, like step-up and reasons.

## Owners

`requireOwner` (`KEYRING_REQUIRE_OWNER=true`) makes Keyring refuse to save a secret, certificate or key without an `owner` tag. Off by default. `true` or `false` in any case (`yes`, `no`, `1` and `0` work too); anything else stops Keyring at start. The tags themselves, `owner`, `notify` and the vault's `keyring-owners`, are described in the README under "Well-known tags".

**Where it applies.** Every form that shows the Owner field: create a secret, certificate or key, upload a certificate, Set a new value and Edit details on a secret, and Edit details on a certificate or key. Each refuses an empty owner with an error on the Owner field, before anything is written, including an edit of an item that never had one: the form shows the field, so it can be filled in on the same save. An upload onto a certificate that has an owner keeps it, so that one may be left empty. An owner set in the portal or the CLI that isn't one plain address counts as an owner, and is kept as it is. Set across environments asks for one unless each vault's secret has its own to keep. The import skips a row with no `owner` that would make a new secret, or land on one that has none, and names it in the preview: a `.env` file has no owner column, so it can only give new values to secrets that have an owner. Copy to another vault refuses a source with no owner, or a copy with Tags unticked, before the value is read: it brings the source's tags and nothing else. The bulk change doesn't offer **Remove the owner** and refuses it if posted.

**Where it doesn't.** Rotating a key, rolling back a secret, enable and disable, and certificate renewal keep the item's tags as they are and show no Owner field, so they aren't stopped by an item with no owner.

**What is logged.** Each refusal is an audit event with `outcome` `refused` and `reason_code` `owner_required`; an import writes one per skipped row when it is confirmed. Never the address: addresses in `owner` and `notify` are personal data, shown on the pages to people who can already read the tags (a plain address as a `mailto:` link), and never logged, put in an audit event or a flash message, or put in a URL Keyring builds that goes anywhere. The one exception is the CSV of what a bulk change replaces: a `data:` link, which the browser reads by itself and sends nowhere, though it may keep it in its download history. A person who types `owner=<address>` into a tag filter puts it in their own query string: Keyring never logs query strings, but a proxy in front of it may. The **Owned by me** filter posts `mine=1` and matches the address from the verified sign-in.

**This isn't a hard control.** Key Vault doesn't know about it. Anyone with access can create an item without an owner with the Azure CLI, the portal or an SDK, or remove the tag later.

**Checks on every address.** One plain address (`name@example.com`: no display name, spaces, commas or line breaks), and in `KEYRING_NOTIFY_ALLOWED_DOMAINS` when that is set, whether or not the policy is on. A refused field names the entry by place ("the second address in Notify"), never by quoting it. Notify holds up to 5 addresses within the tag's 256 characters. The emails that will use these tags check the allow-list again when they send.

## Sharing a secret

`KEYRING_SHARING=true` adds **Share** to a secret's page. Off by default: with it off, every sharing page and the picker answer "not found" and no page changes. `KEYRING_SHARE_MAX_DAYS` is the longest a share can last, 1 to 365 days, default 30.

**What a share is.** Keyring gives the person or security group picked the **Key Vault Secrets User** role on that one secret (`.../vaults/<vault>/secrets/<name>`), as the person sharing, with their own token. Keyring's managed identity makes no assignment and needs no new permission. The Shared with section, My shares and Revoke read the role assignments and PIM requests from Azure each time. Configured audit destinations can retain share events.

- **With PIM** (Entra ID P2): a `roleAssignmentScheduleRequests` `AdminAssign` request with an end date. Azure removes the access at the end of that day.
- **Without PIM** (PIM answers `AadPremiumLicenseRequired`): a plain role assignment. Its description is fixed text, `Shared by Keyring by <sharer object ID> until <DD-MM-YYYY>`, which is how Keyring knows it made it. **Azure won't remove this access on the end date.** The secret's Shared with section and the access review mark it **Overdue** afterwards, with Revoke. Vault health doesn't: it would need a call per secret.
- **When a PIM setting refuses** (the role's settings want multifactor sign-in, a shorter time or a ticket): the share is refused and the page names the setting. Keyring doesn't make a plain assignment instead, since that would have no end date and step round the setting. While a PIM request waits for approval, no email is sent.

**Who can share.** Anyone Azure lets create a role assignment on the secret: Owner, User Access Administrator, or Key Vault Data Access Administrator (which can be limited by a condition to assigning only Key Vault Secrets User). Where your organisation has PIM (Entra ID P2), Key Vault Data Access Administrator isn't enough: Keyring asks PIM for the share, which that role can't. Keyring doesn't decide this; a refusal names those roles. Vaults that use access policies can't share one secret, so the button isn't shown there.

**Refused by Keyring** before anything changes in Azure: a certificate's backing secret, a secret with a `keyring-reveal` tag on any version, a share with yourself, an end date in the past or past the maximum, and anyone Microsoft Graph doesn't return as a user or security group in your tenant. Sharing asks for a reason under `KEYRING_REQUIRE_REASON=reveal` or `all`, and for step-up, as a reveal does.

**Picking people by name.** The app registration needs two delegated Microsoft Graph permissions: `User.ReadBasic.All` and `GroupMember.Read.All`, with admin consent for the second. Keyring calls Graph as the signed-in person, so they find only who they could find themselves. This is the only place Keyring asks Graph for names; the Access page still shows object IDs. Without consent the picker says so. The form also takes an exact email address or object ID, but Keyring still confirms it through Graph before it assigns anything, so nothing can be shared without `User.ReadBasic.All`, and nothing with a group without `GroupMember.Read.All`.

**Emails**, with `shares` in `KEYRING_NOTIFY_TYPES`: one to the person shared with (their Graph `mail`; groups get none) and a receipt to the sharer, through the usual allow-list and rate limit. Each has the secret, the vault, the end date and a link to the secret's page. Never the value, the reason, or anything Azure said. A name from Graph is cleaned and kept in its own labelled field.

**Sentinel**: `rules/shares.kql` (`enableShares`) alerts on a share to a guest account, or more than `shareThreshold` shares by one person in `shareWindowMinutes`. It counts a share Azure gave no clear answer to, because it may have been made.

## First run against a real tenant

Keyring's tests run against mock Azure services. Some behaviour only a real Entra tenant and Key Vault can confirm. Work through [real-vault-checklist.md](real-vault-checklist.md) after your first deployment, on a test vault, and record what you find there.

## Rotating secrets

### The Entra client secret

With the managed identity (`useFederatedCredential`, or `KEYRING_MANAGED_IDENTITY_CLIENT_ID` set without `ENTRA_CLIENT_SECRET`), there is no client secret to rotate, and nothing here applies. The identity's tokens are short-lived and the platform renews them. The federated credential on the app registration has no expiry. If you replace the managed identity, first delete the old one's role assignment on the config vault, which stays behind when an identity is deleted (**Access control (IAM) > Role assignments**, listed as "Identity not found"): the template gives the new identity's assignment the same name, and Azure doesn't let an existing assignment change whom it is for. Then deploy, add a federated credential for the new one, and check that sign-in works. Then delete the old identity's federated credential from the app registration (**Certificates & secrets > Federated credentials**, or `az ad app federated-credential delete`). Until you do, the old identity can still act as the Keyring app.

### Moving an existing deployment to the managed identity

App Service: add the federated credential (README step 2, option B), then redeploy with `useFederatedCredential` set to `true`. Once sign-in works, delete the client secret from the app registration and `entra-client-secret` from the config vault.

Container Apps refuses to remove a secret that the running revision still uses, so this takes two deployments:

1. Add the federated credential, then deploy with `useFederatedCredential=true` and `keepClientSecretEntry=true`. The new revision signs in with the identity and no longer reads the client secret, but the secret entry stays defined.
2. Once the new revision is running and the old one is inactive (`az containerapp revision list -g <rg> -n <name> -o table`), deploy again with `keepClientSecretEntry=false`.

In Terraform the setting is `keep_client_secret_entry`.

Then delete the client secret from the app registration and `entra-client-secret` from the config vault. A new deployment that starts with `useFederatedCredential=true` needs none of this.

With a client secret, Entra client secrets expire. When one does, nobody can sign in (AADSTS7000222). Replace it before then:

1. In the app registration, **Certificates & secrets > New client secret**. The old one keeps working meanwhile.
2. Put the new value in the config vault, with its expiry date:

   ```sh
   az keyvault secret set --vault-name <configVaultName> --name entra-client-secret \
     --value '<new value>' --expires '<expiry, for example 2027-05-01T00:00:00Z>'
   ```

3. Have Keyring read it, as in [Making Keyring read a changed secret](#making-keyring-read-a-changed-secret). Everyone is signed out.
4. Check you can sign in. Leave the old secret in the app registration for a day before you delete it, unless it was exposed: signing in works with either, so it doesn't show which one Keyring has. If you delete it and sign-in stops, Keyring still had the old one: do step 3 again.

Giving the config vault's `entra-client-secret` an expiry date means it shows on Keyring's own expiry dashboard, and in [expiry alerts](alerts.md) if you set them up for the config vault.

Set `KEYRING_CLIENT_SECRET_EXPIRES` to the same date (`YYYY-MM-DD`), through the templates' `clientSecretExpires` (Terraform `client_secret_expires`) so the next deployment keeps it, and with email and `health` on, the admins get email at 30, 14, 7 and 1 days before it and once it has passed. Keyring can't read the date from Entra, so update the setting each time you rotate. See [Health notices](#health-notices).

### Making Keyring read a changed secret

A restart isn't enough everywhere, because the platform reads the config vault, not Keyring:

- **App Service** keeps the values for up to 24 hours. Ask it to read them again, then restart:

  ```sh
  az rest --method post --url "$(az webapp show -g <rg> -n <name> --query id -o tsv)/config/configreferences/appsettings/refresh?api-version=2022-03-01"
  az webapp restart -g <rg> -n <name>
  ```

- **Container Apps** looks for a new version within 30 minutes and restarts Keyring itself when it finds one. Wait for that. A restart by hand before then can still have the old value.
- **Azure VM** reads them each time the service starts: `az vm restart -g <rg> -n <name>-vm`.

### SESSION_SECRET

**Finish imports and certificate uploads before changing the secret.** Container Apps can restart Keyring automatically when it picks up the new version.

`SESSION_SECRET` only protects short-lived cookies (sign-in in progress and one-off messages). Sessions themselves are in memory. Keyring refuses to start unless `SESSION_SECRET` is at least 32 characters long and has at least 8 distinct characters (not a placeholder or repeated character). To change it, set a new value and have Keyring read it ([above](#making-keyring-read-a-changed-secret)):

```sh
az keyvault secret set --vault-name <configVaultName> --name session-secret --value "$(openssl rand -base64 48)"
```

A restart signs everyone out, interrupts sign-ins and discards pending previews. After signing back in, reload edit forms and check the outcome of interrupted writes before retrying.

Keyring allows up to 10 seconds to flush each queue during graceful shutdown. Undelivered email and queued audit events can be lost. A repeated Event Grid delivery can send a duplicate expiry email because the record of recent deliveries is in memory. See [SOP 12](admin/admin-sops.md#12-upgrade-and-roll-back-keyring) for restart checks and [SOP 17](admin/admin-sops.md#17-back-up-and-restore-keyring-and-user-vaults) for recovery.

## Updating

Build and push a new image, change `image` to its digest, and run the same `az deployment group create`. An Azure VM is replaced instead: see [infra/vm/README.md](../infra/vm/README.md#changing-a-setting-or-the-image). Sessions are in memory, so people are signed out on each restart. To check what's running, open **About** (`/about`) while signed in or read the image's `org.opencontainers.image.revision` label (see the README, "Which version am I running?").

**Rolling back.** Redeploy the previous pinned image digest (`<registry>/keyring@sha256:<previous>`) while keeping the current security and audit-retention templates, or swap back to a compatible previous VM image version. See [SOP 12 (Upgrade and roll back Keyring)](admin/admin-sops.md#12-upgrade-and-roll-back-keyring) for the full rollback and post-upgrade verification steps, and [SOP 17 (Back up and restore)](admin/admin-sops.md#17-back-up-and-restore-keyring-and-user-vaults) for backup and recovery.

## Scale and limits

Keyring caps fan-out and page work so large estates stay responsive and never present a partial answer as complete:

| Area | Limit | What happens past it |
| --- | --- | --- |
| Cross-vault pages (`Home`, `Search`, `Expiry`, `Age`, `Vault health`, `Executive reports`, cross-vault `Audit`) | First 100 vaults by name (`MAX_VAULTS = 100`), 6 vaults in flight at once, 20 s per vault, 60 s overall deadline (`Home` uses tighter caps: 4 s per vault, 9 s vault fan-out, 12 s total) | Every page and CSV/JSON export warns that only the first 100 vaults were read and names any vault that refused, timed out or couldn't be reached; pick a vault to inspect others |
| Vault list (`/vaults`) | 200 vaults per page (up to 100,000 via Resource Graph); audit status checked up to 10 s | Lists all visible vaults across pages; vaults whose diagnostic settings don't finish in time show as unchecked |
| Search results (`/search`) | 500 matching items shown | Shows the total count and lists remaining vaults with match counts so you can narrow the query |
| Single-vault item list | 100 items per page; Key Vault pagination cap of 1,000 pages (25,000 items) | Unfiltered secrets browsing fetches only the current page (4 Key Vault calls); lists past 25,000 items fail as unreadable rather than silently truncating; filtered inventories over 1,000 items are not pinned in session memory |
| Single-vault health per-item checks | First 200 certificates and 200 keys (`MAX_ITEM_CHECKS = 200`, 15 s deadline) | Remaining items are counted as unread (`Unknown`), never as passing |
| Bulk change | 100 items per request (`MAX_ITEMS = 100`) | Requests over 100 items are refused with HTTP 422 before calling Key Vault |
| Environments comparison | 8 vaults per matrix (`MAX_COMPARE_VAULTS = 8`) | Extra requested vaults are listed as left out, never silently dropped |
| Concurrent protected requests | 16 in flight per signed-in user (512 server-wide) | Excess bursts answer HTTP 429 (`Retry-After: 5`) before touching Key Vault; `POST` 429s state "Nothing was changed." |

Measured locally against a 150-vault, 20,250-item mock estate (with 3 refusing vaults and 1 slow vault at 1.5 s latency): cold cross-vault `/search` across the first 100 vaults (13,500 items) finished in ~6.1 s (104 KB); cached cross-vault views and exports finished in 17–112 ms (`/expiry` 37 ms, `/expiry.csv` 97 ms / 1.15 MB, `/vault-health` 83 ms, `/reports/executive` 17 ms); `/vaults` across all 150 vaults took 17 ms (191 KB); a 1,500-secret vault took 4 ms for unfiltered page 1, 40 ms filtered, and 29–57 ms for `/access/review` and its CSV. Real Azure latencies scale with Key Vault network RTT and ARM/Resource Graph response times within the 20 s per-vault and 60 s overall fan-out deadlines.

## Removing

Follow [SOP 13](admin/admin-sops.md#13-remove-keyring). Keep the resource group if it contains a retained audit workspace or other shared resources. Preserve evidence before removing individual resources. If deployed with Terraform and the audit sink is enabled, detach `KeyringAudit_CL` from Terraform state first (`terraform state rm 'module.audit_sink[0].azapi_resource.audit_table[0]'`) before running `terraform destroy` so the audit table is not deleted. The config vault has purge protection, so its name stays reserved for 90 days.

## Concurrent writes

A single Keyring process coordinates edits in memory. Configure the same
`KEYRING_WRITE_LOCK_ACCOUNT` on every process that writes to the same vaults,
including overlapping rollout revisions. Both hosted templates accept the
existing account as `writeLockAccount` (Terraform `write_lock_account`).
Create a private blob container named `keyring-write-locks`, give Keyring's
managed identity **Storage Blob Data Contributor** on that container and
allow HTTPS access from each replica. Vault requests still use the signed-in
person's identity. Drain old writers before enabling the new version.
Other tools that write directly to Azure Key Vault bypass these claims.

Certificate creation keeps the name claimed while Azure processes issuance
(up to 1 hour). Opening the certificate detail page checks the operation as the
viewer and releases the claim early once Azure reports completion, failure or
cancellation, or has no record of the operation three minutes or more after it was
asked for. Cancelling through Keyring also releases the claim when Key Vault
confirms deletion of the pending operation.

A write keeps running when the browser disconnects, and releases its claim
when Key Vault answers. A write whose outcome is unknown (a Key Vault server
error, a connection lost after it was made, a crashed replica, or a write Keyring stopped at the
90 second request limit or a bulk change's deadline) keeps its item blocked for
a bounded 5 minute TTL so in-flight requests cannot overlap, then self-heals
automatically on the next write attempt via an atomic `If-Match` takeover. A
failed call to storage alone doesn't block an item that long: Keyring tries
again to release a finished write's claim, recognises a claim it made whose
answer was lost (`x-ms-meta-owner`, a random ID), and takes away one that it
only hears of after giving up. When storage refuses, the log has its status and
error code, such as `ContainerNotFound`. On shared blobs, Keyring measures the
claim's age and the 3 minute grace period for missing certificate operations
from Azure Storage's own `Date` and `Last-Modified` response headers on `HEAD`,
so clock skew between replicas cannot steal a live claim or clear a pending
certificate early; `x-ms-meta-expires_at` is still written on every claim as a
fallback when those headers are absent (so older copies and newer copies run
safely side by side during a rolling upgrade), and legacy blobs without
`x-ms-meta-expires_at` still fail closed until deleted manually. To unblock an
item sooner after checking Key Vault's latest versions, tags and diagnostics,
delete only its claim blob. The blob name is lowercase hex SHA-256 of the UTF-8
lowercase string `https://<vault>.vault.azure.net/<item>` (use `printf '%s'`,
never `echo`, so no trailing newline is hashed):

```sh
BLOB=$(printf '%s' 'https://<vault>.vault.azure.net/<item>' | tr 'A-Z' 'a-z' | sha256sum | awk '{print $1}')
az storage blob delete \
  --account-name <writeLockAccount> \
  --container-name keyring-write-locks \
  --name "$BLOB" \
  --auth-mode login
```

A claim is made before Key Vault is asked whether the person may make the
change, so one that comes to nothing (refused, or out of date) still keeps
others from the item for that moment. After ten of those on one item in half a
minute the same person has to wait: `refused` with `rate_limited`. Changes that
are made don't count.
A submit from a previously opened edit form may require reopening it after an
upgrade.
