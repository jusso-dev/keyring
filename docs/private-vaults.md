# Private vaults

Many vaults turn off public access and only accept traffic through a private endpoint. Keyring can manage those vaults, but only if Keyring itself runs inside a network that can reach them.

## How it fits together

```
                         Your Azure network (VNet)
  +--------------------------------------------------------------------+
  |                                                                    |
  |   Keyring subnet                      Private endpoint subnet      |
  |  +--------------------+               +-------------------------+  |
  |  | App Service (VNet  |   HTTPS       | Private endpoint        |  |
  |  | integration) or    | ------------> | for kv-app-prod         |--+--> Key Vault
  |  | Container Apps env |  10.0.2.5     | 10.0.2.5                |  |    (public access off)
  |  +--------------------+               +-------------------------+  |
  |            |                                                       |
  |            | DNS: kv-app-prod.vault.azure.net                      |
  |            v                                                       |
  |   Private DNS zone privatelink.vaultcore.azure.net                 |
  |   (linked to this VNet): kv-app-prod -> 10.0.2.5                    |
  +--------------------------------------------------------------------+
               |
               | Entra ID sign-in, on-behalf-of, Resource Graph, the audit
               | view and image pulls still go over the internet (or your
               v   egress path), on port 443
       login.microsoftonline.com, management.azure.com,
       api.loganalytics.io, your container registry
```

Keyring still calls each vault as the signed-in person. The network only decides whether the call can reach the vault. Key Vault's own access rules still decide what that person can do.

## What you need

1. **Keyring in the VNet.**
   - App Service: set `vnetIntegrationSubnetId` in `infra/app-service/main.bicep` to a subnet delegated to `Microsoft.Web/serverFarms`. The template turns on "route all", so vault traffic goes through the VNet. Needs a Basic (`B1`) plan or above; the default `P0v3` works too.
   - Container Apps: set `infrastructureSubnetId` in `infra/container-apps/main.bicep` to a subnet of at least /27 delegated to `Microsoft.App/environments`. An environment that was made without one can't get one later: see [Internal Container Apps](deploy.md#internal-container-apps) for what to delete first.
2. **A private endpoint for each vault**, in a subnet the Keyring subnet can route to. Vault owners usually have these already.
3. **Private DNS.** A private DNS zone `privatelink.vaultcore.azure.net` linked to Keyring's VNet, with a record for each vault's private endpoint. The private endpoint's DNS zone group adds the records. If your organisation runs DNS centrally (a hub VNet with forwarders), link the zone there instead, and skip this step if the zone already exists. Otherwise create and link it with `infra/modules/private-dns.bicep`, which the main templates don't call:

   ```sh
   az deployment group create -g <rg with your network> \
     --template-file infra/modules/private-dns.bicep \
     --parameters vnetId=<Keyring's VNet resource ID>
   ```

   Its `zoneId` output is the `vaultPrivateDnsZoneId` the main templates ask for, and the zone to put vault private endpoints in.
4. **Outbound access**, either straight out or through your firewall, on port 443:

   | Host | Why |
   | --- | --- |
   | `login.microsoftonline.com` | Sign-in, on-behalf-of and refresh, and the v2.0 sign-in metadata and signing keys, which Keyring reads at the first sign-in and keeps for an hour. Keyring starts without them, so a blocked address only shows when somebody signs in |
   | `management.azure.com` | Vault list (Resource Graph) and the audit view's diagnostic settings |
   | `api.loganalytics.io` | Audit view queries |
   | `<vault>.vault.azure.net` | Vaults that are reached publicly, not through a private endpoint |
   | `<rule>.<region>.ingest.monitor.azure.com` | The audit sink, if it's on: Keyring's own audit events, written as its managed identity |
   | `graph.microsoft.com` | Sharing, if it's on: finding people and groups to share with |
   | `<name>.<geography>.communication.azure.com` | Email, if it's on |
   | `<account>.blob.core.windows.net` | Shared write claims when `writeLockAccount` is set. A single process can coordinate in memory with the setting unset. Multiple replicas require shared storage. If configured storage is unreachable, writes that require a claim stop. See [Concurrent writes](deploy.md#concurrent-writes) |
   | `169.254.169.254` (port 80, link-local) or platform `IDENTITY_ENDPOINT` (loopback/link-local) | Managed identity token service when `KEYRING_MANAGED_IDENTITY_CLIENT_ID` is set (IMDS on Azure VMs/VMSS, or the host-injected `IDENTITY_ENDPOINT` on App Service and Container Apps). Local host traffic only; must not be routed through an outbound HTTP proxy (`NO_PROXY`) |
   | Your container registry, for example `<name>.azurecr.io` and `<name>.<region>.data.azurecr.io` | So the platform can pull the image on start and restart. Without it a restart fails |

   If you use an outbound proxy rather than routing, see the README, "Behind a proxy".

   On a network with no route to public Azure Monitor endpoints, use an [Azure Monitor Private Link Scope](https://learn.microsoft.com/azure/azure-monitor/logs/private-link-security) with a private endpoint in Keyring's VNet. Microsoft's guidance for the Logs Ingestion API over private link is to use a data collection endpoint: create one, add it to the scope, associate it with the audit rule, and set `KEYRING_AUDIT_INGESTION_ENDPOINT` to the endpoint's logs ingestion URL (also on `*.ingest.monitor.azure.com`). The templates don't do this for you, and it hasn't been tried against a real tenant yet. Until the sink can reach its endpoint, `/healthz/audit` shows `degraded`, and events still go to standard output.

Keyring's own config vault can be private too: set `configVaultPrivateEndpointSubnetId` and `vaultPrivateDnsZoneId` and the template turns off its public access.

## What people see when it isn't set up

Seeing a private vault in the vault list only needs Azure Resource Manager, which is still public. What opening it shows depends on how far Keyring gets:

- **"This vault is blocked from here"**: the vault's name led to its public address, where Key Vault answers with a 403. Either its public access is off and Keyring doesn't find the private endpoint (no private DNS zone, or one that isn't linked to Keyring's network), or its firewall allows some public addresses but not Keyring's. Set up the private endpoint and DNS, or add Keyring's outbound address to the firewall.
- **"Can't reach this vault"**: nothing answered. The name isn't in the private DNS zone, or it gives a private address that Keyring's network has no route to. It is also what a mistyped vault name shows.

## Checking it works

From a VM in the same VNet, as Keyring's own image has no shell:

```sh
nslookup kv-app-prod.vault.azure.net
```

It should answer with a private address (10.x, 172.16 to 31.x or 192.168.x) via `kv-app-prod.privatelink.vaultcore.azure.net`. A public address means the DNS zone isn't linked to this VNet.

To see which address Key Vault sees you at:

```sh
curl -sI https://kv-app-prod.vault.azure.net/healthstatus | grep -i network-info
```

`x-ms-keyvault-network-info` starts with a private address when the call came by the private endpoint, and a public one when it didn't. The same address is in Key Vault's log, which is what Sentinel's `keyringOutboundIps` compares with (see [sentinel.md](sentinel.md#analytic-rules)).
