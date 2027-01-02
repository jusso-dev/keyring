# Enterprise Terraform Packaging for Keyring

Modular Terraform (`>= 1.11` for the stacks, `>= 1.6` for the modules alone, `azurerm ~> 5.15`, `azapi ~> 2.0`, optional `azuread ~> 3.0`) mirroring the security invariants of Keyring's Bicep templates in `infra/`:

- **Zero standing user-vault roles:** Keyring's user-assigned managed identity only receives `Key Vault Secrets User` on its own config vault, `Monitoring Metrics Publisher` on its own audit DCR (when enabled), and the two-action ACS email sender role on its own Communication Services resource (when enabled).
- **None of Keyring's own secrets in Terraform state:** `session-secret` (and `entra-client-secret` if not using federated credentials) are never Terraform variables or resources; populate them directly in the config vault after deployment. **State still holds keys of Azure's own**, because the `azurerm` provider records them, though Keyring never uses them. The App Service stack's state has the site's publishing user name and password, which the stack turns off. The Container Apps stack makes a Log Analytics workspace for the environment's console logs, and state has its shared keys: whoever reads them could write false log lines there. With `notify_domain` set, state has the Communication Services resource's access keys: whoever reads those could send email from that resource, past Keyring's allow-list and rate limit. So keep state encrypted and as tightly held as the resources themselves. The Bicep templates have no state. The Container Apps one reads the workspace's key as it deploys, to give it to the environment, and none reads the Communication Services keys.
- **Schema parity enforced by tests:** `tests/audit_events.rs` verifies that `modules/audit-sink/main.tf` defines the exact same `KeyringAudit_CL` column schema as `src/audit/sink.rs` and `infra/modules/audit-sink.bicep`.

## Layout

| Path | What it provisions |
| --- | --- |
| `modules/config-vault/` | Config Key Vault (RBAC, 90-day soft delete, purge protection, optional private endpoint) + user-assigned managed identity |
| `modules/audit-sink/` | `KeyringAudit_CL` custom Log Analytics table, Direct DCR, and `Monitoring Metrics Publisher` role |
| `modules/notify/` | Azure Communication Services email + two-action custom sender role (no access keys) |
| `modules/entra-app/` | Single-tenant Entra ID app registration (`api://<client_id>/access_as_user`, delegated permissions only, redirect URIs, optional federated credential for Keyring's managed identity). Its tokens are v2, so expiry email through Keyring's own webhook needs `KEYRING_EVENTGRID_AUDIENCE` set to the client ID ([alerts.md](../../docs/alerts.md#what-keyring-checks)) |
| `stacks/container-apps/` | Enterprise Azure Container Apps deployment (internal/external ingress, a delegated /27 VNet subnet, zone redundancy, private DNS, audit sink, ACS email) |
| `stacks/app-service/` | Enterprise Azure App Service (Linux container) deployment (VNet integration, inbound & config-vault private endpoints, zone redundancy, ARR affinity, diagnostic logs) |
| `stacks/vm/` | Enterprise Azure VM / Confidential VM deployment (Trusted Launch or AMD SEV-SNP Confidential VM, private VNet NIC, NSG, IMDS managed identity, Compute Gallery image or Azure Linux 3.0) |

## Quick start (Container Apps)

AzureRM 5 requires the target subscription ID explicitly (`ARM_SUBSCRIPTION_ID` or the stack's `subscription_id` variable) and leaves Azure resource provider registration to the subscription administrator by default. If an existing deployment relies on AzureRM 4 automatically registering providers, set `ARM_RESOURCE_PROVIDER_REGISTRATIONS=legacy` before running Terraform. On a new subscription, register what the stack needs (`az provider register -n <name>`): `Microsoft.KeyVault`, `Microsoft.ManagedIdentity`, `Microsoft.OperationalInsights`, `Microsoft.Insights`, then `Microsoft.App`, `Microsoft.Web` or `Microsoft.Compute` and `Microsoft.Network` for the host, and `Microsoft.Communication` for email.

```sh
cd infra/terraform/stacks/container-apps
cp terraform.tfvars.example terraform.tfvars
# Edit terraform.tfvars (never committed; .gitignore skips *.tfvars).
# Its allowed_ip_ranges is only an example: with it as it is, nobody can reach Keyring.

export ARM_SUBSCRIPTION_ID="$(az account show --query id -o tsv)"
terraform init
# First pass: create the config vault and managed identity
terraform apply -var="config_only=true"

# Let yourself set its secrets: the vault uses Azure RBAC. Then wait a few minutes.
az role assignment create --role "Key Vault Secrets Officer" --assignee <your sign-in name> \
  --scope "$(az keyvault show -n <config_vault_name> --query id -o tsv)"

# Set session-secret in the config vault (and add the federated credential in Entra).
# With config_vault_private_endpoint_subnet_id set, do it from inside that network.
az keyvault secret set --vault-name <config_vault_name> --name session-secret --value "$(openssl rand -base64 48)"

# Second pass: deploy the Container App
terraform apply
```

For **App Service** (`stacks/app-service`), after setting `session-secret` in the config vault, refresh App Service's Key Vault references (`az rest --method post --url "https://management.azure.com/subscriptions/<subId>/resourceGroups/<rg>/providers/Microsoft.Web/sites/<app>/config/configreferences/appsettings/refresh?api-version=2022-03-01"`) and restart the app instead of waiting up to 24 hours (see [deploy.md step 4](../../docs/deploy.md#4-set-the-secrets)).

Two defaults differ from the Bicep templates for App Service and Container Apps: `use_federated_credential` is `true`, so there is no client secret unless you turn it off, and `log_format` is `json`.

## Session limits

For App Service, Container Apps and VMs, the deployment administrator sets both limits for everyone. Users cannot change them. Use whole minutes from 1 to 10080 for each. The idle limit can equal the maximum but cannot exceed it. If only a maximum below 60 minutes is set, Keyring also uses it for the idle limit.

| Sign out after | Terraform | Bicep | Keyring environment | New examples | When omitted |
| --- | --- | --- | --- | --- | --- |
| Inactivity | `session_idle_minutes` | `sessionIdleMinutes` | `KEYRING_SESSION_IDLE_MINUTES` | 15 | 60 |
| Time since sign-in, even with activity | `session_max_minutes` | `sessionMaxMinutes` | `KEYRING_SESSION_MAX_MINUTES` | 720 | 720 |

For a new installation, copy the example parameter file. On upgrade, keep your existing file. Each omitted parameter leaves its environment variable unset, so an older file keeps the 60-minute idle limit and 720-minute maximum. To adopt the shorter idle limit, set it to 15. On a VM, [changing these settings replaces the VM](../vm/README.md#changing-a-setting-or-the-image).

## Things that replace a resource

- **Container Apps with a subnet:** the environment has a `Consumption` workload profile, as the Bicep template's does, so its subnet is a /27 or larger delegated to `Microsoft.App/environments`. Azure can't add a profile to an environment made without one: an environment made by an earlier version of this stack, in an undelegated /23, is replaced, along with its address. Its subnet can't be delegated while it is in use, so make a new, empty one, delegate that, and set `infrastructure_subnet_id` to it. Check `terraform plan` first. Without a subnet the stack declares no profile, as before.
- **The audit data collection rule** is made in the workspace's own resource group and region, read from `audit_workspace_id`. One an earlier version made elsewhere is replaced, and Keyring's settings follow it; on the VM stack those are part of the VM, so it is replaced too and everyone is signed out. To leave a rule where it is, set `audit_workspace_resource_group_id` and `audit_workspace_location` to where it is now.
- **The VM's settings** are its `custom_data`, so changing one replaces the VM.
- **The audit table and every event in it.** `KeyringAudit_CL` is protected by `lifecycle { prevent_destroy = true }`, so clearing `audit_workspace_id`, pointing it to another workspace, setting `create_audit_table = false`, or destroying the stack stops with `Instance cannot be destroyed`. To move the table out of this stack's management without losing its events, take it out of the state first, as [below](#two-keyrings-with-one-audit-workspace).
- **Container Apps with `config_only`:** the setting is for the first run only. Set it back to `true` later and the plan deletes the app, its environment and the workspace that holds its logs.

## Two Keyrings with one audit workspace

`KeyringAudit_CL` is one table in the workspace, whoever writes to it. Set `create_audit_table = false` in every stack but the one that makes it, and in all of them when the Bicep templates did. `KeyringAudit_CL` has `lifecycle { prevent_destroy = true }`, so `terraform destroy` on the stack that made it stops with `Instance cannot be destroyed` rather than deleting every Keyring's events. Take it out of that stack's state first (`terraform state rm 'module.audit_sink[0].azapi_resource.audit_table[0]'`) before destroying the stack.

## Optional: automate the Entra ID app registration

Call `modules/entra-app` from your identity/platform Terraform workspace. Release 1.0.0 doesn't have these modules, so pin a later release or a commit:

```hcl
data "azurerm_client_config" "current" {}

module "keyring_entra_app" {
  source = "git::https://github.com/jusso-dev/keyring.git//infra/terraform/modules/entra-app?ref=<commit or release>"

  display_name                  = "Keyring"
  tenant_id                     = data.azurerm_client_config.current.tenant_id
  app_base_urls                 = ["https://keyring.example.com"]
  enable_sharing                = false
  # The stack's identity_principal_id output, once it has been applied. It
  # decides whether the federated credential is made, so Terraform must know it
  # when it plans: a reference to a stack not applied yet is refused.
  managed_identity_principal_id = "<identity_principal_id>"
}
```

Then open the `admin_consent_url` output as a tenant administrator to grant delegated consent.
