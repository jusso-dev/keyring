# Enterprise Terraform Packaging for Keyring

Modular Terraform (`>= 1.11` for the stacks, `>= 1.6` for the modules alone, `azurerm ~> 5.15`, `azapi ~> 2.0`, optional `azuread ~> 3.0`) mirroring the security invariants of Keyring's Bicep templates in `infra/`:

- **Zero standing user-vault roles:** Keyring's user-assigned managed identity only receives `Key Vault Secrets User` on its own config vault, `Monitoring Metrics Publisher` on its own audit DCR (when enabled), and the two-action ACS email sender role on its own Communication Services resource (when enabled).
- **None of Keyring's own secrets in Terraform state:** `session-secret` (and `entra-client-secret` if not using federated credentials) are never Terraform variables or resources; populate them directly in the config vault after deployment. **State still holds keys of two Azure resources**, because the `azurerm` provider records them, though Keyring never uses them. The Container Apps stack makes a Log Analytics workspace for the environment's console logs, and state has its shared keys: whoever reads them could write false log lines there. With `notify_domain` set, state has the Communication Services resource's access keys: whoever reads those could send email from that resource, past Keyring's allow-list and rate limit. So keep state encrypted and as tightly held as the resources themselves. The Bicep templates have no state and never read the keys.
- **Schema parity enforced by tests:** `tests/audit_events.rs` verifies that `modules/audit-sink/main.tf` defines the exact same `KeyringAudit_CL` column schema as `src/audit/sink.rs` and `infra/modules/audit-sink.bicep`.

## Layout

| Path | What it provisions |
| --- | --- |
| `modules/config-vault/` | Config Key Vault (RBAC, 90-day soft delete, purge protection, optional private endpoint) + user-assigned managed identity |
| `modules/audit-sink/` | `KeyringAudit_CL` custom Log Analytics table, Direct DCR, and `Monitoring Metrics Publisher` role |
| `modules/notify/` | Azure Communication Services email + two-action custom sender role (no access keys) |
| `modules/entra-app/` | Single-tenant Entra ID app registration (`api://<client_id>/access_as_user`, delegated permissions only, redirect URIs, optional federated credential for Keyring's managed identity) |
| `stacks/container-apps/` | Enterprise Azure Container Apps deployment (internal/external ingress, a delegated /27 VNet subnet, zone redundancy, private DNS, audit sink, ACS email) |
| `stacks/app-service/` | Enterprise Azure App Service (Linux container) deployment (VNet integration, inbound & config-vault private endpoints, zone redundancy, ARR affinity, diagnostic logs) |
| `stacks/vm/` | Enterprise Azure VM / Confidential VM deployment (Trusted Launch or AMD SEV-SNP Confidential VM, private VNet NIC, NSG, IMDS managed identity, Compute Gallery image or Azure Linux 3.0) |

## Quick start (Container Apps)

AzureRM 5 leaves Azure resource provider registration to the subscription administrator by default. If an existing deployment relies on AzureRM 4 automatically registering providers, set `ARM_RESOURCE_PROVIDER_REGISTRATIONS=legacy` before running Terraform.

```sh
cd infra/terraform/stacks/container-apps
cp terraform.tfvars.example terraform.tfvars
# Edit terraform.tfvars (never committed; .gitignore skips *.tfvars)

terraform init
# First pass: create the config vault and managed identity
terraform apply -var="config_only=true"

# Set session-secret in the config vault (and add the federated credential in Entra)
az keyvault secret set --vault-name <config_vault_name> --name session-secret --value "$(openssl rand -base64 48)"

# Second pass: deploy the Container App
terraform apply
```

## Things that replace a resource

- **Container Apps with a subnet:** the environment has a `Consumption` workload profile, as the Bicep template's does, so its subnet is a /27 or larger delegated to `Microsoft.App/environments`. Azure can't add a profile to an environment made without one: an environment made by an earlier version of this stack, in an undelegated /23, is replaced, along with its address. Its subnet can't be delegated while it is in use, so make a new, empty one, delegate that, and set `infrastructure_subnet_id` to it. Check `terraform plan` first. Without a subnet the stack declares no profile, as before.
- **The audit data collection rule** is made in the workspace's own resource group and region, read from `audit_workspace_id`. One an earlier version made elsewhere is replaced, and Keyring's settings follow it; on the VM stack those are part of the VM, so it is replaced too and everyone is signed out. To leave a rule where it is, set `audit_workspace_resource_group_id` and `audit_workspace_location` to where it is now.
- **The VM's settings** are its `custom_data`, so changing one replaces the VM.

## Optional: automate the Entra ID app registration

Call `modules/entra-app` from your identity/platform Terraform workspace:

```hcl
module "keyring_entra_app" {
  source = "git::https://github.com/jusso-dev/keyring.git//infra/terraform/modules/entra-app?ref=v1.0.0"

  display_name                  = "Keyring"
  tenant_id                     = data.azurerm_client_config.current.tenant_id
  app_base_urls                 = ["https://keyring.example.com"]
  enable_sharing                = false
  managed_identity_principal_id = module.keyring.identity_principal_id
}
```

Then open the `admin_consent_url` output as a tenant administrator to grant delegated consent.
