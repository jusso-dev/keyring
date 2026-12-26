# Plans this module against a mocked Azure: no credentials, nothing created.
#
#   terraform init -backend=false && terraform test

mock_provider "azurerm" {
  mock_data "azurerm_client_config" {
    defaults = { tenant_id = "00000000-0000-0000-0000-000000000001" }
  }
}

override_resource {
  target          = azurerm_key_vault.this
  override_during = plan
  values          = { id = "/subscriptions/00000000-0000-0000-0000-000000000001/resourceGroups/rg/providers/Microsoft.KeyVault/vaults/kv-cfg" }
}

override_resource {
  target          = azurerm_user_assigned_identity.this
  override_during = plan
  values          = { principal_id = "00000000-0000-0000-0000-0000000000aa" }
}

variables {
  resource_group_name = "rg"
  location            = "australiaeast"
  vault_name          = "kv-cfg"
  identity_name       = "keyring-id"
}

run "it_cannot_be_lost_and_only_roles_open_it" {
  command = plan
  assert {
    condition     = azurerm_key_vault.this.rbac_authorization_enabled && azurerm_key_vault.this.purge_protection_enabled && azurerm_key_vault.this.soft_delete_retention_days == 90
    error_message = "The config vault needs Azure RBAC, purge protection and the longest soft delete."
  }
}

run "the_identity_only_reads_secrets_here" {
  command = plan
  assert {
    condition     = azurerm_role_assignment.read_secrets.role_definition_name == "Key Vault Secrets User" && azurerm_role_assignment.read_secrets.principal_id == "00000000-0000-0000-0000-0000000000aa"
    error_message = "Keyring's identity reads secrets, and nothing more."
  }
  assert {
    condition     = azurerm_role_assignment.read_secrets.scope == azurerm_key_vault.this.id
    error_message = "Its role is on this vault only, never on a group or subscription that holds others."
  }
}

run "private_means_the_endpoint_only" {
  command = plan
  variables {
    disable_public_access      = true
    private_endpoint_subnet_id = "/subscriptions/00000000-0000-0000-0000-000000000001/resourceGroups/rg/providers/Microsoft.Network/virtualNetworks/v/subnets/pe"
    private_dns_zone_id        = "/subscriptions/00000000-0000-0000-0000-000000000001/resourceGroups/rg/providers/Microsoft.Network/privateDnsZones/privatelink.vaultcore.azure.net"
  }
  assert {
    condition     = !azurerm_key_vault.this.public_network_access_enabled && azurerm_key_vault.this.network_acls[0].default_action == "Deny" && length(azurerm_private_endpoint.this) == 1
    error_message = "A private vault has no public way in."
  }
}

run "private_needs_a_way_in" {
  command = plan
  variables {
    disable_public_access = true
  }
  expect_failures = [azurerm_key_vault.this]
}

run "a_workspace_gets_its_audit_log" {
  command = plan
  variables {
    diagnostics_workspace_id = "/subscriptions/00000000-0000-0000-0000-000000000001/resourceGroups/rg/providers/Microsoft.OperationalInsights/workspaces/logs"
  }
  assert {
    condition     = one([for l in azurerm_monitor_diagnostic_setting.audit[0].enabled_log : l.category_group]) == "audit"
    error_message = "Who read Keyring's own secrets must be logged."
  }
}

run "a_short_name_is_refused" {
  command = plan
  variables {
    vault_name = "kv"
  }
  expect_failures = [var.vault_name]
}
