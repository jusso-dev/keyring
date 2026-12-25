# Plans this stack against a mocked Azure: no credentials, nothing created.
# `terraform validate` can't see what the provider refuses once the variables
# have values, or what a precondition refuses.
#
#   terraform init -backend=false && terraform test

mock_provider "azurerm" {
  mock_data "azurerm_client_config" {
    defaults = {
      tenant_id       = "00000000-0000-0000-0000-000000000001"
      subscription_id = "00000000-0000-0000-0000-000000000001"
    }
  }
  mock_data "azurerm_resource_group" {
    defaults = {
      id       = "/subscriptions/00000000-0000-0000-0000-000000000001/resourceGroups/rg"
      location = "australiaeast"
    }
  }
}

mock_provider "azapi" {}

override_module {
  target          = module.config_vault
  override_during = plan
  outputs = {
    identity_id           = "/subscriptions/00000000-0000-0000-0000-000000000001/resourceGroups/rg/providers/Microsoft.ManagedIdentity/userAssignedIdentities/keyring-id"
    identity_client_id    = "00000000-0000-0000-0000-000000000001"
    identity_principal_id = "00000000-0000-0000-0000-000000000001"
    vault_id              = "/subscriptions/00000000-0000-0000-0000-000000000001/resourceGroups/rg/providers/Microsoft.KeyVault/vaults/kv-cfg"
    vault_name            = "kv-cfg"
    vault_uri             = "https://kv-cfg.vault.azure.net/"
  }
}

variables {
  resource_group_name = "rg"
  name                = "keyring"
  client_id           = "00000000-0000-0000-0000-000000000001"
  app_base_url        = "https://keyring.example"
  config_vault_name   = "kv-cfg"
  image               = "ghcr.io/jusso-dev/keyring:1.0.0"
  allowed_ip_ranges   = ["203.0.113.0/24"]
}

run "defaults_plan" {
  command = plan
}

run "audit_required_needs_a_workspace" {
  command = plan
  variables {
    audit_required = true
  }
  expect_failures = [azurerm_container_app_environment.this]
}

run "notify_settings_need_a_domain" {
  command = plan
  variables {
    notify_types = "health"
  }
  expect_failures = [azurerm_container_app_environment.this]
}

run "secret_expiry_needs_a_client_secret" {
  command = plan
  variables {
    client_secret_expires    = "2027-05-17"
    use_federated_credential = true
  }
  expect_failures = [azurerm_container_app_environment.this]
}

run "two_replicas_are_sticky" {
  command = plan
  variables {
    replicas                 = 2
    write_lock_account       = "keyringlocks"
    use_federated_credential = false
    client_secret_expires    = "2027-05-17"
  }
  assert {
    condition     = azurerm_container_app.this[0].ingress[0].session_affinity_enabled
    error_message = "Sessions live in one replica, so two need sticky sessions."
  }
  assert {
    condition     = local.base_env["KEYRING_CLIENT_SECRET_EXPIRES"] == "2027-05-17"
    error_message = "client_secret_expires doesn't reach Keyring."
  }
}

run "internal_and_zone_redundant" {
  command = plan
  variables {
    ingress                  = "internal"
    zone_redundant           = true
    allowed_ip_ranges        = []
    infrastructure_subnet_id = "/subscriptions/00000000-0000-0000-0000-000000000001/resourceGroups/rg/providers/Microsoft.Network/virtualNetworks/v/subnets/s"
  }
  assert {
    condition     = azurerm_container_app_environment.this[0].internal_load_balancer_enabled
    error_message = "Internal ingress must be internal."
  }
  assert {
    condition     = one(azurerm_container_app_environment.this[0].workload_profile).workload_profile_type == "Consumption"
    error_message = "Without a workload profile Azure wants an undelegated /23, not the delegated /27 the docs ask for."
  }
}

run "private_config_vault_needs_a_way_in" {
  command = plan
  variables {
    config_vault_private_endpoint_subnet_id = "/subscriptions/00000000-0000-0000-0000-000000000001/resourceGroups/rg/providers/Microsoft.Network/virtualNetworks/v/subnets/pe"
  }
  expect_failures = [azurerm_container_app_environment.this]
}

run "private_dns_is_for_internal_ingress" {
  command = plan
  variables {
    private_dns_vnet_id = "/subscriptions/00000000-0000-0000-0000-000000000001/resourceGroups/rg/providers/Microsoft.Network/virtualNetworks/v"
  }
  expect_failures = [azurerm_container_app_environment.this]
}

run "client_secret_entry_goes_in_two_steps" {
  command = plan
  variables {
    use_federated_credential = true
    keep_client_secret_entry = true
  }
  assert {
    condition     = length([for s in azurerm_container_app.this[0].secret : s if s.name == "entra-client-secret"]) == 1
    error_message = "The old revision still uses the entry, so Azure refuses to remove it."
  }
  assert {
    condition     = length([for e in azurerm_container_app.this[0].template[0].container[0].env : e if e.name == "ENTRA_CLIENT_SECRET"]) == 0
    error_message = "The new revision mustn't read the client secret."
  }
}
