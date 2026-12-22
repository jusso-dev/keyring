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
  expect_failures = [azurerm_linux_web_app.this]
}

run "notify_settings_need_a_domain" {
  command = plan
  variables {
    notify_types = "health"
  }
  expect_failures = [azurerm_linux_web_app.this]
}

run "secret_expiry_needs_a_client_secret" {
  command = plan
  variables {
    client_secret_expires    = "2027-05-17"
    use_federated_credential = true
  }
  expect_failures = [azurerm_linux_web_app.this]
}

run "registry_and_local_log" {
  command = plan
  assert {
    condition     = local.image_registry == "ghcr.io" && local.image_name == "jusso-dev/keyring:1.0.0"
    error_message = "The registry goes in its own setting."
  }
  assert {
    condition     = azurerm_linux_web_app.this.logs[0].http_logs[0].file_system[0].retention_in_days == 7
    error_message = "With no workspace, the app keeps its log for a week."
  }
}

run "docker_hub_image" {
  command = plan
  variables {
    image = "org/keyring:1.0.0"
  }
  assert {
    condition     = local.image_registry == "index.docker.io" && local.image_name == "org/keyring:1.0.0"
    error_message = "An image with no registry is on Docker Hub."
  }
}
