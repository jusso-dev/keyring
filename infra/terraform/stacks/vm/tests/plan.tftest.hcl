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
  resource_group_name         = "rg"
  name                        = "keyring"
  client_id                   = "00000000-0000-0000-0000-000000000001"
  app_base_url                = "https://keyring.example"
  config_vault_name           = "kv-cfg"
  subnet_id                   = "/subscriptions/00000000-0000-0000-0000-000000000001/resourceGroups/rg/providers/Microsoft.Network/virtualNetworks/v/subnets/s"
  allowed_proxy_source_prefix = "10.0.1.0/24"
  # A throwaway key: its private half was never kept.
  ssh_public_key = "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQDdxoBLVCBt9TPLQu8P45mX7aGKEgy3zNBpffHOHrkmVyX94IHrpNqDKDfDy7mrQpX7QCBXFaEhw1ZXVeAbJwyDJ6uyNk1EoU9TqOOmh4eyih92sOGAnaPejUcQZo8x7aYX6yX/G4odsjmHUn8DPzsA6vjlGiVRSkU/NctvdNZxNErtRRM4r2Ou8/7193QwxXAmDeRa1ViiGkUQ+fzJg+jWrA/QPo1iUjJKUe5qyjGvSN9jAC2jkeezaA7N77XkmSqkiU3Oga/Ht/GF3wdqVwgJvUwZFoO6US2mL71KqwUSPDSLBcMXvSbn+cBEXsl3qZFge+HMgJIsokayQfa3J5Or"
}

run "defaults_plan" {
  command = plan
  assert {
    condition     = !strcontains(local.cloud_init, "KEYRING_PROTECTIVE_MARKING=")
    error_message = "Existing installations must remain unmarked."
  }
  assert {
    condition     = !strcontains(local.cloud_init, "KEYRING_SESSION_")
    error_message = "Old parameter files must leave both session limits unset."
  }
}

run "new_install_session_limits" {
  command = plan
  variables {
    session_idle_minutes = 15
    session_max_minutes  = 720
  }
  assert {
    condition     = strcontains(local.cloud_init, "KEYRING_SESSION_IDLE_MINUTES=15\n") && strcontains(local.cloud_init, "KEYRING_SESSION_MAX_MINUTES=720\n")
    error_message = "Both session limits must reach Keyring."
  }
}

run "idle_cannot_exceed_the_default_maximum" {
  command = plan
  variables {
    session_idle_minutes = 721
  }
  expect_failures = [var.session_idle_minutes]
}

run "session_idle_must_be_whole_minutes" {
  command = plan
  variables {
    session_idle_minutes = 1.5
  }
  expect_failures = [var.session_idle_minutes]
}

run "session_maximum_cannot_exceed_a_week" {
  command = plan
  variables {
    session_max_minutes = 10081
  }
  expect_failures = [var.session_max_minutes]
}

run "the_size_follows_the_security_type" {
  command = plan
  variables {
    security_type = "ConfidentialVM"
  }
  assert {
    condition     = azurerm_linux_virtual_machine.this.size == "Standard_DC2as_v5"
    error_message = "A confidential VM needs a confidential size."
  }
}

run "a_confidential_size_cannot_run_trusted_launch" {
  command = plan
  variables {
    vm_size = "Standard_DC2as_v5"
  }
  expect_failures = [var.vm_size]
}

run "only_the_proxy_reaches_keyring" {
  command = plan
  variables {
    allowed_proxy_source_prefix = "VirtualNetwork"
  }
  expect_failures = [var.allowed_proxy_source_prefix]
}

run "the_proxy_range_is_not_a_whole_network" {
  command = plan
  variables {
    allowed_proxy_source_prefix = "10.0.0.0/8"
  }
  expect_failures = [var.allowed_proxy_source_prefix]
}

run "audit_required_needs_a_workspace" {
  command = plan
  variables {
    audit_required = true
  }
  expect_failures = [azurerm_linux_virtual_machine.this]
}

run "audit_minimise_needs_a_workspace" {
  command = plan
  variables {
    audit_minimise = true
  }
  expect_failures = [azurerm_linux_virtual_machine.this]
}

run "notify_settings_need_a_domain" {
  command = plan
  variables {
    notify_types = "health"
  }
  expect_failures = [azurerm_linux_virtual_machine.this]
}

run "secret_expiry_needs_a_client_secret" {
  command = plan
  variables {
    client_secret_expires    = "2027-05-17"
    use_federated_credential = true
  }
  expect_failures = [azurerm_linux_virtual_machine.this]
}

run "backslashes_reach_keyring" {
  command = plan
  variables {
    require_reason        = "reveal"
    reason_ticket_pattern = "INC\\d{7}"
  }
  assert {
    condition     = strcontains(local.cloud_init, "KEYRING_REASON_TICKET_PATTERN=INC\\\\d{7}")
    error_message = "systemd drops a single backslash from an EnvironmentFile value."
  }
}

run "a_short_name_is_refused" {
  command = plan
  variables {
    name = "kr"
  }
  expect_failures = [var.name]
}

run "a_long_name_is_refused" {
  command = plan
  variables {
    name = "keyring-for-everyone"
  }
  expect_failures = [var.name]
}

run "the_proxy_range_is_not_ipv6" {
  command = plan
  variables {
    allowed_proxy_source_prefix = "2001:db8::/32"
  }
  expect_failures = [var.allowed_proxy_source_prefix]
}

run "the_proxy_range_is_not_every_address" {
  command = plan
  variables {
    allowed_proxy_source_prefix = "0.0.0.0/0"
  }
  expect_failures = [var.allowed_proxy_source_prefix]
}

run "a_plain_size_cannot_be_confidential" {
  command = plan
  variables {
    security_type = "ConfidentialVM"
    vm_size       = "Standard_D2as_v5"
  }
  expect_failures = [var.vm_size]
}

run "the_security_type_is_one_of_two_words" {
  command = plan
  variables {
    security_type = "Standard"
  }
  expect_failures = [var.security_type]
}

run "expiry_email_is_not_sent_from_here" {
  command = plan
  variables {
    notify_domain = "AzureManaged"
    notify_types  = "health, Expiry"
  }
  expect_failures = [azurerm_linux_virtual_machine.this]
}

run "a_number_outside_its_limits_is_refused" {
  command = plan
  variables {
    trusted_proxy_hops      = 9
    step_up_max_age         = 721
    share_max_days          = 366
    stale_after_days        = 3651
    expiry_warn_days        = 0.5
    audit_retention_in_days = 29
    notify_rate_per_hour    = -1
    notify_burst_threshold  = 1001
  }
  expect_failures = [
    var.trusted_proxy_hops,
    var.step_up_max_age,
    var.share_max_days,
    var.stale_after_days,
    var.expiry_warn_days,
    var.audit_retention_in_days,
    var.notify_rate_per_hour,
    var.notify_burst_threshold,
  ]
}

run "a_word_keyring_does_not_know_is_refused" {
  command = plan
  variables {
    log_level      = "verbose"
    log_format     = "xml"
    require_reason = "always"
  }
  expect_failures = [var.log_level, var.log_format, var.require_reason]
}

run "a_ticket_pattern_needs_a_reason" {
  command = plan
  variables {
    reason_ticket_pattern = "INC[0-9]{7}"
  }
  expect_failures = [var.reason_ticket_pattern]
}

run "the_archive_is_no_shorter_than_the_rest" {
  command = plan
  variables {
    audit_retention_in_days       = 365
    audit_total_retention_in_days = 364
  }
  expect_failures = [var.audit_total_retention_in_days]
}

run "an_archive_is_as_long_as_azure_takes" {
  command = plan
  variables {
    audit_total_retention_in_days = 2555
  }
  expect_failures = [var.audit_total_retention_in_days]
}

run "agency_marking" {
  command = plan
  variables {
    protective_marking = "OFFICIAL: Sensitive"
  }
  assert {
    condition     = strcontains(local.cloud_init, "KEYRING_PROTECTIVE_MARKING=OFFICIAL: Sensitive\n")
    error_message = "The selected marking must reach Keyring unchanged."
  }
}

run "unknown_marking" {
  command = plan
  variables {
    protective_marking = "unknown"
  }
  expect_failures = [var.protective_marking]
}

run "emergency_account_oid_reaches_keyring" {
  command = plan
  variables {
    emergency_account_oid = "eeeeeeee-0000-0000-0000-000000000001"
  }
  assert {
    condition     = strcontains(local.cloud_init, "KEYRING_EMERGENCY_ACCOUNT_OID=eeeeeeee-0000-0000-0000-000000000001\n")
    error_message = "The emergency account OID must reach Keyring."
  }
}

run "emergency_account_oid_must_be_a_guid" {
  command = plan
  variables {
    emergency_account_oid = "not-a-guid"
  }
  expect_failures = [var.emergency_account_oid]
}
