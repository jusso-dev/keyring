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
  assert {
    condition     = !contains(keys(local.app_settings), "KEYRING_PROTECTIVE_MARKING")
    error_message = "Existing installations must remain unmarked."
  }
  assert {
    condition     = !contains(keys(local.app_settings), "KEYRING_SESSION_IDLE_MINUTES") && !contains(keys(local.app_settings), "KEYRING_SESSION_MAX_MINUTES")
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
    condition     = local.app_settings["KEYRING_SESSION_IDLE_MINUTES"] == "15" && local.app_settings["KEYRING_SESSION_MAX_MINUTES"] == "720"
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

run "audit_required_needs_a_workspace" {
  command = plan
  variables {
    audit_required = true
  }
  expect_failures = [azurerm_linux_web_app.this]
}

run "audit_minimise_needs_a_workspace" {
  command = plan
  variables {
    audit_minimise = true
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

run "never_open_to_the_whole_internet" {
  command = plan
  variables {
    allowed_ip_ranges = []
  }
  expect_failures = [azurerm_linux_web_app.this]
}

run "only_the_ranges_get_in" {
  command = plan
  variables {
    allowed_ip_ranges = ["203.0.113.0/24", "10.1.0.0/16"]
  }
  assert {
    condition     = azurerm_linux_web_app.this.public_network_access_enabled && azurerm_linux_web_app.this.site_config[0].ip_restriction_default_action == "Deny" && azurerm_linux_web_app.this.site_config[0].scm_ip_restriction_default_action == "Deny" && azurerm_linux_web_app.this.site_config[0].scm_use_main_ip_restriction
    error_message = "Anything but the ranges must be refused, at the deployment site too."
  }
  assert {
    condition     = join(" ", [for i in azurerm_linux_web_app.this.site_config[0].ip_restriction : i.ip_address if i.action == "Allow"]) == "203.0.113.0/24 10.1.0.0/16" && length(azurerm_linux_web_app.this.site_config[0].ip_restriction) == 2
    error_message = "The ranges are the only rules."
  }
}

run "a_private_app_has_no_public_address" {
  command = plan
  variables {
    allowed_ip_ranges                  = []
    inbound_private_endpoint_subnet_id = "/subscriptions/00000000-0000-0000-0000-000000000001/resourceGroups/rg/providers/Microsoft.Network/virtualNetworks/v/subnets/pe"
  }
  assert {
    condition     = !azurerm_linux_web_app.this.public_network_access_enabled && length(azurerm_private_endpoint.inbound) == 1
    error_message = "Private means the private endpoint and nothing else."
  }
}

run "a_private_config_vault_needs_a_way_in" {
  command = plan
  variables {
    config_vault_private_endpoint_subnet_id = "/subscriptions/00000000-0000-0000-0000-000000000001/resourceGroups/rg/providers/Microsoft.Network/virtualNetworks/v/subnets/pe"
  }
  expect_failures = [azurerm_linux_web_app.this]
}

run "the_whole_internet_is_not_a_trusted_range" {
  command = plan
  variables {
    allowed_ip_ranges = ["198.51.100.0/24", "0.0.0.0/0"]
  }
  expect_failures = [var.allowed_ip_ranges]
}

run "a_range_wider_than_16_is_refused" {
  command = plan
  variables {
    allowed_ip_ranges = ["198.51.100.0/24", "10.0.0.0/15"]
  }
  expect_failures = [var.allowed_ip_ranges]
}

run "two_ranges_in_one_entry_are_refused" {
  command = plan
  variables {
    allowed_ip_ranges = ["198.51.100.0/24", "0.0.0.0/1,203.0.113.0/24"]
  }
  expect_failures = [var.allowed_ip_ranges]
}

run "an_ipv6_range_is_refused" {
  command = plan
  variables {
    allowed_ip_ranges = ["198.51.100.0/24", "2001:db8::/32"]
  }
  expect_failures = [var.allowed_ip_ranges]
}

run "a_service_tag_is_not_a_range" {
  command = plan
  variables {
    allowed_ip_ranges = ["198.51.100.0/24", "AzureCloud"]
  }
  expect_failures = [var.allowed_ip_ranges]
}

run "an_address_with_no_width_is_refused" {
  command = plan
  variables {
    allowed_ip_ranges = ["198.51.100.0/24", "203.0.113.7"]
  }
  expect_failures = [var.allowed_ip_ranges]
}

run "two_replicas_need_a_shared_lock" {
  command = plan
  variables {
    replicas = 2
  }
  expect_failures = [azurerm_linux_web_app.this]
}

run "no_replicas_is_refused" {
  command = plan
  variables {
    replicas = 0
  }
  expect_failures = [var.replicas]
}

run "eleven_replicas_are_refused" {
  command = plan
  variables {
    replicas           = 11
    write_lock_account = "keyringlocks"
  }
  expect_failures = [var.replicas]
}

run "the_lock_account_is_a_storage_account_name" {
  command = plan
  variables {
    write_lock_account = "Keyring-Locks"
  }
  expect_failures = [var.write_lock_account]
}

run "expiry_email_is_not_sent_from_here" {
  command = plan
  variables {
    notify_domain = "AzureManaged"
    notify_types  = "health, Expiry"
  }
  expect_failures = [azurerm_linux_web_app.this]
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
    condition     = local.app_settings["KEYRING_PROTECTIVE_MARKING"] == "OFFICIAL: Sensitive"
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
    condition     = local.app_settings["KEYRING_EMERGENCY_ACCOUNT_OID"] == "eeeeeeee-0000-0000-0000-000000000001"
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
