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
    condition     = !contains(keys(local.base_env), "KEYRING_PROTECTIVE_MARKING")
    error_message = "Existing installations must remain unmarked."
  }
  assert {
    condition     = !contains(keys(local.base_env), "KEYRING_SESSION_IDLE_MINUTES") && !contains(keys(local.base_env), "KEYRING_SESSION_MAX_MINUTES")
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
    condition     = local.base_env["KEYRING_SESSION_IDLE_MINUTES"] == "15" && local.base_env["KEYRING_SESSION_MAX_MINUTES"] == "720"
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
  expect_failures = [terraform_data.validate]
}

run "audit_minimise_needs_a_workspace" {
  command = plan
  variables {
    audit_minimise = true
  }
  expect_failures = [terraform_data.validate]
}

run "notify_settings_need_a_domain" {
  command = plan
  variables {
    notify_types = "health"
  }
  expect_failures = [terraform_data.validate]
}

run "secret_expiry_needs_a_client_secret" {
  command = plan
  variables {
    client_secret_expires    = "2027-05-17"
    use_federated_credential = true
  }
  expect_failures = [terraform_data.validate]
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
  expect_failures = [terraform_data.validate]
}

run "private_dns_is_for_internal_ingress" {
  command = plan
  variables {
    private_dns_vnet_id = "/subscriptions/00000000-0000-0000-0000-000000000001/resourceGroups/rg/providers/Microsoft.Network/virtualNetworks/v"
  }
  expect_failures = [terraform_data.validate]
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
  expect_failures = [terraform_data.validate]
}

run "config_only_still_checks_settings" {
  command = plan
  variables {
    config_only       = true
    allowed_ip_ranges = []
  }
  expect_failures = [terraform_data.validate]
}

run "subscription_id_must_be_a_guid" {
  command = plan
  variables {
    subscription_id = "not-a-guid"
  }
  expect_failures = [var.subscription_id]
}

run "only_the_ranges_get_in" {
  command = plan
  variables {
    allowed_ip_ranges = ["203.0.113.0/24", "10.1.0.0/16"]
  }
  assert {
    condition     = join(" ", [for i in azurerm_container_app.this[0].ingress[0].ip_security_restriction : i.ip_address_range if i.action == "Allow"]) == "203.0.113.0/24 10.1.0.0/16" && length(azurerm_container_app.this[0].ingress[0].ip_security_restriction) == 2
    error_message = "The ranges are the only rules: with an Allow rule Azure refuses the rest."
  }
  assert {
    condition     = !azurerm_container_app.this[0].ingress[0].allow_insecure_connections
    error_message = "Keyring is reached over HTTPS."
  }
}

run "internal_ingress_needs_a_subnet" {
  command = plan
  variables {
    ingress           = "internal"
    allowed_ip_ranges = []
  }
  expect_failures = [terraform_data.validate]
}

run "zone_redundancy_needs_a_subnet" {
  command = plan
  variables {
    zone_redundant = true
  }
  expect_failures = [terraform_data.validate]
}

run "ingress_is_one_of_two_words" {
  command = plan
  variables {
    ingress = "public"
  }
  expect_failures = [var.ingress]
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
  expect_failures = [terraform_data.validate]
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
  expect_failures = [terraform_data.validate]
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
    condition     = local.base_env["KEYRING_PROTECTIVE_MARKING"] == "OFFICIAL: Sensitive"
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
    condition     = local.base_env["KEYRING_EMERGENCY_ACCOUNT_OID"] == "eeeeeeee-0000-0000-0000-000000000001"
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
