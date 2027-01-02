data "azurerm_client_config" "current" {}

data "azurerm_resource_group" "this" {
  name = var.resource_group_name
}

locals {
  location         = var.location != "" ? var.location : data.azurerm_resource_group.this.location
  tenant_id        = var.tenant_id != "" ? var.tenant_id : data.azurerm_client_config.current.tenant_id
  use_audit_sink   = var.audit_workspace_id != ""
  use_notify       = var.notify_domain != ""
  notify_types_set = [for t in split(",", lower(var.notify_types)) : trimspace(t)]
  has_expiry       = contains(local.notify_types_set, "expiry")
  eg_subs          = var.eventgrid_subscriptions != "" ? var.eventgrid_subscriptions : data.azurerm_client_config.current.subscription_id

  base_env = merge(
    {
      ENTRA_TENANT_ID            = local.tenant_id
      ENTRA_CLIENT_ID            = var.client_id
      APP_BASE_URL               = var.app_base_url
      KEYRING_ALLOW_PURGE        = tostring(var.allow_purge)
      KEYRING_TRUSTED_PROXY_HOPS = tostring(var.trusted_proxy_hops)
    },
    var.write_lock_account != "" ? { KEYRING_WRITE_LOCK_ACCOUNT = var.write_lock_account } : {},
    var.use_federated_credential || local.use_audit_sink || local.use_notify || var.write_lock_account != "" ? {
      KEYRING_MANAGED_IDENTITY_CLIENT_ID = module.config_vault.identity_client_id
    } : {},
    var.client_secret_expires != "" ? { KEYRING_CLIENT_SECRET_EXPIRES = var.client_secret_expires } : {},
    var.api_scope != "" ? { ENTRA_API_SCOPE = var.api_scope } : {},
    var.log_level != "" ? { KEYRING_LOG_LEVEL = var.log_level } : {},
    var.log_format != "" ? { KEYRING_LOG_FORMAT = var.log_format } : {},
    var.stale_after_days > 0 ? { KEYRING_STALE_AFTER_DAYS = tostring(var.stale_after_days) } : {},
    var.expiry_warn_days > 0 ? { KEYRING_EXPIRY_WARN_DAYS = tostring(var.expiry_warn_days) } : {},
    var.protective_marking != "" ? { KEYRING_PROTECTIVE_MARKING = var.protective_marking } : {},
    var.emergency_account_oid != "" ? { KEYRING_EMERGENCY_ACCOUNT_OID = var.emergency_account_oid } : {},
    var.session_idle_minutes != null ? { KEYRING_SESSION_IDLE_MINUTES = tostring(var.session_idle_minutes) } : {},
    var.session_max_minutes != null ? { KEYRING_SESSION_MAX_MINUTES = tostring(var.session_max_minutes) } : {},
    var.step_up_auth_context != "" ? { KEYRING_STEP_UP_AUTH_CONTEXT = var.step_up_auth_context } : {},
    var.step_up_max_age > 0 ? { KEYRING_STEP_UP_MAX_AGE = tostring(var.step_up_max_age) } : {},
    var.require_reason != "" ? { KEYRING_REQUIRE_REASON = var.require_reason } : {},
    var.reason_ticket_pattern != "" ? { KEYRING_REASON_TICKET_PATTERN = var.reason_ticket_pattern } : {},
    var.password_policy != "" ? { KEYRING_PASSWORD_POLICY = var.password_policy } : {},
    var.require_owner ? { KEYRING_REQUIRE_OWNER = "true" } : {},
    var.sharing ? { KEYRING_SHARING = "true" } : {},
    var.share_max_days > 0 ? { KEYRING_SHARE_MAX_DAYS = tostring(var.share_max_days) } : {},
    local.use_audit_sink ? {
      KEYRING_AUDIT_INGESTION_ENDPOINT = module.audit_sink[0].ingestion_endpoint
      KEYRING_AUDIT_DCR_ID             = module.audit_sink[0].rule_immutable_id
      KEYRING_AUDIT_STREAM             = module.audit_sink[0].stream_name
      KEYRING_AUDIT_REQUIRED           = tostring(var.audit_required)
      KEYRING_AUDIT_MINIMISE           = tostring(var.audit_minimise)
      KEYRING_AUDIT_WORKSPACE_ID       = var.audit_workspace_id
    } : {},
    local.use_notify ? merge(
      {
        KEYRING_NOTIFY_ACS_ENDPOINT = module.notify[0].endpoint
        KEYRING_NOTIFY_SENDER       = module.notify[0].sender_address
      },
      var.notify_types != "" ? { KEYRING_NOTIFY_TYPES = var.notify_types } : {},
      var.notify_admins != "" ? { KEYRING_NOTIFY_ADMINS = var.notify_admins } : {},
      var.notify_allowed_domains != "" ? { KEYRING_NOTIFY_ALLOWED_DOMAINS = var.notify_allowed_domains } : {},
      var.notify_rate_per_hour > 0 ? { KEYRING_NOTIFY_RATE_PER_HOUR = tostring(var.notify_rate_per_hour) } : {},
      var.notify_burst_threshold > 0 ? { KEYRING_NOTIFY_BURST_THRESHOLD = tostring(var.notify_burst_threshold) } : {},
      var.notify_audit_recipients ? { KEYRING_NOTIFY_AUDIT_RECIPIENTS = "true" } : {},
      var.notify_owner_on_read ? { KEYRING_NOTIFY_OWNER_ON_READ = "true" } : {},
      local.has_expiry && local.eg_subs != "" ? { KEYRING_EVENTGRID_SUBSCRIPTIONS = local.eg_subs } : {},
      local.has_expiry && var.eventgrid_audience != "" ? { KEYRING_EVENTGRID_AUDIENCE = var.eventgrid_audience } : {},
    ) : {}
  )
}

# Check stack-wide settings unconditionally so pass 1 (config_only = true)
# stops before creating the purge-protected config vault when a setting is
# invalid.
resource "terraform_data" "validate" {
  lifecycle {
    precondition {
      condition     = local.use_audit_sink || (!var.audit_required && !var.audit_minimise)
      error_message = "audit_required needs audit_workspace_id. So does audit_minimise."
    }
    precondition {
      condition     = local.use_notify || (var.notify_types == "" && var.notify_admins == "" && var.notify_allowed_domains == "" && var.notify_rate_per_hour == 0 && var.notify_burst_threshold == 0 && !var.notify_audit_recipients && !var.notify_owner_on_read)
      error_message = "The other notify_ settings need notify_domain."
    }
    precondition {
      condition     = var.client_secret_expires == "" || !var.use_federated_credential
      error_message = "client_secret_expires is only for a client secret. With use_federated_credential there is none to expire."
    }
    precondition {
      condition     = var.replicas == 1 || var.write_lock_account != ""
      error_message = "Multiple replicas require write_lock_account."
    }
    precondition {
      condition     = var.ingress == "external" || var.infrastructure_subnet_id != ""
      error_message = "Internal ingress requires infrastructure_subnet_id."
    }
    precondition {
      condition     = !var.zone_redundant || var.infrastructure_subnet_id != ""
      error_message = "zone_redundant requires infrastructure_subnet_id."
    }
    precondition {
      condition     = var.config_vault_private_endpoint_subnet_id == "" || (var.infrastructure_subnet_id != "" && var.vault_private_dns_zone_id != "")
      error_message = "A private config vault requires infrastructure_subnet_id and vault_private_dns_zone_id, or the app can't reach its own secrets."
    }
    precondition {
      condition     = var.private_dns_vnet_id == "" || var.ingress == "internal"
      error_message = "private_dns_vnet_id is only used with internal ingress."
    }
    precondition {
      condition     = var.ingress == "internal" || length(var.allowed_ip_ranges) > 0
      error_message = "Keyring must not be reachable from the whole internet. Use ingress = \"internal\", or set allowed_ip_ranges to the trusted ranges."
    }
    precondition {
      condition     = !local.has_expiry
      error_message = "expiry in notify_types needs Event Grid to reach Keyring from the internet, which this stack never allows. Send expiry email with infra/alerts and notifyVia = 'actionGroup' instead (docs/alerts.md)."
    }
  }
}

module "config_vault" {
  source = "../../modules/config-vault"

  resource_group_name        = data.azurerm_resource_group.this.name
  location                   = local.location
  vault_name                 = var.config_vault_name
  identity_name              = "${var.name}-id"
  disable_public_access      = var.config_vault_private_endpoint_subnet_id != ""
  private_endpoint_subnet_id = var.config_vault_private_endpoint_subnet_id
  private_dns_zone_id        = var.vault_private_dns_zone_id
  diagnostics_workspace_id   = var.audit_workspace_id
  tags                       = var.tags
}

module "audit_sink" {
  count  = local.use_audit_sink ? 1 : 0
  source = "../../modules/audit-sink"

  workspace_id                = var.audit_workspace_id
  workspace_resource_group_id = var.audit_workspace_resource_group_id
  location                    = var.audit_workspace_location
  rule_name                   = "${var.name}-audit"
  identity_principal_id       = module.config_vault.identity_principal_id
  create_table                = var.create_audit_table
  retention_in_days           = var.audit_retention_in_days
  total_retention_in_days     = var.audit_total_retention_in_days
  tags                        = var.tags
}

module "notify" {
  count  = local.use_notify ? 1 : 0
  source = "../../modules/notify"

  resource_group_name   = data.azurerm_resource_group.this.name
  resource_group_id     = data.azurerm_resource_group.this.id
  name                  = var.name
  notify_domain         = var.notify_domain
  data_location         = var.notify_data_location
  domain_verified       = var.notify_domain_verified
  identity_principal_id = module.config_vault.identity_principal_id
  tags                  = var.tags
}

resource "azurerm_log_analytics_workspace" "env_logs" {
  count = var.config_only ? 0 : 1

  name                = "${var.name}-logs"
  location            = local.location
  resource_group_name = data.azurerm_resource_group.this.name
  sku                 = "PerGB2018"
  retention_in_days   = 30
  tags                = var.tags
}

resource "azurerm_container_app_environment" "this" {
  count = var.config_only ? 0 : 1

  name                           = "${var.name}-env"
  location                       = local.location
  resource_group_name            = data.azurerm_resource_group.this.name
  logs_destination               = "log-analytics"
  log_analytics_workspace_id     = azurerm_log_analytics_workspace.env_logs[0].id
  infrastructure_subnet_id       = var.infrastructure_subnet_id != "" ? var.infrastructure_subnet_id : null
  internal_load_balancer_enabled = var.infrastructure_subnet_id != "" ? var.ingress == "internal" : null
  zone_redundancy_enabled        = var.infrastructure_subnet_id != "" ? var.zone_redundant : null
  tags                           = var.tags

  # With a subnet, a workload profiles environment, as in the Bicep template:
  # a /27 delegated to Microsoft.App/environments. Without a profile Azure
  # makes a Consumption-only environment, which wants an undelegated /23. A
  # profile can't be added to an environment made without one, so with no
  # subnet none is declared, and such an environment isn't replaced for this.
  dynamic "workload_profile" {
    for_each = var.infrastructure_subnet_id != "" ? [1] : []
    content {
      name                  = "Consumption"
      workload_profile_type = "Consumption"
    }
  }
}

resource "azurerm_container_app" "this" {
  count = var.config_only ? 0 : 1

  name                         = var.name
  container_app_environment_id = azurerm_container_app_environment.this[0].id
  resource_group_name          = data.azurerm_resource_group.this.name
  revision_mode                = "Single"
  # Named when the environment has the profile, or each plan shows a change.
  workload_profile_name = var.infrastructure_subnet_id != "" ? "Consumption" : null
  tags                  = var.tags

  identity {
    type         = "UserAssigned"
    identity_ids = [module.config_vault.identity_id]
  }

  dynamic "registry" {
    for_each = var.registry_server != "" ? [1] : []
    content {
      server   = var.registry_server
      identity = module.config_vault.identity_id
    }
  }

  secret {
    name                = "session-secret"
    key_vault_secret_id = "${module.config_vault.vault_uri}secrets/session-secret"
    identity            = module.config_vault.identity_id
  }

  dynamic "secret" {
    for_each = var.use_federated_credential && !var.keep_client_secret_entry ? [] : [1]
    content {
      name                = "entra-client-secret"
      key_vault_secret_id = "${module.config_vault.vault_uri}secrets/entra-client-secret"
      identity            = module.config_vault.identity_id
    }
  }

  ingress {
    external_enabled           = true
    target_port                = 3000
    transport                  = "http"
    allow_insecure_connections = false
    # Sessions live in one replica's memory.
    session_affinity_enabled = var.replicas > 1

    # Only the trusted ranges get in; with only Allow rules, Container Apps
    # refuses every other address.
    dynamic "ip_security_restriction" {
      for_each = var.allowed_ip_ranges
      content {
        name             = "trusted-${ip_security_restriction.key}"
        ip_address_range = ip_security_restriction.value
        action           = "Allow"
      }
    }

    traffic_weight {
      latest_revision = true
      percentage      = 100
    }
  }

  template {
    min_replicas = var.replicas
    max_replicas = var.replicas
    # Keyring needs up to 55 seconds to stop: 20 for requests in flight, then
    # 10 each to read owners for email, send email and send audit events, plus
    # 5 for a final protected-drop alarm.
    termination_grace_period_seconds = 60

    container {
      name   = "keyring"
      image  = var.image
      cpu    = 0.25
      memory = "0.5Gi"

      env {
        name        = "SESSION_SECRET"
        secret_name = "session-secret"
      }

      dynamic "env" {
        for_each = var.use_federated_credential ? [] : [1]
        content {
          name        = "ENTRA_CLIENT_SECRET"
          secret_name = "entra-client-secret"
        }
      }

      dynamic "env" {
        for_each = local.base_env
        content {
          name  = env.key
          value = env.value
        }
      }

      liveness_probe {
        transport        = "HTTP"
        path             = "/healthz"
        port             = 3000
        interval_seconds = 30
      }

      readiness_probe {
        transport        = "HTTP"
        path             = "/healthz"
        port             = 3000
        interval_seconds = 10
      }
    }
  }
}

resource "azurerm_private_dns_zone" "internal_env" {
  count = !var.config_only && var.ingress == "internal" && var.private_dns_vnet_id != "" ? 1 : 0

  name                = azurerm_container_app_environment.this[0].default_domain
  resource_group_name = data.azurerm_resource_group.this.name
  tags                = var.tags
}

resource "azurerm_private_dns_a_record" "internal_env_wildcard" {
  count = !var.config_only && var.ingress == "internal" && var.private_dns_vnet_id != "" ? 1 : 0

  name                = "*"
  private_dns_zone_id = azurerm_private_dns_zone.internal_env[0].id
  ttl                 = 300
  records             = [azurerm_container_app_environment.this[0].static_ip_address]
}

resource "azurerm_private_dns_zone_virtual_network_link" "internal_env" {
  count = !var.config_only && var.ingress == "internal" && var.private_dns_vnet_id != "" ? 1 : 0

  name                 = "${var.name}-vnet-link"
  private_dns_zone_id  = azurerm_private_dns_zone.internal_env[0].id
  virtual_network_id   = var.private_dns_vnet_id
  registration_enabled = false
  tags                 = var.tags
}
