# Keyring's Log Analytics audit sink: custom table KeyringAudit_CL, Direct Data
# Collection Rule, and Monitoring Metrics Publisher role for Keyring's managed
# identity only.
#
# Column list matches `COLUMNS` in src/audit/sink.rs and
# infra/modules/audit-sink.bicep (checked by tests/audit_events.rs).

locals {
  total_retention = coalesce(var.total_retention_in_days, var.retention_in_days)
  stream_name     = "Custom-KeyringAudit_CL"
  stream_columns = [
    { name = "time", type = "datetime" },
    { name = "EventId", type = "string" },
    { name = "SchemaVersion", type = "int" },
    { name = "Action", type = "string" },
    { name = "Outcome", type = "string" },
    { name = "ReasonCode", type = "string" },
    { name = "ActorObjectId", type = "string" },
    { name = "ActorTenantId", type = "string" },
    { name = "ActorUpn", type = "string" },
    { name = "SessionRef", type = "string" },
    { name = "ClientIp", type = "string" },
    { name = "UserAgent", type = "string" },
    { name = "Vault", type = "string" },
    { name = "ItemKind", type = "string" },
    { name = "ItemName", type = "string" },
    { name = "ItemVersion", type = "string" },
    { name = "KvRequestId", type = "string" },
    { name = "Reason", type = "string" },
    { name = "Ticket", type = "string" },
    { name = "Role", type = "string" },
    { name = "RoleScope", type = "string" },
    { name = "RoleDuration", type = "string" },
    { name = "NotifyType", type = "string" },
    { name = "NotifyRecipientCount", type = "int" },
    { name = "NotifyRecipients", type = "string" },
    { name = "NotifyEventCount", type = "int" },
    { name = "RevealLimitFrom", type = "string" },
    { name = "RevealLimitTo", type = "string" },
    { name = "SharePrincipalId", type = "string" },
    { name = "SharePrincipalType", type = "string" },
    { name = "ShareUntil", type = "string" },
    { name = "SharePath", type = "string" },
    { name = "WriterIdentityClientId", type = "string" },
    { name = "KeyringInstance", type = "string" },
    { name = "KeyringVersion", type = "string" },
    { name = "EventSequence", type = "long" },
    { name = "CorrelationId", type = "string" },
    { name = "ActorKind", type = "string" },
    { name = "AuditTarget", type = "string" },
  ]
  # /subscriptions/<id>/resourceGroups/<name>, from the workspace's own ID.
  resource_group_id = var.workspace_resource_group_id != "" ? var.workspace_resource_group_id : join("/", slice(split("/", var.workspace_id), 0, 5))
  location          = var.location != "" ? var.location : data.azapi_resource.workspace[0].location
  table_columns = concat(
    [{ name = "TimeGenerated", type = "datetime" }],
    [for c in local.stream_columns : c if c.name != "time"]
  )
}

# The rule must be in the workspace's region.
data "azapi_resource" "workspace" {
  count = var.location == "" ? 1 : 0

  type        = "Microsoft.OperationalInsights/workspaces@2022-10-01"
  resource_id = var.workspace_id
}

resource "azapi_resource" "audit_table" {
  count = var.create_table ? 1 : 0

  type      = "Microsoft.OperationalInsights/workspaces/tables@2022-10-01"
  name      = "KeyringAudit_CL"
  parent_id = var.workspace_id

  body = {
    properties = {
      plan                 = "Analytics"
      retentionInDays      = var.retention_in_days
      totalRetentionInDays = local.total_retention
      schema = {
        name        = "KeyringAudit_CL"
        description = "Keyring's own audit events, written by Keyring's managed identity. Actor columns name the person who acted."
        columns     = local.table_columns
      }
    }
  }

  # Not a validation: one that reads another variable needs Terraform 1.9.
  # Guard KeyringAudit_CL from accidental `terraform destroy` of the app stack:
  # remove from state first (`terraform state rm 'module.audit_sink[0].azapi_resource.audit_table[0]'`)
  # before destroying Keyring when preserving audit history.
  lifecycle {
    prevent_destroy = true

    precondition {
      condition     = local.total_retention >= var.retention_in_days && (local.total_retention <= 730 || contains([1095, 1460, 1826, 2191, 2556, 2922, 3288, 3653, 4018, 4383], local.total_retention))
      error_message = "total_retention_in_days must be at least retention_in_days, and up to 730 or one of 1095, 1460, 1826, 2191, 2556, 2922, 3288, 3653, 4018, 4383."
    }
  }
}

resource "azapi_resource" "dcr" {
  type      = "Microsoft.Insights/dataCollectionRules@2023-03-11"
  name      = var.rule_name
  location  = local.location
  parent_id = local.resource_group_id
  tags      = var.tags

  body = {
    kind = "Direct"
    properties = {
      description = "Keyring audit events into KeyringAudit_CL"
      streamDeclarations = {
        (local.stream_name) = {
          columns = local.stream_columns
        }
      }
      destinations = {
        logAnalytics = [
          {
            name                = "workspace"
            workspaceResourceId = var.workspace_id
          }
        ]
      }
      dataFlows = [
        {
          streams      = [local.stream_name]
          destinations = ["workspace"]
          transformKql = "source | extend TimeGenerated = todatetime(['time']) | project-away ['time']"
          outputStream = local.stream_name
        }
      ]
    }
  }

  response_export_values = [
    "properties.endpoints.logsIngestion",
    "properties.immutableId",
  ]

  depends_on = [azapi_resource.audit_table]
}

resource "azurerm_role_assignment" "metrics_publisher" {
  scope                = azapi_resource.dcr.id
  role_definition_name = "Monitoring Metrics Publisher"
  principal_id         = var.identity_principal_id
  principal_type       = "ServicePrincipal"
}
