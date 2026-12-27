# Plans this module against a mocked Azure: no credentials, nothing created.
#
#   terraform init -backend=false && terraform test

mock_provider "azurerm" {}
mock_provider "azapi" {}

override_resource {
  target          = azapi_resource.dcr
  override_during = plan
  values = {
    id = "/subscriptions/00000000-0000-0000-0000-000000000001/resourceGroups/logs/providers/Microsoft.Insights/dataCollectionRules/keyring-audit"
    output = {
      properties = {
        immutableId = "dcr-00000000000000000000000000000000"
        endpoints   = { logsIngestion = "https://keyring-audit-abcd.australiaeast-1.ingest.monitor.azure.com" }
      }
    }
  }
}

variables {
  workspace_id          = "/subscriptions/00000000-0000-0000-0000-000000000001/resourceGroups/logs/providers/Microsoft.OperationalInsights/workspaces/audit"
  location              = "australiaeast"
  rule_name             = "keyring-audit"
  identity_principal_id = "00000000-0000-0000-0000-0000000000aa"
}

run "the_identity_only_writes_to_this_rule" {
  command = plan
  assert {
    condition     = azurerm_role_assignment.metrics_publisher.role_definition_name == "Monitoring Metrics Publisher" && azurerm_role_assignment.metrics_publisher.principal_id == "00000000-0000-0000-0000-0000000000aa"
    error_message = "Keyring's identity adds audit events and can't read, change or delete one."
  }
  assert {
    condition     = azurerm_role_assignment.metrics_publisher.scope == azapi_resource.dcr.id
    error_message = "Its role is on this rule only, not on the workspace."
  }
}

run "the_rule_is_made_beside_the_workspace" {
  command = plan
  assert {
    condition     = azapi_resource.dcr.parent_id == "/subscriptions/00000000-0000-0000-0000-000000000001/resourceGroups/logs"
    error_message = "With no resource group given, the workspace's own is used."
  }
}

run "rows_are_kept_as_long_as_asked" {
  command = plan
  variables {
    retention_in_days = 730
  }
  assert {
    condition     = azapi_resource.audit_table[0].body.properties.retentionInDays == 730 && azapi_resource.audit_table[0].body.properties.totalRetentionInDays == 730
    error_message = "The table must keep rows for retention_in_days."
  }
}

run "an_archive_comes_after_that" {
  command = plan
  variables {
    retention_in_days       = 180
    total_retention_in_days = 2556
  }
  assert {
    condition     = azapi_resource.audit_table[0].body.properties.retentionInDays == 180 && azapi_resource.audit_table[0].body.properties.totalRetentionInDays == 2556
    error_message = "The archive must be as long as asked."
  }
}

run "an_archive_is_no_shorter" {
  command = plan
  variables {
    retention_in_days       = 180
    total_retention_in_days = 90
  }
  expect_failures = [azapi_resource.audit_table]
}

run "a_table_that_is_there_is_left_alone" {
  command = plan
  variables {
    create_table = false
  }
  assert {
    condition     = length(azapi_resource.audit_table) == 0
    error_message = "create_table = false must not manage the table."
  }
}

run "a_month_is_the_least" {
  command = plan
  variables {
    retention_in_days = 29
  }
  expect_failures = [var.retention_in_days]
}

run "two_years_is_the_most" {
  command = plan
  variables {
    retention_in_days = 731
  }
  expect_failures = [var.retention_in_days]
}
