# Plans this module against a mocked Azure: no credentials, nothing created.
#
#   terraform init -backend=false && terraform test

mock_provider "azurerm" {}

override_resource {
  target          = azurerm_communication_service.this
  override_during = plan
  values          = { id = "/subscriptions/00000000-0000-0000-0000-000000000001/resourceGroups/rg/providers/Microsoft.Communication/communicationServices/keyring-acs" }
}

override_resource {
  target          = azurerm_email_communication_service.this
  override_during = plan
  values          = { id = "/subscriptions/00000000-0000-0000-0000-000000000001/resourceGroups/rg/providers/Microsoft.Communication/emailServices/keyring-email" }
}

variables {
  resource_group_name   = "rg"
  resource_group_id     = "/subscriptions/00000000-0000-0000-0000-000000000001/resourceGroups/rg"
  name                  = "keyring"
  notify_domain         = "AzureManaged"
  identity_principal_id = "00000000-0000-0000-0000-0000000000aa"
}

run "the_identity_can_send_from_one_resource_and_no_more" {
  command = plan
  assert {
    condition     = toset(azurerm_role_definition.email_sender.permissions[0].actions) == toset(["Microsoft.Communication/CommunicationServices/Read", "Microsoft.Communication/CommunicationServices/Write"])
    error_message = "Two actions send an email. ListKeys, above all, isn't one of them."
  }
  assert {
    condition     = length(coalesce(azurerm_role_definition.email_sender.permissions[0].data_actions, [])) == 0
    error_message = "Sending needs no data action."
  }
  assert {
    condition     = azurerm_role_assignment.email_sender.scope == azurerm_communication_service.this.id && azurerm_role_assignment.email_sender.principal_id == "00000000-0000-0000-0000-0000000000aa"
    error_message = "The role is on this one resource, for Keyring's identity."
  }
}

run "nobody_is_tracked" {
  command = plan
  assert {
    condition     = !azurerm_email_communication_service_domain.this.user_engagement_tracking_enabled
    error_message = "No pixels or rewritten links in Keyring's emails."
  }
}

run "an_unverified_domain_is_not_linked_yet" {
  command = plan
  variables {
    notify_domain   = "mail.example.com"
    domain_verified = false
  }
  assert {
    condition     = length(azurerm_communication_service_email_domain_association.this) == 0 && azurerm_email_communication_service_domain.this.domain_management == "CustomerManaged"
    error_message = "Azure refuses to link a domain before it is verified."
  }
}

run "an_address_is_not_a_domain" {
  command = plan
  variables {
    notify_domain = "https://mail.example.com/"
  }
  expect_failures = [var.notify_domain]
}
