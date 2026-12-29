# Plans this module against a mocked Entra ID: no credentials, nothing created.
#
#   terraform init -backend=false && terraform test

mock_provider "azuread" {
  mock_data "azuread_service_principal" {
    defaults = {
      oauth2_permission_scope_ids = {
        "Data.Read" = "00000000-0000-0000-0000-0000000000ee"
      }
    }
  }
}
mock_provider "random" {
  mock_resource "random_uuid" {
    defaults = { result = "00000000-0000-0000-0000-0000000000bb" }
  }
}

override_resource {
  target          = random_uuid.access_as_user_scope
  override_during = plan
  values          = { result = "00000000-0000-0000-0000-0000000000bb" }
}

override_resource {
  target          = azuread_application.this
  override_during = plan
  values = {
    id        = "/applications/00000000-0000-0000-0000-0000000000cc"
    client_id = "00000000-0000-0000-0000-0000000000dd"
  }
}

variables {
  tenant_id     = "00000000-0000-0000-0000-000000000001"
  app_base_urls = ["https://keyring.example/", "https://keyring-test.example"]
}

run "every_permission_is_delegated" {
  command = plan
  variables {
    enable_sharing = true
  }
  assert {
    condition     = alltrue(flatten([for r in azuread_application.this.required_resource_access : [for a in r.resource_access : a.type == "Scope"]]))
    error_message = "An application permission (Role) would let Keyring act with nobody signed in."
  }
  assert {
    condition     = length(flatten([for r in azuread_application.this.required_resource_access : [for a in r.resource_access : a.id]])) == 8
    error_message = "Key Vault, Resource Manager, Log Analytics, three for sign-in and two for sharing."
  }
}

run "without_sharing_nothing_reads_the_directory" {
  command = plan
  assert {
    condition     = length(flatten([for r in azuread_application.this.required_resource_access : [for a in r.resource_access : a.id]])) == 6
    error_message = "The people and group lookups are asked for only with enable_sharing."
  }
}

run "one_tenant_and_only_keyrings_own_addresses" {
  command = plan
  assert {
    condition     = azuread_application.this.sign_in_audience == "AzureADMyOrg"
    error_message = "Only this organisation's people sign in."
  }
  assert {
    condition = toset(azuread_application.this.web[0].redirect_uris) == toset([
      "https://keyring.example/auth/callback",
      "https://keyring.example/auth/signed-out",
      "https://keyring-test.example/auth/callback",
      "https://keyring-test.example/auth/signed-out",
    ])
    error_message = "A sign-in comes back to Keyring's own two pages and nowhere else."
  }
}

run "the_sign_in_time_is_asked_for" {
  command = plan
  assert {
    condition     = one([for c in azuread_application.this.optional_claims[0].id_token : c.name]) == "auth_time"
    error_message = "KEYRING_STEP_UP_MAX_AGE needs auth_time."
  }
}

run "no_identity_no_trust" {
  command = plan
  assert {
    condition     = length(azuread_application_federated_identity_credential.managed_identity) == 0
    error_message = "Nothing is trusted as this app unless it is named."
  }
}

run "one_identity_of_this_tenant_is_trusted" {
  command = plan
  variables {
    managed_identity_principal_id = "00000000-0000-0000-0000-0000000000aa"
  }
  assert {
    condition     = azuread_application_federated_identity_credential.managed_identity[0].subject == "00000000-0000-0000-0000-0000000000aa" && azuread_application_federated_identity_credential.managed_identity[0].issuer == "https://login.microsoftonline.com/00000000-0000-0000-0000-000000000001/v2.0" && one(azuread_application_federated_identity_credential.managed_identity[0].audiences) == "api://AzureADTokenExchange"
    error_message = "Only Keyring's own identity, from this tenant."
  }
}

run "an_address_is_needed" {
  command = plan
  variables {
    app_base_urls = []
  }
  expect_failures = [var.app_base_urls]
}
