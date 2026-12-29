terraform {
  # init reads tests/, which needs 1.11 (override_during).
  required_version = ">= 1.11.0"

  required_providers {
    azapi = {
      source  = "Azure/azapi"
      version = "~> 2.0"
    }
    azurerm = {
      source  = "hashicorp/azurerm"
      version = "~> 5.15"
    }
  }
}

provider "azurerm" {
  subscription_id = var.subscription_id != "" ? var.subscription_id : null
  features {}
}

provider "azapi" {
  subscription_id            = var.subscription_id != "" ? var.subscription_id : null
  skip_provider_registration = true
}
