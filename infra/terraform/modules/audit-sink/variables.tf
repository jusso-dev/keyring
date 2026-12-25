variable "workspace_id" {
  type        = string
  description = "ARM resource ID of the Log Analytics workspace where KeyringAudit_CL is created."
}

variable "workspace_resource_group_id" {
  type        = string
  default     = ""
  description = "ARM resource ID of the resource group for the Data Collection Rule. Empty for the workspace's own."
}

variable "location" {
  type        = string
  default     = ""
  description = "Azure region of the Log Analytics workspace, which the rule must be in. Empty to read it from the workspace."
}

variable "rule_name" {
  type        = string
  description = "Name of the Direct Data Collection Rule."
}

variable "identity_principal_id" {
  type        = string
  description = "Principal (object) ID of Keyring's user-assigned managed identity."
}

variable "retention_in_days" {
  type        = number
  default     = 365
  description = "Days KeyringAudit_CL retains rows (30 to 730)."

  validation {
    condition     = var.retention_in_days >= 30 && var.retention_in_days <= 730
    error_message = "retention_in_days must be between 30 and 730."
  }
}

variable "tags" {
  type        = map(string)
  default     = {}
  description = "Tags applied to the Data Collection Rule."
}
