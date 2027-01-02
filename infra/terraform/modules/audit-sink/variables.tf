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

variable "create_table" {
  type        = bool
  default     = true
  description = "Make the KeyringAudit_CL table. False when another Keyring's stack, or the Bicep templates, made it in this workspace: Terraform won't take over an existing table, and the table has lifecycle.prevent_destroy = true so removing it requires terraform state rm first."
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

variable "total_retention_in_days" {
  type        = number
  default     = null
  description = "Days in all, with the archive after retention_in_days: up to 730, or one of 1095, 1460, 1826, 2191, 2556, 2922, 3288, 3653, 4018, 4383 (3 to 12 years), as Azure takes them. Null for no archive. The table has a precondition that it isn't shorter."
}

variable "tags" {
  type        = map(string)
  default     = {}
  description = "Tags applied to the Data Collection Rule."
}
