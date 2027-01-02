variable "subscription_id" {
  type        = string
  default     = ""
  description = "Azure subscription ID to deploy into. Leave empty to read ARM_SUBSCRIPTION_ID from the environment (required by azurerm 4+)."

  validation {
    condition     = var.subscription_id == "" || can(regex("^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$", var.subscription_id))
    error_message = "subscription_id must be a GUID or empty."
  }
}

variable "resource_group_name" {
  type        = string
  description = "Existing resource group where the Keyring VM will be deployed."
}

variable "location" {
  type        = string
  default     = ""
  description = "Azure region. Leave empty to inherit the resource group's location."
}

variable "name" {
  type        = string
  description = "Short name prefix (3 to 18 characters), for example keyring-prod."

  validation {
    condition     = length(var.name) >= 3 && length(var.name) <= 18
    error_message = "name must be between 3 and 18 characters."
  }
}

variable "tenant_id" {
  type        = string
  default     = ""
  description = "Entra directory (tenant) ID. Defaults to current azurerm tenant."
}

variable "client_id" {
  type        = string
  description = "Application (client) ID of the Entra app registration."
}

variable "app_base_url" {
  type        = string
  description = "Public URL people use, for example https://keyring.example.com."
}

variable "config_vault_name" {
  type        = string
  description = "Name of Keyring's config Key Vault (3 to 24 characters, globally unique)."
}

variable "subnet_id" {
  type        = string
  description = "Subnet ID for the VM NIC (private IP only, no public IP)."
}

variable "allowed_proxy_source_prefix" {
  type        = string
  description = "IPv4 range of your reverse proxy (for example the Application Gateway subnet), the only one, besides Azure's load balancer probe, allowed to reach port 3000. With trusted_proxy_hops above 0 Keyring takes the browser's address from what the proxy adds, so anything else that reached the port could write a false one into the audit log."

  validation {
    condition     = can(cidrhost(var.allowed_proxy_source_prefix, 0)) && !strcontains(var.allowed_proxy_source_prefix, ":") && try(tonumber(element(split("/", var.allowed_proxy_source_prefix), 1)) >= 16, false)
    error_message = "allowed_proxy_source_prefix must be your reverse proxy's own IPv4 range, /16 or narrower (such as 10.0.1.0/24), not a service tag like VirtualNetwork."
  }
}

variable "gallery_image_id" {
  type        = string
  default     = ""
  description = "Azure Compute Gallery image version ID built with infra/vm/packer/keyring.pkr.hcl. Leave empty to boot stock Azure Linux 3.0 Gen2, which has no Keyring on it: the VM starts, but nothing answers until you install it yourself."
}

variable "vm_size" {
  type        = string
  default     = ""
  description = "VM size. Azure runs TrustedLaunch only on ordinary sizes and ConfidentialVM only on the DC and EC families. Empty uses Standard_D2as_v5 or, with ConfidentialVM, Standard_DC2as_v5."

  validation {
    condition     = var.vm_size == "" || can(regex("(?i)^Standard_[DE]C", var.vm_size)) == (var.security_type == "ConfidentialVM")
    error_message = "ConfidentialVM needs a DC or EC size (such as Standard_DC2as_v5), and TrustedLaunch any other (such as Standard_D2as_v5)."
  }
}

variable "security_type" {
  type        = string
  default     = "TrustedLaunch"
  description = "TrustedLaunch or ConfidentialVM (AMD SEV-SNP encrypted memory). Microsoft doesn't list Azure Linux among the systems confidential VMs support, so ConfidentialVM needs a gallery_image_id of your own on one it does."

  validation {
    condition     = contains(["TrustedLaunch", "ConfidentialVM"], var.security_type)
    error_message = "security_type must be 'TrustedLaunch' or 'ConfidentialVM'."
  }
}

variable "confidential_disk_encryption_type" {
  type        = string
  default     = "VMGuestStateOnly"
  description = "Confidential VM OS disk encryption type (VMGuestStateOnly or DiskWithVMGuestState)."
}

variable "encryption_at_host" {
  type        = bool
  default     = false
  description = "Enable Azure Encryption at Host (requires Microsoft.Compute/EncryptionAtHost feature registered on the subscription; ignored for ConfidentialVM)."
}

variable "availability_zone" {
  type        = string
  default     = ""
  description = "Optional availability zone (1, 2, or 3)."
}

variable "admin_username" {
  type        = string
  default     = "azureuser"
  description = "SSH admin username."
}

variable "ssh_public_key" {
  type        = string
  description = "SSH public key for the admin user. The network security group lets no SSH in: add a rule for it before you need it. Password sign-in is off."
}

variable "config_vault_private_endpoint_subnet_id" {
  type        = string
  default     = ""
  description = "Subnet ID for a private endpoint to the config vault."
}

variable "vault_private_dns_zone_id" {
  type        = string
  default     = ""
  description = "Private DNS zone ID for privatelink.vaultcore.azure.net."
}

variable "use_federated_credential" {
  type        = bool
  default     = true
  description = "Sign in to Entra with the VM's managed identity federated credential."
}

variable "allow_purge" {
  type        = bool
  default     = false
  description = "Allow permanent deletes (purge) in Keyring."
}

variable "api_scope" {
  type        = string
  default     = ""
  description = "Custom ENTRA_API_SCOPE."
}

variable "log_level" {
  type        = string
  default     = ""
  description = "error, warn, info, debug or trace."

  validation {
    condition     = contains(["", "error", "warn", "info", "debug", "trace"], lower(var.log_level))
    error_message = "log_level must be error, warn, info, debug or trace, or empty."
  }
}

variable "log_format" {
  type        = string
  default     = "json"
  description = "text or json."

  validation {
    condition     = contains(["", "text", "json"], lower(var.log_format))
    error_message = "log_format must be text or json, or empty."
  }
}

variable "trusted_proxy_hops" {
  type        = number
  default     = 1
  description = "Number of proxies in front of Keyring adding to X-Forwarded-For."

  validation {
    condition     = var.trusted_proxy_hops >= 0 && var.trusted_proxy_hops <= 8 && floor(var.trusted_proxy_hops) == var.trusted_proxy_hops
    error_message = "trusted_proxy_hops must be a whole number from 0 to 8."
  }
}

variable "protective_marking" {
  description = "Agency-authorised protective marking. Empty leaves output unmarked."
  type        = string
  default     = ""
  nullable    = false
  validation {
    condition     = contains(["", "UNOFFICIAL", "OFFICIAL", "OFFICIAL: Sensitive", "PROTECTED"], var.protective_marking)
    error_message = "Choose a supported protective marking or leave it empty."
  }
}

variable "emergency_account_oid" {
  type        = string
  default     = ""
  nullable    = false
  description = "Optional Entra ID object ID (GUID) of a break-glass emergency account to audit and alert on sign-in."

  validation {
    condition     = var.emergency_account_oid == "" || can(regex("^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$", var.emergency_account_oid))
    error_message = "emergency_account_oid must be a GUID or empty."
  }
}

variable "session_idle_minutes" {
  type        = number
  default     = null
  description = "Minutes of inactivity before sign-out. Omit to keep 60 minutes on upgrade."

  validation {
    condition     = var.session_idle_minutes == null ? true : var.session_idle_minutes >= 1 && var.session_idle_minutes <= 10080 && floor(var.session_idle_minutes) == var.session_idle_minutes
    error_message = "session_idle_minutes must be a whole number from 1 to 10080."
  }

  validation {
    condition     = coalesce(var.session_idle_minutes, 1) <= coalesce(var.session_max_minutes, 720)
    error_message = "session_idle_minutes must not exceed session_max_minutes."
  }
}

variable "session_max_minutes" {
  type        = number
  default     = null
  description = "Maximum session lifetime in minutes, even with activity. Omit to keep 720 minutes on upgrade."

  validation {
    condition     = var.session_max_minutes == null ? true : var.session_max_minutes >= 1 && var.session_max_minutes <= 10080 && floor(var.session_max_minutes) == var.session_max_minutes
    error_message = "session_max_minutes must be a whole number from 1 to 10080."
  }
}

variable "step_up_auth_context" {
  type        = string
  default     = ""
  description = "Conditional Access authentication context (c1 to c99)."
}

variable "step_up_max_age" {
  type        = number
  default     = 0
  description = "Minutes since sign-in allowed before a sensitive action (showing, copying or sharing a secret, a private key download, a rollback, a PIM role, a purge)."

  validation {
    condition     = var.step_up_max_age >= 0 && var.step_up_max_age <= 720 && floor(var.step_up_max_age) == var.step_up_max_age
    error_message = "step_up_max_age must be a whole number from 0 to 720."
  }
}

variable "require_reason" {
  type        = string
  default     = ""
  description = "off, reveal or all."

  validation {
    condition     = contains(["", "off", "reveal", "all"], lower(var.require_reason))
    error_message = "require_reason must be off, reveal or all, or empty."
  }
}

variable "reason_ticket_pattern" {
  type        = string
  default     = ""
  description = "Regex a ticket reference must match."

  validation {
    condition     = var.reason_ticket_pattern == "" || contains(["reveal", "all"], lower(var.require_reason))
    error_message = "reason_ticket_pattern needs require_reason to be reveal or all. Without it Keyring stops at start."
  }
}

variable "password_policy" {
  type        = string
  default     = ""
  description = "Password policy rule string."
}

variable "require_owner" {
  type        = bool
  default     = false
  description = "Refuse to save an item without an owner tag."
}

variable "sharing" {
  type        = bool
  default     = false
  description = "Enable time-limited single-secret sharing."
}

variable "share_max_days" {
  type        = number
  default     = 0
  description = "Maximum share duration in days."

  validation {
    condition     = var.share_max_days >= 0 && var.share_max_days <= 365 && floor(var.share_max_days) == var.share_max_days
    error_message = "share_max_days must be a whole number from 0 to 365."
  }
}

variable "stale_after_days" {
  type        = number
  default     = 0
  description = "Days without a new value before items show the stale badge."

  validation {
    condition     = var.stale_after_days >= 0 && var.stale_after_days <= 3650 && floor(var.stale_after_days) == var.stale_after_days
    error_message = "stale_after_days must be a whole number from 0 to 3650."
  }
}

variable "expiry_warn_days" {
  type        = number
  default     = 0
  description = "Days before expiry when items count as expiring soon."

  validation {
    condition     = var.expiry_warn_days >= 0 && var.expiry_warn_days <= 365 && floor(var.expiry_warn_days) == var.expiry_warn_days
    error_message = "expiry_warn_days must be a whole number from 0 to 365."
  }
}

variable "audit_workspace_id" {
  type        = string
  default     = ""
  description = "Log Analytics workspace ID for KeyringAudit_CL."
}

variable "audit_workspace_resource_group_id" {
  type        = string
  default     = ""
  description = "Resource group ID for the audit data collection rule. Leave empty for the one audit_workspace_id is in."
}

variable "audit_workspace_location" {
  type        = string
  default     = ""
  description = "Azure region of audit_workspace_id. Leave empty to read it from the workspace; set it if whoever deploys can't read the workspace."
}

variable "create_audit_table" {
  type        = bool
  default     = true
  description = "Make the KeyringAudit_CL table in the audit workspace. False when another Keyring's stack, or the Bicep templates, made it there already."
}

variable "audit_retention_in_days" {
  type        = number
  default     = 365
  description = "Days KeyringAudit_CL retains rows."

  validation {
    condition     = var.audit_retention_in_days >= 30 && var.audit_retention_in_days <= 730 && floor(var.audit_retention_in_days) == var.audit_retention_in_days
    error_message = "audit_retention_in_days must be a whole number from 30 to 730."
  }
}

variable "audit_total_retention_in_days" {
  type        = number
  default     = null
  description = "Days that KeyringAudit_CL keeps rows in all: past audit_retention_in_days they are in the archive. Up to 730, or a whole number of years as Azure counts them: 1095, 1460, 1826, 2191, 2556, 2922, 3288, 3653, 4018, 4383. Leave empty for no archive. Lowering it deletes the rows past it."

  validation {
    condition     = var.audit_total_retention_in_days == null ? true : var.audit_total_retention_in_days >= var.audit_retention_in_days && floor(var.audit_total_retention_in_days) == var.audit_total_retention_in_days && (var.audit_total_retention_in_days <= 730 || contains([1095, 1460, 1826, 2191, 2556, 2922, 3288, 3653, 4018, 4383], var.audit_total_retention_in_days))
    error_message = "audit_total_retention_in_days must be at least audit_retention_in_days, and up to 730 or one of 1095, 1460, 1826, 2191, 2556, 2922, 3288, 3653, 4018, 4383."
  }
}

variable "audit_minimise" {
  type        = bool
  default     = false
  description = "Omit personal identifiers, names and free text from both stdout and KeyringAudit_CL audit records (disables per-vault Keyring activity)."
}

variable "audit_required" {
  type        = bool
  default     = false
  description = "Refuse to show, copy or share a secret or download a private key while the audit sink is degraded."
}

variable "notify_domain" {
  type        = string
  default     = ""
  description = "AzureManaged, a custom domain, or empty to disable ACS email."
}

variable "notify_data_location" {
  type        = string
  default     = "Australia"
  description = "ACS data residency location."
}

variable "notify_domain_verified" {
  type        = bool
  default     = true
  description = "Only for your own domain in notify_domain: false for the first apply. Azure refuses to link a domain before its DNS records are verified, and that apply makes the domain. Verify it, then apply again with true."
}

variable "notify_types" {
  type        = string
  default     = ""
  description = "Comma-separated: access-requests, watched-reads, destructive, role-use, shares, health."
}

variable "notify_admins" {
  type        = string
  default     = ""
  description = "Comma-separated admin email addresses."
}

variable "notify_allowed_domains" {
  type        = string
  default     = ""
  description = "Comma-separated allowed recipient domains."
}

variable "notify_rate_per_hour" {
  type        = number
  default     = 0
  description = "Emails an hour to one recipient for one type (KEYRING_NOTIFY_RATE_PER_HOUR). 0 leaves it unset (20)."

  validation {
    condition     = var.notify_rate_per_hour >= 0 && var.notify_rate_per_hour <= 1000 && floor(var.notify_rate_per_hour) == var.notify_rate_per_hour
    error_message = "notify_rate_per_hour must be a whole number from 0 to 1000."
  }
}

variable "notify_burst_threshold" {
  type        = number
  default     = 0
  description = "With health in notify_types: more than this many refused or denied requests from one person or address in 15 minutes count as a burst (KEYRING_NOTIFY_BURST_THRESHOLD). 0 leaves it unset (20)."

  validation {
    condition     = var.notify_burst_threshold >= 0 && var.notify_burst_threshold <= 1000 && floor(var.notify_burst_threshold) == var.notify_burst_threshold
    error_message = "notify_burst_threshold must be a whole number from 0 to 1000."
  }
}

variable "notify_audit_recipients" {
  type        = bool
  default     = false
  description = "Put recipients' addresses on the notify.* audit events (KEYRING_NOTIFY_AUDIT_RECIPIENTS)."
}

variable "notify_owner_on_read" {
  type        = bool
  default     = false
  description = "With watched-reads on: also email the item's owner (KEYRING_NOTIFY_OWNER_ON_READ)."
}

variable "client_secret_expires" {
  type        = string
  default     = ""
  description = "With a client secret: its expiry date, YYYY-MM-DD, so Keyring can email the admins before it (KEYRING_CLIENT_SECRET_EXPIRES)."
}

variable "eventgrid_subscriptions" {
  type        = string
  default     = ""
  description = "Has no effect here, as this stack refuses expiry in notify_types: infra/alerts sends that email. For a Keyring that you host yourself, it is KEYRING_EVENTGRID_SUBSCRIPTIONS: the subscription IDs, separated by commas, whose Key Vaults may send expiry events."
}

variable "eventgrid_audience" {
  type        = string
  default     = ""
  description = "Has no effect here, as this stack refuses expiry in notify_types: infra/alerts sends that email. For a Keyring that you host yourself, it is KEYRING_EVENTGRID_AUDIENCE: the aud that Event Grid's token must carry."
}

variable "tags" {
  type        = map(string)
  default     = {}
  description = "Tags applied to all resources."
}
