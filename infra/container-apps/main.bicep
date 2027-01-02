// Keyring on Azure Container Apps.
//
// Creates: a Log Analytics workspace for the environment's logs, a Container
// Apps environment (optionally in your VNet), the Keyring app, and Keyring's
// own config vault and managed identity (modules/config-vault.bicep).
//
// The environment can have a public address (external) or only a private
// address in your VNet (internal). Either way the app itself accepts traffic
// from outside the environment, so people's browsers can reach it. An
// internal environment also needs private DNS for its default domain:
// set privateDnsVnetId to have this template create it.
// Secrets come from Key Vault references, read with the managed identity,
// which has no access to user vaults. See docs/deploy.md.
//
// Validation only in CI. Nothing here is deployed by this repo.

targetScope = 'resourceGroup'

@description('Azure region. Defaults to the resource group\'s.')
param location string = resourceGroup().location

@description('Short name used in resource names, for example keyring-prod.')
@minLength(3)
@maxLength(18)
param name string

@description('Container image, pinned by digest, for example myregistry.azurecr.io/keyring@sha256:...')
param image string

@description('Login server of a private Azure Container Registry, for example myregistry.azurecr.io. The app pulls with its managed identity, which needs AcrPull (see docs/deploy.md). Leave empty for a public image.')
param registryServer string = ''

@description('Deploy only the config vault and identity, not the app. Container Apps reads Key Vault secrets when it creates the app, so run once with this true, set the secrets, then run again with it false. See docs/deploy.md.')
param configOnly bool = false

@description('Directory (tenant) ID of the Entra app registration.')
param tenantId string = subscription().tenantId

@description('Application (client) ID of the Entra app registration.')
param clientId string

@description('Public URL people use, for example https://keyring.example.com. Must match the redirect URI in Entra.')
param appBaseUrl string

@description('Config vault name, 3 to 24 characters, globally unique.')
@minLength(3)
@maxLength(24)
param configVaultName string

@description('external: the environment gets a public address. internal: the environment only gets a private address in your VNet (needs infrastructureSubnetId), so Keyring is reachable from that VNet and networks peered with it, not the internet.')
@allowed([
  'external'
  'internal'
])
param ingress string = 'external'

@description('With external ingress: the trusted IP ranges (CIDR) that may reach Keyring, such as your office or VPN egress. Everything else is refused. Keyring is never open to the whole internet, so external ingress needs at least one. Each entry is one IPv4 CIDR, /16 or narrower, so no list can open Keyring to the internet.')
param allowedIpRanges array = []

@description('Subnet for the environment (at least /27, delegated to Microsoft.App/environments). Needed for internal ingress and to reach private vaults. Leave empty for a Microsoft-managed network.')
param infrastructureSubnetId string = ''

@description('Subnet for a private endpoint to the config vault. Leave empty to use its public endpoint.')
param configVaultPrivateEndpointSubnetId string = ''

@description('Private DNS zone ID for privatelink.vaultcore.azure.net, used with the config vault private endpoint.')
param vaultPrivateDnsZoneId string = ''

@description('With internal ingress: the VNet to link a private DNS zone to, so the environment\'s default domain resolves to its private address. Leave empty to manage that DNS yourself (see docs/deploy.md).')
param privateDnsVnetId string = ''

@description('Allow permanent deletes (purge) in Keyring.')
param allowPurge bool = false

@description('Full API scope Keyring asks for at sign-in. Leave empty for the default, api://<clientId>/access_as_user.')
param apiScope string = ''

@description('Log level. Leave empty for the default, info.')
@allowed([
  ''
  'error'
  'warn'
  'info'
  'debug'
  'trace'
])
param logLevel string = ''

@description('How log lines are written: text (the default) or json, one JSON object per line with Keyring\'s audit events marked "kind":"audit". Leave empty for text.')
@allowed([
  ''
  'text'
  'json'
])
param logFormat string = ''

@description('Agency-authorised protective marking. Empty leaves output unmarked.')
@allowed([
  ''
  'UNOFFICIAL'
  'OFFICIAL'
  'OFFICIAL: Sensitive'
  'PROTECTED'
])
param protectiveMarking string = ''

@description('Optional Entra ID object ID (GUID) of a break-glass emergency account. When set, sign-in by that account writes a session.emergency_sign_in audit event, shows a warning banner to signed-in users and emails KEYRING_NOTIFY_ADMINS when health notices are enabled. Empty leaves monitoring off.')
param emergencyAccountOid string = ''

@description('Minutes of inactivity before sign-out. Omit to keep 60 minutes on upgrade. Must not exceed sessionMaxMinutes.')
@minValue(1)
@maxValue(10080)
param sessionIdleMinutes int?

@description('Maximum session lifetime in minutes, even with activity. Omit to keep 720 minutes on upgrade.')
@minValue(1)
@maxValue(10080)
param sessionMaxMinutes int?

@description('Conditional Access authentication context ID (c1 to c99) that a sensitive action needs: showing, copying or sharing a secret, a private key download, a rollback, turning on a PIM role, loosening a reveal limit or a purge. Leave empty to not ask for one (see docs/deploy.md, "Step-up before sensitive actions").')
param stepUpAuthContext string = ''

@description('Minutes since the person last signed in for a sensitive action, as above, to go ahead. 0 turns this off (see docs/deploy.md, "Step-up before sensitive actions").')
@minValue(0)
@maxValue(720)
param stepUpMaxAge int = 0

@description('Ask for a reason before a secret is shown, copied or shared or a private key downloaded (reveal), or before every change too (all). The reason goes on Keyring\'s audit event. Not a hard control: the CLI needs no reason (see docs/deploy.md, "A reason before a value is shown").')
@allowed([
  ''
  'off'
  'reveal'
  'all'
])
param requireReason string = ''

@description('Regular expression a ticket reference must match as a whole, such as (INC|CHG)[0-9]{7}. Shape only. Needs requireReason. Leave empty to ask for a reason only.')
@maxLength(200)
param reasonTicketPattern string = ''

@description('Password policy for values typed into a Password or Login secret, such as min=14,upper,lower,digit,symbol,max-repeat=3,common. Leave empty for no policy. A Keyring control only: the CLI and portal aren\'t limited by it (see docs/deploy.md, "Password policy").')
@maxLength(200)
// Non-secret rule string (for example "min=14,upper"), not a password.
#disable-next-line secure-secrets-in-params
param passwordPolicy string = ''

@description('Refuse to create or edit a secret, certificate or key without an owner tag, and skip import rows without one. A Keyring control only: the CLI and portal aren\'t limited by it (see README.md, "Owners").')
param requireOwner bool = false

@description('Turn on Share on a secret\'s page: a time-limited Key Vault Secrets User assignment on that one secret, made as the person sharing (KEYRING_SHARING). Needs the two Microsoft Graph permissions in the README\'s app registration step 4.')
param sharing bool = false

@description('The longest a share may last, in days, 1 to 365 (KEYRING_SHARE_MAX_DAYS). 0 keeps Keyring\'s default of 30.')
@minValue(0)
@maxValue(365)
param shareMaxDays int = 0

@description('How many proxies in front of Keyring add to X-Forwarded-For, so audit events record the browser\'s address. 1 for this template\'s front end. 0 records the front end\'s own address. A wrong value lets a client choose the address recorded (see docs/deploy.md, "Client address").')
@minValue(0)
@maxValue(8)
param trustedProxyHops int = 1

@description('Days without a new value before secrets, certificates and keys show "Not changed in over a year" (or over N days). 0 for the default, 365.')
@minValue(0)
@maxValue(3650)
param staleAfterDays int = 0

@description('Days before expiry when secrets, certificates and keys count as expiring soon on vault health, Home and the executive report. 0 for the default, 30.')
@minValue(0)
@maxValue(365)
param expiryWarnDays int = 0

@description('Custom domains bound to the app, such as [{ name: \'keyring.example.com\', bindingType: \'SniEnabled\', certificateId: \'<resource ID of the certificate in the environment>\' }]. Bind the domain first (portal or az containerapp hostname bind), then list it here: a deployment replaces the whole ingress, so a domain left out of it is taken off.')
param customDomains array = []

@description('Replicas. Sessions live in memory, so more than 1 turns on sticky sessions, and needs writeLockAccount.')
@minValue(1)
@maxValue(10)
param replicas int = 1

@description('Existing storage account containing the private keyring-write-locks container. Required for multiple replicas; grant the app identity Storage Blob Data Contributor on that container.')
param writeLockAccount string = ''


@description('Spread the Container Apps environment across availability zones for enterprise high availability. Requires infrastructureSubnetId.')
param zoneRedundant bool = false

@description('Sign in to Entra with the app\'s managed identity instead of a client secret. Needs a federated credential on the app registration first (see docs/deploy.md). When true, no entra-client-secret is read from the config vault.')
param useFederatedCredential bool = false

@description('Only when moving an existing app to useFederatedCredential: keep the entra-client-secret entry defined (the container no longer reads it), because Container Apps refuses to remove a secret an active revision still uses. Deploy once with this true, then again with it false once the old revision is inactive. See docs/deploy.md.')
param keepClientSecretEntry bool = false

@description('Resource ID of a Log Analytics workspace for Keyring\'s audit sink. When set, a KeyringAudit_CL table, a data collection rule and Monitoring Metrics Publisher on that rule for Keyring\'s managed identity are made in the workspace\'s resource group (any subscription), and Keyring sends its audit events there as that identity. The audit page also gains a Keyring activity view, read from the table as each person. Leave empty for no sink. See docs/deploy.md, "Audit sink".')
param auditWorkspaceId string = ''

@description('Days the KeyringAudit_CL table keeps rows.')
@minValue(30)
@maxValue(730)
param auditRetentionInDays int = 365

@description('Days that KeyringAudit_CL keeps rows in all: past auditRetentionInDays they are in the archive, which costs less and is searched with a search job. Up to 730, or a whole number of years as Azure counts them: 1095, 1460, 1826, 2191, 2556, 2922, 3288, 3653, 4018 or 4383. Lowering it deletes the rows past it.')
@minValue(30)
@maxValue(4383)
param auditTotalRetentionInDays int = auditRetentionInDays

@description('Refuse reveals, private key downloads, copies, shares, revokes, reveal-limit loosening and permanent deletes while the audit sink is degraded. Needs auditWorkspaceId.')
param auditRequired bool = false

@description('Omit personal identifiers, names and free text from both stdout and KeyringAudit_CL audit records (disables per-vault Keyring activity). Needs auditWorkspaceId.')
param auditMinimise bool = false

@description('Email for Keyring\'s notifications through Azure Communication Services: AzureManaged for an Azure-managed domain, or your own domain name (such as mail.example.com, whose SPF, DKIM and DMARC records you add yourself). Leave empty for no email. Makes the ACS resources in this resource group and gives Keyring\'s managed identity a two-action custom role on the one Communication Services resource. See docs/deploy.md, "Email".')
param notifyDomain string = ''

@description('Where ACS keeps its data at rest, such as Australia, Europe or United States.')
param notifyDataLocation string = 'Australia'

@description('Only for your own domain in notifyDomain: false for the first deployment. Azure refuses to link a domain before its DNS records are verified, and the domain is made by that deployment. Verify it, then deploy again with true. See docs/deploy.md, "Email".')
param notifyDomainVerified bool = true

@description('Which notices to send, separated by commas: access-requests, watched-reads, destructive, role-use, shares, health. Empty sends none. Expiry notices go through infra/alerts instead.')
param notifyTypes string = ''

@description('Addresses, separated by commas, for health and fallback notices.')
param notifyAdmins string = ''

@description('Domains, separated by commas, that every recipient must be in. Empty allows any.')
param notifyAllowedDomains string = ''

@description('Emails an hour to one recipient for one type (KEYRING_NOTIFY_RATE_PER_HOUR). 0 leaves it unset (20).')
@minValue(0)
@maxValue(1000)
param notifyRatePerHour int = 0

@description('With health in notifyTypes: more than this many refused or denied requests from one person or address in 15 minutes count as a burst (KEYRING_NOTIFY_BURST_THRESHOLD). 0 leaves it unset (20).')
@minValue(0)
@maxValue(1000)
param notifyBurstThreshold int = 0

@description('Put recipients\' addresses on the notify.* audit events (KEYRING_NOTIFY_AUDIT_RECIPIENTS). Addresses are personal data.')
param notifyAuditRecipients bool = false

@description('With watched-reads in notifyTypes: also email the item\'s owner (KEYRING_NOTIFY_OWNER_ON_READ).')
param notifyOwnerOnRead bool = false

@description('With a client secret: its expiry date, YYYY-MM-DD, so Keyring can email the admins before it (KEYRING_CLIENT_SECRET_EXPIRES). Update it each time you rotate.')
#disable-next-line secure-secrets-in-params // a date, not a secret
param clientSecretExpires string = ''

@description('Has no effect here, as this template refuses expiry in notifyTypes: infra/alerts sends that email. For a Keyring that you host yourself, it is KEYRING_EVENTGRID_SUBSCRIPTIONS: the subscription IDs, separated by commas, whose Key Vaults may send expiry events.')
param eventGridSubscriptions string = subscription().subscriptionId

@description('Has no effect here, as this template refuses expiry in notifyTypes: infra/alerts sends that email. For a Keyring that you host yourself, it is KEYRING_EVENTGRID_AUDIENCE: the aud that Event Grid\'s token must carry.')
param eventGridAudience string = ''

param tags object = {}

var privateVaultOk = empty(configVaultPrivateEndpointSubnetId) || (!empty(infrastructureSubnetId) && !empty(vaultPrivateDnsZoneId))
var privateVaultCheck = privateVaultOk ? 'ok' : fail('configVaultPrivateEndpointSubnetId needs infrastructureSubnetId and vaultPrivateDnsZoneId too, or the app can\'t reach its own secrets.')
var sessionCheck = (sessionIdleMinutes ?? 1) <= (sessionMaxMinutes ?? 720) ? 'ok' : fail('sessionIdleMinutes must not exceed sessionMaxMinutes.')
// An internal environment only has an address inside a VNet, so it needs one.
var internalCheck = ingress == 'external' || !empty(infrastructureSubnetId) ? 'ok' : fail('Internal ingress needs infrastructureSubnetId.')
// Keyring is never open to the whole internet: internal, or trusted ranges only.
var ingressCheck = (ingress == 'internal' || !empty(allowedIpRanges)) && length(filter(allowedIpRanges, r => !contains(r, '/') || contains(r, ',') || contains(r, ':') || parseCidr(r).cidr < 16)) == 0 ? 'ok' : fail('Keyring must not be reachable from the whole internet. Use ingress = \'internal\', or set allowedIpRanges to the trusted ranges (each one IPv4 CIDR, /16 or narrower, no commas).')
var expiryCheck = !contains(map(split(toLower(notifyTypes), ','), t => trim(t)), 'expiry') ? 'ok' : fail('expiry in notifyTypes needs Event Grid to reach Keyring from the internet, which this template never allows. Send expiry email with infra/alerts and notifyVia = \'actionGroup\' instead (docs/alerts.md).')
// The DNS zone only makes sense for an internal environment.
var dnsCheck = empty(privateDnsVnetId) || ingress == 'internal' ? 'ok' : fail('privateDnsVnetId is only used with internal ingress.')
// Azure Container Apps requires a VNet subnet for zone redundancy.
var zoneCheck = !zoneRedundant || !empty(infrastructureSubnetId) ? 'ok' : fail('zoneRedundant requires infrastructureSubnetId.')

var identityName = '${name}-id'
var identityId = resourceId('Microsoft.ManagedIdentity/userAssignedIdentities', identityName)

// How Keyring proves itself to Entra: the client secret, or (with
// useFederatedCredential) the app's managed identity. Keyring's one managed
// identity is also what the audit sink and email are sent with, so it is
// named whenever any of them needs it.
var useAuditSink = !empty(auditWorkspaceId)
var auditCheck = useAuditSink || (!auditRequired && !auditMinimise) ? 'ok' : fail('auditRequired needs auditWorkspaceId. So does auditMinimise.')
var archiveCheck = auditTotalRetentionInDays >= auditRetentionInDays && (auditTotalRetentionInDays <= 730 || contains([1095, 1460, 1826, 2191, 2556, 2922, 3288, 3653, 4018, 4383], auditTotalRetentionInDays)) ? 'ok' : fail('auditTotalRetentionInDays must be at least auditRetentionInDays, and up to 730 or one of 1095, 1460, 1826, 2191, 2556, 2922, 3288, 3653, 4018, 4383.')
var reasonCheck = empty(reasonTicketPattern) || contains(['reveal', 'all'], requireReason) ? 'ok' : fail('reasonTicketPattern needs requireReason to be reveal or all.')
var secretExpiryCheck = empty(clientSecretExpires) || !useFederatedCredential ? 'ok' : fail('clientSecretExpires is only for a client secret. With useFederatedCredential there is none to expire.')
var credentialEnv = concat(
  !empty(writeLockAccount)
    ? [{ name: 'KEYRING_WRITE_LOCK_ACCOUNT', value: writeLockAccount }]
    : (replicas > 1 ? fail('Multiple replicas require writeLockAccount.') : []),
  useFederatedCredential || useAuditSink || !empty(notifyDomain) || !empty(writeLockAccount)
    ? [{ name: 'KEYRING_MANAGED_IDENTITY_CLIENT_ID', value: config.outputs.identityClientId }]
    : [],
  useFederatedCredential ? [] : [{ name: 'ENTRA_CLIENT_SECRET', secretRef: 'entra-client-secret' }],
  empty(clientSecretExpires) || secretExpiryCheck != 'ok' ? [] : [{ name: 'KEYRING_CLIENT_SECRET_EXPIRES', value: clientSecretExpires }]
)

// The deployment name depends on the checks, so a failed check stops the
// deployment before anything is created.
module config '../modules/config-vault.bicep' = {
  name: '${name}-config${sessionCheck == 'ok' && privateVaultCheck == 'ok' && internalCheck == 'ok' && dnsCheck == 'ok' && zoneCheck == 'ok' && ingressCheck == 'ok' && expiryCheck == 'ok' ? '' : '-invalid'}'
  params: {
    location: location
    vaultName: configVaultName
    identityName: identityName
    disablePublicAccess: !empty(configVaultPrivateEndpointSubnetId)
    privateEndpointSubnetId: configVaultPrivateEndpointSubnetId
    privateDnsZoneId: vaultPrivateDnsZoneId
    // Who read the session and client secrets.
    diagnosticsWorkspaceId: auditWorkspaceId
    tags: tags
  }
}

// The audit sink, in the workspace's own resource group and subscription,
// which may be an existing Sentinel workspace elsewhere.
// Without one, a real place all the same: a scope is worked out even for what
// isn't deployed.
var auditWorkspaceParts = split(useAuditSink ? auditWorkspaceId : '${resourceGroup().id}/providers/Microsoft.OperationalInsights/workspaces/none', '/')
resource auditWorkspace 'Microsoft.OperationalInsights/workspaces@2023-09-01' existing = if (useAuditSink) {
  scope: resourceGroup(auditWorkspaceParts[2], auditWorkspaceParts[4])
  name: auditWorkspaceParts[8]
}

module audit '../modules/audit-sink.bicep' = if (useAuditSink) {
  name: '${name}-audit-sink${auditCheck == 'ok' ? '' : '-invalid'}'
  scope: resourceGroup(auditWorkspaceParts[2], auditWorkspaceParts[4])
  params: {
    workspaceName: auditWorkspaceParts[8]
    location: auditWorkspace!.location
    ruleName: '${name}-audit'
    identityPrincipalId: config.outputs.identityPrincipalId
    retentionInDays: auditRetentionInDays
    totalRetentionInDays: auditTotalRetentionInDays
    tags: tags
  }
}

// Where the sink writes, from the module, whether reads need it, and where
// the audit page reads Keyring's own events.
var auditSettings = useAuditSink
  ? [
      { name: 'KEYRING_AUDIT_INGESTION_ENDPOINT', value: audit!.outputs.ingestionEndpoint }
      { name: 'KEYRING_AUDIT_DCR_ID', value: audit!.outputs.ruleImmutableId }
      { name: 'KEYRING_AUDIT_STREAM', value: audit!.outputs.streamName }
      { name: 'KEYRING_AUDIT_REQUIRED', value: string(auditRequired) }
      { name: 'KEYRING_AUDIT_MINIMISE', value: string(auditMinimise) }
      // Where the audit page's Keyring activity view reads the table, as
      // the signed-in person. The identity can't read it.
      { name: 'KEYRING_AUDIT_WORKSPACE_ID', value: auditWorkspaceId }
    ]
  : []

// Email, in Keyring's own resource group, sent as Keyring's managed
// identity. Never an access key or connection string.
var useNotify = !empty(notifyDomain)
var notifyCheck = useNotify || (empty(notifyTypes) && empty(notifyAdmins) && empty(notifyAllowedDomains) && notifyRatePerHour == 0 && notifyBurstThreshold == 0 && !notifyAuditRecipients && !notifyOwnerOnRead) ? 'ok' : fail('The other notify settings need notifyDomain.')
module notify '../modules/notify.bicep' = if (useNotify) {
  name: '${name}-notify${notifyCheck == 'ok' ? '' : '-invalid'}'
  params: {
    name: name
    notifyDomain: notifyDomain
    dataLocation: notifyDataLocation
    domainVerified: notifyDomainVerified
    identityPrincipalId: config.outputs.identityPrincipalId
    tags: tags
  }
}

var notifySettings = useNotify
  ? concat(
      [
        { name: 'KEYRING_NOTIFY_ACS_ENDPOINT', value: notify!.outputs.endpoint }
        { name: 'KEYRING_NOTIFY_SENDER', value: notify!.outputs.senderAddress }
      ],
      empty(notifyTypes) ? [] : [{ name: 'KEYRING_NOTIFY_TYPES', value: notifyTypes }],
      empty(notifyAdmins) ? [] : [{ name: 'KEYRING_NOTIFY_ADMINS', value: notifyAdmins }],
      empty(notifyAllowedDomains) ? [] : [{ name: 'KEYRING_NOTIFY_ALLOWED_DOMAINS', value: notifyAllowedDomains }],
      notifyRatePerHour == 0 ? [] : [{ name: 'KEYRING_NOTIFY_RATE_PER_HOUR', value: string(notifyRatePerHour) }],
      notifyBurstThreshold == 0 ? [] : [{ name: 'KEYRING_NOTIFY_BURST_THRESHOLD', value: string(notifyBurstThreshold) }],
      notifyAuditRecipients ? [{ name: 'KEYRING_NOTIFY_AUDIT_RECIPIENTS', value: 'true' }] : [],
      notifyOwnerOnRead ? [{ name: 'KEYRING_NOTIFY_OWNER_ON_READ', value: 'true' }] : [],
      // Keyring refuses the list without expiry in the types.
      empty(eventGridSubscriptions) || !contains(map(split(toLower(notifyTypes), ','), t => trim(t)), 'expiry')
        ? []
        : [{ name: 'KEYRING_EVENTGRID_SUBSCRIPTIONS', value: eventGridSubscriptions }],
      empty(eventGridAudience) || !contains(map(split(toLower(notifyTypes), ','), t => trim(t)), 'expiry')
        ? []
        : [{ name: 'KEYRING_EVENTGRID_AUDIENCE', value: eventGridAudience }]
    )
  : []

resource logs 'Microsoft.OperationalInsights/workspaces@2023-09-01' = if (!configOnly) {
  name: '${name}-logs'
  location: location
  tags: tags
  properties: {
    sku: {
      name: 'PerGB2018'
    }
    retentionInDays: 30
  }
}

resource env 'Microsoft.App/managedEnvironments@2024-03-01' = if (!configOnly) {
  name: '${name}-env'
  location: location
  tags: tags
  properties: {
    zoneRedundant: zoneRedundant
    appLogsConfiguration: {
      destination: 'log-analytics'
      logAnalyticsConfiguration: {
        customerId: logs!.properties.customerId
        sharedKey: logs!.listKeys().primarySharedKey
      }
    }
    vnetConfiguration: empty(infrastructureSubnetId)
      ? null
      : {
          infrastructureSubnetId: infrastructureSubnetId
          internal: ingress == 'internal'
        }
    workloadProfiles: [
      {
        name: 'Consumption'
        workloadProfileType: 'Consumption'
      }
    ]
  }
}

resource app 'Microsoft.App/containerApps@2024-03-01' = if (!configOnly) {
  name: name
  location: location
  tags: tags
  identity: {
    type: 'UserAssigned'
    userAssignedIdentities: {
      '${identityId}': {}
    }
  }
  properties: {
    environmentId: env!.id
    workloadProfileName: 'Consumption'
    configuration: {
      activeRevisionsMode: 'Single'
      registries: empty(registryServer)
        ? []
        : [
            {
              server: registryServer
              identity: identityId
            }
          ]
      ingress: {
        // Accept traffic from outside the environment. Whether that means
        // the internet or only the VNet is the environment's internal flag.
        // false here would limit the app to other apps in the environment.
        external: true
        targetPort: 3000
        transport: 'http'
        allowInsecure: false
        // Only the trusted ranges get in; with only Allow rules, Container
        // Apps refuses every other address.
        ipSecurityRestrictions: [for (range, i) in allowedIpRanges: {
          name: 'trusted-${i}'
          ipAddressRange: range
          action: 'Allow'
        }]
        customDomains: empty(customDomains) ? null : customDomains
        stickySessions: {
          affinity: replicas > 1 ? 'sticky' : 'none'
        }
      }
      // Key Vault references, resolved with the identity.
      secrets: concat(
        useFederatedCredential && !keepClientSecretEntry
          ? []
          : [
              {
                name: 'entra-client-secret'
                keyVaultUrl: '${config.outputs.vaultUri}secrets/entra-client-secret'
                identity: identityId
              }
            ],
        [
          {
            name: 'session-secret'
            keyVaultUrl: '${config.outputs.vaultUri}secrets/session-secret'
            identity: identityId
          }
        ]
      )
    }
    template: {
      containers: [
        {
          name: 'keyring'
          image: image
          resources: {
            cpu: json('0.25')
            memory: '0.5Gi'
          }
          // Every setting is listed here, so one added by hand in the
          // portal is removed by the next deployment. Optional ones are left
          // out when empty.
          env: concat(
            [
              { name: 'ENTRA_TENANT_ID', value: tenantId }
              { name: 'ENTRA_CLIENT_ID', value: clientId }
              { name: 'APP_BASE_URL', value: appBaseUrl }
            ],
            credentialEnv,
            [
              { name: 'SESSION_SECRET', secretRef: 'session-secret' }
              { name: 'KEYRING_ALLOW_PURGE', value: string(allowPurge) }
            ],
            empty(apiScope) ? [] : [{ name: 'ENTRA_API_SCOPE', value: apiScope }],
            empty(logLevel) ? [] : [{ name: 'KEYRING_LOG_LEVEL', value: logLevel }],
            staleAfterDays == 0 ? [] : [{ name: 'KEYRING_STALE_AFTER_DAYS', value: string(staleAfterDays) }],
            expiryWarnDays == 0 ? [] : [{ name: 'KEYRING_EXPIRY_WARN_DAYS', value: string(expiryWarnDays) }],
            empty(logFormat) ? [] : [{ name: 'KEYRING_LOG_FORMAT', value: logFormat }],
            [{ name: 'KEYRING_TRUSTED_PROXY_HOPS', value: string(trustedProxyHops) }],
            empty(protectiveMarking) ? [] : [{ name: 'KEYRING_PROTECTIVE_MARKING', value: protectiveMarking }],
            empty(emergencyAccountOid) ? [] : [{ name: 'KEYRING_EMERGENCY_ACCOUNT_OID', value: emergencyAccountOid }],
            sessionIdleMinutes == null ? [] : [{ name: 'KEYRING_SESSION_IDLE_MINUTES', value: string(sessionIdleMinutes) }],
            sessionMaxMinutes == null ? [] : [{ name: 'KEYRING_SESSION_MAX_MINUTES', value: string(sessionMaxMinutes) }],
            empty(stepUpAuthContext) ? [] : [{ name: 'KEYRING_STEP_UP_AUTH_CONTEXT', value: stepUpAuthContext }],
            stepUpMaxAge == 0 ? [] : [{ name: 'KEYRING_STEP_UP_MAX_AGE', value: string(stepUpMaxAge) }],
            empty(requireReason) ? [] : [{ name: 'KEYRING_REQUIRE_REASON', value: requireReason }],
            empty(reasonTicketPattern) ? [] : [{ name: 'KEYRING_REASON_TICKET_PATTERN', value: reasonTicketPattern }],
            empty(passwordPolicy) ? [] : [{ name: 'KEYRING_PASSWORD_POLICY', value: passwordPolicy }],
            requireOwner ? [{ name: 'KEYRING_REQUIRE_OWNER', value: 'true' }] : [],
            sharing ? [{ name: 'KEYRING_SHARING', value: 'true' }] : [],
            shareMaxDays == 0 ? [] : [{ name: 'KEYRING_SHARE_MAX_DAYS', value: string(shareMaxDays) }],
            auditSettings,
            notifySettings
          )
          probes: [
            {
              type: 'Liveness'
              httpGet: {
                path: '/healthz'
                port: 3000
              }
              periodSeconds: 30
            }
            {
              type: 'Readiness'
              httpGet: {
                path: '/healthz'
                port: 3000
              }
              periodSeconds: 10
            }
          ]
        }
      ]
      // Keyring needs up to 55 seconds to stop: 20 for requests in flight,
      // then 10 each to read owners for email, send email and send audit
      // events, plus 5 for a final protected-drop alarm. The default 30 could
      // cut the audit flush off.
      terminationGracePeriodSeconds: 60
      scale: {
        minReplicas: replicas
        maxReplicas: replicas
      }
    }
  }
}

// An internal environment's default domain only resolves with a private
// DNS zone for it, holding a wildcard record for the environment's address.
module dns '../modules/container-apps-dns.bicep' = if (!configOnly && !empty(privateDnsVnetId) && dnsCheck == 'ok') {
  name: '${name}-env-dns'
  params: {
    zoneName: env!.properties.defaultDomain
    staticIp: env!.properties.staticIp
    vnetId: privateDnsVnetId
    tags: tags
  }
}

output appName string = configOnly ? '' : app.name
output fqdn string = configOnly ? '' : app!.properties.configuration.ingress.fqdn
@description('The environment\'s default domain. With internal ingress, a private DNS zone of this name needs a wildcard A record for staticIp.')
output defaultDomain string = configOnly ? '' : env!.properties.defaultDomain
@description('The environment\'s address: private with internal ingress, public with external.')
output staticIp string = configOnly ? '' : env!.properties.staticIp
output checks string = '${privateVaultCheck} ${internalCheck} ${ingressCheck} ${expiryCheck} ${dnsCheck} ${zoneCheck} ${auditCheck} ${archiveCheck} ${reasonCheck} ${notifyCheck}'
output configVaultName string = config.outputs.vaultName
output identityPrincipalId string = config.outputs.identityPrincipalId
@description('The audit data collection rule\'s immutable ID, when the audit sink is on.')
output auditRuleId string = useAuditSink ? audit!.outputs.ruleImmutableId : ''
@description('The Communication Services resource\'s endpoint, when email is on.')
output notifyEndpoint string = useNotify ? notify!.outputs.endpoint : ''
