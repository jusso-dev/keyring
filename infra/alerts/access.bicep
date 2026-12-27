// Optional access alerts for one Key Vault, with no Keyring involvement.
//
// Log search alert rules (Azure Monitor scheduled query rules) on the Log
// Analytics workspace the vault sends its AuditEvent logs to. Up to three
// rules, each optional:
//
// - a read of a watched secret (SecretGet, or CertificateGet of the same name),
//   or a backup of it
// - any purge (SecretPurge, CertificatePurge, KeyPurge)
// - more than N refusals (HTTP 403) from one caller in 15 minutes
//
// Each sends to an Azure Monitor action group (email and, optionally, a
// webhook). The alert carries who, what, the item, the caller's IP and the
// time window (as dimensions in the common alert schema). Key Vault's log never holds a value, so neither does the alert.
// Keyring stores nothing and runs nothing for this.
//
// Each rule runs its query as its own system-assigned identity, which needs
// Log Analytics Reader on the workspace (see docs/alerts.md). The column and
// operation names match src/azure/audit.rs; tests/integration/alert_queries.rs checks.
//
// Off by default: deploy it per vault only if you want it. Remove it by
// deleting the resources it made (see docs/alerts.md).
//
// Validation only in CI. Nothing here is deployed by this repo.

targetScope = 'resourceGroup'

@description('Name of the vault to watch, as it appears in its audit logs.')
@minLength(3)
@maxLength(24)
param vaultName string

@description('ARM resource ID of the Log Analytics workspace the vault sends AuditEvent logs to.')
param workspaceId string

@description('Which table the vault\'s diagnostic setting writes to: AzureDiagnostics (the default, "Azure diagnostics" in the portal) or AZKVAuditLogs ("Resource specific"). Keyring\'s audit page reads the same setting.')
@allowed([
  'AzureDiagnostics'
  'AZKVAuditLogs'
])
param table string = 'AzureDiagnostics'

@description('Names of secrets (or certificates) whose reads raise an alert. Leave empty for no read alert.')
param watchedSecretNames array = []

@description('Raise an alert on any purge of a secret, certificate or key.')
param alertOnPurge bool = true

@description('Raise an alert when one caller is refused (HTTP 403) more than this many times in 15 minutes. 0 turns it off.')
@minValue(0)
param refusedThreshold int = 10

@description('How often the read and purge rules run. Each run takes what reached the workspace since the last.')
@allowed([
  'PT5M'
  'PT10M'
  'PT15M'
  'PT30M'
  'PT1H'
])
param evaluationFrequency string = 'PT5M'

@description('Email addresses to notify.')
param emails array = []

@description('Optional HTTPS webhook (for example a Teams or Slack workflow) to notify. Leave empty for none. Treated as a secret because webhook URLs often hold a token.')
@secure()
param webhookUrl string = ''

@description('Region for the alert rules. Usually the workspace\'s region.')
param location string = resourceGroup().location

param tags object = {}

// Values go into the KQL only as JSON inside dynamic(), so a name can't end
// the literal or add query text.
var vaultNameList = [
  vaultName
]
var vaultLiteral = 'tostring(dynamic(${string(vaultNameList)})[0])'
var namesLiteral = 'dynamic(${string(watchedSecretNames)})'

// Both tables projected to the audit view's columns: TimeGenerated, Who,
// OperationName, Item, ResultSignature, CallerIpAddress, plus Status (the
// HTTP status code) for refusals. AzureDiagnostics only has a column once
// data with it has arrived, so every optional column goes through
// column_ifexists, as in src/azure/audit.rs. In a workspace whose table has
// its 500 columns already, the rest of the caller is in AdditionalFields.
//
// Key Vault's log usually takes 3 to 10 minutes to reach the workspace, and
// sometimes longer. A rule that looked at the last 5 minutes by event time
// would miss most of it. So each looks back 2 hours and takes the rows that
// arrived (ingestion_time) in its own last few minutes: once each, however
// late. ARRIVED is a timespan literal, since a log alert's ago() takes no
// variable.
var lookBack = 'PT2H'
var diagnosticsSource = '''
AzureDiagnostics
| where ingestion_time() > ago(ARRIVED)
| where ResourceProvider == 'MICROSOFT.KEYVAULT' and Category == 'AuditEvent'
| where Resource =~ vaultName
| extend Item = extract(@'(?i)^/(?:deleted)?(?:secrets|keys|certificates)/([^/]+)', 1, tostring(parse_url(tostring(column_ifexists('requestUri_s', ''))).Path))
| extend More = parse_json(tostring(column_ifexists('AdditionalFields', '')))
| extend Who = coalesce(
    tostring(column_ifexists('identity_claim_http_schemas_xmlsoap_org_ws_2005_05_identity_claims_upn_s', '')),
    tostring(More['identity_claim_http_schemas_xmlsoap_org_ws_2005_05_identity_claims_upn']),
    tostring(column_ifexists('identity_claim_upn_s', '')),
    tostring(More['identity_claim_upn']),
    tostring(column_ifexists('identity_claim_appid_g', '')),
    tostring(More['identity_claim_appid']),
    tostring(column_ifexists('identity_claim_http_schemas_microsoft_com_identity_claims_objectidentifier_g', '')),
    tostring(More['identity_claim_http_schemas_microsoft_com_identity_claims_objectidentifier']),
    tostring(column_ifexists('identity_claim_oid_g', '')),
    tostring(More['identity_claim_oid']))
| extend Client = tostring(column_ifexists('CallerIPAddress', ''))
| extend Status = toint(column_ifexists('httpStatusCode_d', real(null)))
'''

var resourceSpecificSource = '''
AZKVAuditLogs
| where ingestion_time() > ago(ARRIVED)
| where _ResourceId endswith strcat('/vaults/', tolower(vaultName))
| extend Item = extract(@'(?i)^/(?:deleted)?(?:secrets|keys|certificates)/([^/]+)', 1, tostring(parse_url(column_ifexists('RequestUri', '')).Path))
| extend Claims = column_ifexists('Identity', dynamic(null)).claim
| extend Who = coalesce(
    tostring(Claims['http://schemas.xmlsoap.org/ws/2005/05/identity/claims/upn']),
    tostring(Claims.upn),
    tostring(Claims.appid),
    tostring(Claims['http://schemas.microsoft.com/identity/claims/objectidentifier']),
    tostring(Claims.oid))
| extend Client = tostring(column_ifexists('CallerIpAddress', ''))
| extend Status = toint(column_ifexists('HttpStatusCode', int(null)))
'''

var tableSource = table == 'AzureDiagnostics' ? diagnosticsSource : resourceSpecificSource
var vaultLet = 'let vaultName = ${vaultLiteral};\n'
var columns = '| project TimeGenerated, Who, OperationName, Item, ResultSignature = tostring(column_ifexists(\'ResultSignature\', \'\')), CallerIpAddress = Client, Status\n'

// PT5M as the literal 5m, PT1H as 1h.
var sinceLastRunSpan = toLower(replace(evaluationFrequency, 'PT', ''))
var sinceLastRun = '${vaultLet}${replace(tableSource, 'ARRIVED', sinceLastRunSpan)}${columns}'
var lastQuarterHour = '${vaultLet}${replace(tableSource, 'ARRIVED', '15m')}${columns}'

// An Azure SDK's first request carries no token: the 401 it gets says where to
// sign in, and the read follows. It isn't one itself, and names nobody.
// A backup can be restored to another vault of the same subscription, and read
// there.
var readsQuery = '''
| where OperationName in ('SecretGet', 'CertificateGet', 'SecretBackup', 'CertificateBackup')
| where Item in~ (watched)
| where isnotempty(Who) or Status != 401
| summarize Count = count() by Who, OperationName, Item, ResultSignature, CallerIpAddress
'''

var purgeQuery = '''
| where OperationName in ('SecretPurge', 'CertificatePurge', 'KeyPurge')
| where isnotempty(Who) or Status != 401
| summarize Count = count() by Who, OperationName, Item, ResultSignature, CallerIpAddress
'''

// Keyring's pages list a vault's secrets, certificates and keys for whoever
// opens them, so somebody with no role there is refused those three on each
// page. That is looking, and not trying names.
var refusedQuery = '''
| where Status == 403
| where OperationName !in ('SecretList', 'CertificateList', 'KeyList')
| extend Caller = iff(isempty(Who), CallerIpAddress, Who)
| summarize Refused = count(), Operations = strcat_array(make_set(OperationName, 10), ', '), Addresses = strcat_array(make_set(CallerIpAddress, 10), ', ') by Caller
'''

var eventDimensions = [
  for d in ['Who', 'OperationName', 'Item', 'ResultSignature', 'CallerIpAddress']: {
    name: d
    operator: 'Include'
    values: ['*']
  }
]

var refusalDimensions = [
  for d in ['Caller', 'Operations', 'Addresses']: {
    name: d
    operator: 'Include'
    values: ['*']
  }
]

var rules = filter(
  [
    {
      enabled: !empty(watchedSecretNames)
      key: 'reads'
      displayName: 'Watched secret read in ${vaultName}'
      description: 'A watched secret or certificate in ${vaultName} was read (SecretGet or CertificateGet) or backed up, or somebody was refused it: ResultSignature says which.'
      severity: 2
      query: 'let watched = ${namesLiteral};\n${sinceLastRun}${readsQuery}'
      measure: 'Count'
      threshold: 0
      frequency: evaluationFrequency
      dimensions: eventDimensions
    }
    {
      enabled: alertOnPurge
      key: 'purges'
      displayName: 'Purge in ${vaultName}'
      description: 'A secret, certificate or key in ${vaultName} was purged (permanently deleted), or a purge was refused: ResultSignature says which.'
      severity: 1
      query: '${sinceLastRun}${purgeQuery}'
      measure: 'Count'
      threshold: 0
      frequency: evaluationFrequency
      dimensions: eventDimensions
    }
    {
      enabled: refusedThreshold > 0
      key: 'refusals'
      displayName: 'Repeated refusals in ${vaultName}'
      description: 'One caller was refused (HTTP 403) by ${vaultName} more than ${refusedThreshold} times in about 15 minutes.'
      severity: 2
      query: '${lastQuarterHour}${refusedQuery}'
      measure: 'Refused'
      threshold: refusedThreshold
      frequency: 'PT5M'
      dimensions: refusalDimensions
    }
  ],
  r => r.enabled
)

// An action group with nobody in it is accepted, and every alert is silent.
var someoneToTell = empty(emails) && empty(webhookUrl) ? fail('Give emails or webhookUrl: without either, nobody hears of an alert.') : true

resource actions 'Microsoft.Insights/actionGroups@2023-01-01' = {
  name: '${vaultName}-access'
  location: 'global'
  tags: tags
  properties: {
    groupShortName: 'kvaccess'
    enabled: someoneToTell
    emailReceivers: [
      for (email, i) in emails: {
        name: 'email-${i}'
        emailAddress: email
        useCommonAlertSchema: true
      }
    ]
    webhookReceivers: empty(webhookUrl)
      ? []
      : [
          {
            name: 'webhook'
            serviceUri: webhookUrl
            useCommonAlertSchema: true
          }
        ]
  }
}

resource alerts 'Microsoft.Insights/scheduledQueryRules@2023-12-01' = [
  for rule in rules: {
    name: '${vaultName}-access-${rule.key}'
    location: location
    tags: tags
    kind: 'LogAlert'
    identity: {
      type: 'SystemAssigned'
    }
    properties: {
      displayName: rule.displayName
      description: rule.description
      severity: rule.severity
      enabled: true
      scopes: [
        workspaceId
      ]
      evaluationFrequency: rule.frequency
      windowSize: lookBack
      // Every match notifies. A log alert has no "resolved" state worth sending.
      autoMitigate: false
      criteria: {
        allOf: [
          {
            query: rule.query
            timeAggregation: 'Total'
            metricMeasureColumn: rule.measure
            operator: 'GreaterThan'
            threshold: rule.threshold
            dimensions: rule.dimensions
            failingPeriods: {
              numberOfEvaluationPeriods: 1
              minFailingPeriodsToAlert: 1
            }
          }
        ]
      }
      actions: {
        actionGroups: [
          actions.id
        ]
      }
    }
  }
]

output actionGroupId string = actions.id
@description('Rule names and the principal IDs of their identities. Each needs Log Analytics Reader on the workspace.')
output rules array = [
  for (rule, i) in rules: {
    name: alerts[i].name
    principalId: alerts[i].identity.principalId
  }
]
