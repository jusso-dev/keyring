# Microsoft Sentinel

Optional content for Keyring's own audit table, `KeyringAudit_CL`: an ASIM parser, analytic rules, hunting queries and a workbook, all in `infra/sentinel`. You deploy it yourself, into the workspace that holds the table. Keyring runs nothing for it, and every rule is created turned off.

Three things are easy to mix up:

- **Keyring's own audit events**: one per thing a person does through Keyring, including what Keyring refused (`src/audit/mod.rs`).
- **`KeyringAudit_CL`**: the same events, sent by the audit sink to a Log Analytics table. This page is about this table. See [deploy.md](deploy.md#audit-sink) to turn it on.
- **Key Vault's audit log** (`AzureDiagnostics` or `AZKVAuditLogs`): every call Key Vault receives, from Keyring or anything else. Two rules compare with it.

![Keyring SOC logging, correlation and Sentinel telemetry pipeline.](diagrams/drawio/export/07-soc-logging-telemetry.png)

## SOC onboarding checklist

Before enabling Sentinel rules in production, confirm these six baseline settings so the SOC receives high-value, low-noise events:

1. **Structured logs & sink on**: set `KEYRING_LOG_FORMAT=json` and configure `KEYRING_AUDIT_INGESTION_ENDPOINT`, `KEYRING_AUDIT_DCR_ID` and `KEYRING_AUDIT_STREAM` (`infra/modules/audit-sink.bicep`).
2. **Fail-closed sensitive actions**: set `KEYRING_AUDIT_REQUIRED=true` so reveals, copies, shares, revokes, private key downloads, reveal-limit loosening and permanent deletes pause while the startup audit probe is unconfirmed or failing, or if an established audit sink degrades for more than 60 seconds (staying closed after any rejection until an HTTP 204 confirms delivery).
3. **True client IPs**: set `KEYRING_TRUSTED_PROXY_HOPS` to match your reverse proxy / Front Door / Application Gateway hop count so `reveal-new-ip` and `app-attack` see real browser IPs.
4. **Reason & ticket enrichment**: set `KEYRING_REQUIRE_REASON=reveal` (or `all`) and `KEYRING_REASON_TICKET_PATTERN` so audit rows carry change/incident context. `reveal` asks for one on reveals, copies, shares and private key downloads; `all` on every change too, such as a purge, a delete or a bulk change.
5. **Diagnostic settings on every vault**: verify all production Key Vaults send `AuditEvent` to Log Analytics (`AZKVAuditLogs` preferred) using the audit log column of Keyring's vault list: **On** means Log Analytics. **On, not in Log Analytics** means the log goes somewhere the rules and Keyring's audit pages can't read, though **Vault health** passes it.
6. **Health probe monitoring**: probe `/healthz/audit` and `/healthz/notify` from inside your network (both return HTTP 503 when degraded; Azure Monitor's availability tests come from the internet and can't reach them) and enable `health` in `KEYRING_NOTIFY_TYPES`.

## What is in the table

One row per event. The columns are `COLUMNS` in `src/audit/sink.rs`, listed with what each holds in [deploy.md](deploy.md#audit-event-fields):

| Column | Holds |
| --- | --- |
| `TimeGenerated` | When, UTC |
| `EventId` | A random ID for the event |
| `EventSequence` | Monotonic per-process sequence number |
| `CorrelationId` | Request correlation ID linking related events |
| `ActorKind` | Whether the event was triggered by a `user`, `service` or `anonymous` caller |
| `AuditTarget` | Structured target summary (for example `vault/item` or startup `settings.applied` summary) |
| `SchemaVersion` | `1` |
| `Action` | What was done: `secret.reveal`, `secret.import`, `certificate.download_private_key`, `secret.purge`, `session.sign_in` and the rest in deploy.md |
| `Outcome` | `success`, `denied` (Azure, Entra or PIM said no), `refused` (Keyring's own check said no) or `failed` |
| `ReasonCode` | Azure's error code, or Keyring's reason, such as `csrf`, `cross_site`, `typed_name_mismatch`, `purge_disabled`, `audit_unavailable` |
| `ActorObjectId`, `ActorTenantId`, `ActorUpn` | The person, from the verified ID token |
| `SessionRef` | A keyed hash of the session, so one session's events join up |
| `ClientIp`, `UserAgent` | The browser |
| `Vault`, `ItemKind`, `ItemName`, `ItemVersion` | What was acted on |
| `KvRequestId` | The `x-ms-client-request-id` Keyring sent on its last Key Vault call for the request |
| `Reason`, `Ticket` | Free text a person typed: the reason and ticket when `KEYRING_REQUIRE_REASON` is set, the PIM justification and ticket on `role.activate`, and the request reason/ticket on `access.request`; empty otherwise |
| `Role`, `RoleScope`, `RoleDuration` | The role turned on, turned off, asked for or shared with |
| `Notify*`, `RevealLimit*`, `Share*` | An email Keyring sent or couldn't, a change to an item's reveal limit, a share: see deploy.md for each |
| `WriterIdentityClientId`, `KeyringInstance`, `KeyringVersion` | The writer |

No row holds a secret value, a token or Azure's error message.

## What is in `infra/sentinel`

| File | What it is |
| --- | --- |
| `main.bicep` | Deploys the parsers, hunting queries, workbook and rules. Every rule is off until its `enable...` parameter is `true` |
| `main.example.bicepparam` | Example parameters. Copy to `main.bicepparam` next to it and fill in |
| `parsers/vimAuditEventKeyring.kql` | The ASIM Audit Event filtering parser |
| `parsers/ASimAuditEventKeyring.kql` | The parameter-less parser: every row of the filtering one |
| `rules/*.kql` | One query per analytic rule. `main.bicep` puts the parameters in front as `let` lines |
| `hunting/*.kql` | Hunting queries, saved in the workspace under "Hunting Queries" |
| `workbook.json` | The workbook |

A test (`tests/integration/sentinel.rs`) fails if any of these reads a column that isn't in `COLUMNS`, compares `Action`, `Outcome` or `ReasonCode` with a value Keyring never writes, turns a rule on by default, or has a rule without a sample-row case.

## Roles

To deploy: **Microsoft Sentinel Contributor**, **Log Analytics Contributor** and, for the workbook, **Workbook Contributor**, all on the workspace's resource group: the deployment itself is made there, and a role on the workspace alone isn't enough. Microsoft Sentinel must already be turned on for the workspace.

To read: **Microsoft Sentinel Reader** or **Log Analytics Reader** on the workspace. The rules run as Sentinel, not as Keyring or any person.

Keyring's managed identity gets nothing here. It can only write rows through the one data collection rule, and can't read the table.

## Deploy

### One-click deploy (Azure portal)

Deploy [infra/sentinel/azuredeploy.json](../infra/sentinel/azuredeploy.json) (compiled directly from `infra/sentinel/main.bicep`) into the resource group that holds your existing Log Analytics workspace:

[![Deploy to Azure](https://aka.ms/deploytoazurebutton)](https://portal.azure.com/#create/Microsoft.Template/uri/https%3A%2F%2Fraw.githubusercontent.com%2Fjusso-dev%2Fkeyring%2Fmain%2Finfra%2Fsentinel%2Fazuredeploy.json)

Supply `workspaceName` and `location` (defaulting to the resource group's region). Every analytic rule defaults to disabled until you switch its `enable...` parameter to `true` or enable it in Sentinel's **Analytics** blade.

### Azure CLI (Bicep)

```sh
cp infra/sentinel/main.example.bicepparam infra/sentinel/main.bicepparam
# Edit: workspaceName, keyVaultTable, keyringOutboundIps, keyringConfigVaults,
# and the enable... switches you want.
az deployment group create -g <workspace resource group> \
  -f infra/sentinel/main.bicep -p infra/sentinel/main.bicepparam
```

With only `workspaceName` set, it adds the parsers, the hunting queries and the workbook, and six rules, all turned off. With `keyringOutboundIps` set too, as in the example file, there are eight: two compare Keyring's events with Key Vault's log, and need to know which calls are Keyring's. Nothing raises an alert or an incident until you turn a rule on, either with its parameter or in Sentinel's **Analytics** blade.

To remove it, delete the rules (named by a GUID; their display names start with "Keyring:"), the saved searches `vimAuditEventKeyring`, `ASimAuditEventKeyring` and `keyring-*`, and the "Keyring audit" workbook.

## Content Hub solution

A Microsoft Sentinel Content Hub V3 solution package lives under [Solutions/Keyring/](../Solutions/Keyring/README.md), following the [Azure/Azure-Sentinel Solutions](https://github.com/Azure/Azure-Sentinel/tree/master/Solutions) directory layout:

- `Solutions/Keyring/Data/Solution_Keyring.json` and `Solutions/Keyring/SolutionMetadata.json`: solution manifest and publisher metadata
- `Solutions/Keyring/Analytic Rules/*.yaml`: all eight scheduled analytic rules in Azure-Sentinel YAML format (with GUIDs, `requiredDataConnectors`, `queryFrequency`, `queryPeriod`, MITRE tactics/techniques and `entityMappings`)
- `Solutions/Keyring/Hunting Queries/*.yaml`: all six hunting queries in Azure-Sentinel YAML format
- `Solutions/Keyring/Parsers/*.yaml`: ASIM Audit Event parser definitions (`vimAuditEventKeyring` and `ASimAuditEventKeyring`)
- `Solutions/Keyring/Workbooks/KeyringAudit.json`: the Keyring audit workbook
- `Solutions/Keyring/Package/mainTemplate.json` and `Solutions/Keyring/Package/createUiDefinition.json`: Content Hub V3 ARM package (`contentPackages` and `contentTemplates`) and portal UI definition

Deploy the Content Hub V3 package into an existing workspace with:

```sh
az deployment group create -g <workspace resource group> \
  --template-file Solutions/Keyring/Package/mainTemplate.json \
  --parameters workspace=<workspace name> workspace-location=<workspace region>
```

This adds the parsers and the workbook, and *templates* of the rules and hunting queries: no rule runs yet. Create each rule you want from **Analytics > Rule templates**. For the two that compare with Key Vault's log, first fill in `keyringIps` and `configVaults` in the query.

No Logic App playbooks are included; Keyring uses Azure Monitor action groups and Event Grid for expiry and access notifications (`infra/alerts/`).

## Defender XDR

All Keyring detections query `KeyringAudit_CL` and Key Vault's Log Analytics diagnostic tables (`AzureDiagnostics` or `AZKVAuditLogs`). None of the detections run on native Microsoft Defender XDR Advanced Hunting tables (`DeviceEvents`, `EmailEvents`, `IdentityLogonEvents`, `CloudAppEvents` or `EntraIdSignInEvents`), so no separate `defender-xdr/` custom detection rules are shipped. Workspaces onboarded to the unified Microsoft Defender portal can run the Sentinel rules and hunting queries directly.

## The ASIM parser

`vimAuditEventKeyring` maps `KeyringAudit_CL` to the [Audit Event schema](https://learn.microsoft.com/azure/sentinel/normalization-schema-audit), version 1.0.0, so Keyring's events work with Sentinel's ASIM content and entity pages. It takes the schema's filtering parameters (`starttime`, `endtime`, `srcipaddr_has_any_prefix`, `eventtype_in`, `eventresult`, `actorusername_has_any`, `operation_has_any`, `object_has_any`, `newvalue_has_any`, `disabled`, `pack`).

| ASIM field | From |
| --- | --- |
| `EventType` | `Read` for `secret.reveal`, `secret.copy.read`, `certificate.download_private_key` and `export.csv`; `Create` for create, upload, import and rotate; `Delete` for delete, purge and cancel; `Set` for set, update, enable and disable, rollback, bulk update, set across environments, the write of a copy (`secret.copy.write`), `settings.vault.set` and `settings.applied`; `Enable` for `role.activate` and `share.grant`; `Disable` for `role.deactivate` and `share.revoke`; `Other` for the rest (recover, `request.refused`, `access.request`, `audit.sink_probe`, `notify.*`) |
| `EventSubType` | `Recover` for the recover actions |
| `EventResult` | `Success` for `success`, `Partial` for a role or share that PIM holds until somebody approves it (the approval writes no event here), otherwise `Failure` |
| `EventResultDetails` | "Denied by Azure", "Refused by Keyring", "Failed", "Waiting for approval", or "Unknown" when Azure gave no clear answer and the change may have been made |
| `EventOriginalResultDetails` | `ReasonCode` |
| `EventSeverity` | `Medium` for a `csrf` or `cross_site` refusal, `Informational` for a success, otherwise `Low` |
| `Operation`, `EventOriginalType` | `Action` |
| `Object` | `vault/item`, or the vault, or `Keyring` for an event with neither |
| `ObjectType` | `Cloud Resource` when there is a vault, otherwise `Other` |
| `OriginalObjectType` | `ItemKind`, or `vault` |
| `ActorUserId`, `ActorUserAadId` | `ActorObjectId`, with `ActorUserIdType` `AADID` |
| `ActorScopeId` | `ActorTenantId` |
| `ActorUsername` (and `User`) | `ActorUpn`, with `ActorUsernameType` `UPN` |
| `ActorSessionId` | `SessionRef` |
| `SrcIpAddr` (and `IpAddr`, `Src`) | `ClientIp` |
| `HttpUserAgent` | `UserAgent` |
| `TargetAppName` (and `Application`) | `Keyring`, with `TargetAppType` `Service` |
| `EventProduct`, `EventVendor`, `Dvc` | `Keyring` |
| `EventProductVersion` | `KeyringVersion` |
| `EventOriginalUid`, `EventUid` | `EventId`, and Log Analytics' `_ItemId` |
| `AdditionalFields` | `ReasonCode`, `ItemVersion`, `KvRequestId`, `Reason`, `Ticket`, `Role`, `RoleScope`, `RoleDuration`, the `Notify*`, `RevealLimit*` and `Share*` columns, `WriterIdentityClientId`, `KeyringInstance` |

The parser reads the columns added after the first release (`Role*`, `Notify*`, `RevealLimit*` and `Share*`) with `column_ifexists`, so it keeps working on a `KeyringAudit_CL` table made before those columns were added. Run the audit sink template again to add them.

`session.*` events (sign-in, emergency break-glass sign-in `session.emergency_sign_in`, failed sign-in, sign-out, expiry, sign-in redirect) are left out of `vimAuditEventKeyring`: they belong to ASIM's Authentication schema, which has no Keyring parser yet. Query `KeyringAudit_CL | where Action == "session.emergency_sign_in"` directly for break-glass sign-in detections. `NewValue` is always empty, because Keyring never logs a value.

`Keyring` isn't one of ASIM's registered vendor and product names, so the ASIM data tester may note it. That is expected.

To have `imAuditEvent` include Keyring, add this line to your workspace's custom unifying parser `Im_AuditEventCustom` ([Microsoft's guide](https://learn.microsoft.com/azure/sentinel/normalization-manage-parsers)):

```kusto
vimAuditEventKeyring(starttime=starttime, endtime=endtime, srcipaddr_has_any_prefix=srcipaddr_has_any_prefix, actorusername_has_any=actorusername_has_any, operation_has_any=operation_has_any, eventtype_in=eventtype_in, eventresult=eventresult, object_has_any=object_has_any, newvalue_has_any=newvalue_has_any, disabled=false, pack=pack)
```

Check it with Microsoft's testers: `vimAuditEventKeyring | getschema | invoke ASimSchemaTester('AuditEvent')` and `vimAuditEventKeyring | take 1000 | invoke ASimDataTester('AuditEvent')`.

## Analytic rules

Each is a Sentinel Scheduled rule, created with `enabled` set to its parameter (default `false`). Each maps the person to an Account entity (Entra object ID and sign-in name) and the address to an IP entity. The two Key Vault rules map the vault as an Azure resource and the address Key Vault saw; the unmatched rule has the person's object ID only, and the audit gap rule no person. Thresholds and windows are parameters. `severity` sets all of them (default `Medium`).

| Rule | File | Turned on by | Parameters |
| --- | --- | --- | --- |
| Many secret reveals by one person | `rules/many-reveals.kql` | `enableManyReveals` | `revealThreshold` (20), `revealWindowMinutes` (60). Counts `secret.reveal`, `secret.copy.read` and `certificate.download_private_key` |
| Secret revealed from a new address | `rules/reveal-new-ip.kql` | `enableRevealNewIp` | `newIpWindowHours` (1). Looks back 14 days. An address is known once the person has read a value from it, or used Keyring from it more than a day before, so signing in there and waiting an hour isn't enough (waiting a day is). Only for people seen more than a day before, so a first use doesn't alert. Somebody not seen in the last 14 days counts as new, so their first read doesn't either |
| One person denied in several vaults | `rules/denied-probing.kql` | `enableDeniedProbing` | `probingVaults` (3), `probingDenied` (5), `probingWindowMinutes` (60). Counts what Azure denied for want of a role or an access policy: not a vault's firewall, a disabled item or a sign-in policy. One press of **Set across environments** sets one name in up to 8 vaults at once, so denials of only that, within two minutes, don't count. The rule excludes `request.refused`, so denied page views alone cannot raise it. Denied operations such as reveals and changes still count. The refusal alert in [alerts.md](alerts.md#access-alerts) reads Key Vault's own log, one vault at a time, and leaves out refused lists, so it sees somebody who tries items by name, and neither sees one who only looks into many vaults |
| Sensitive action outside working hours | `rules/off-hours.kql` | `enableOffHours` | `offHoursActions` (the three purges and `certificate.download_private_key`), `offHoursTerms` (`bulk`), `utcOffsetMinutes` (600), `workStartHour` (8), `workEndHour` (18), `workDays` (Monday to Friday), `offHoursWindowMinutes` (15). One alert for each person, action and vault in a run, with the items named. What was refused, by Keyring or by Azure, or failed doesn't count, nor an item a bulk change had no need to change |
| Forged or cross-site requests | `rules/app-attack.kql` | `enableAppAttack` | `attackThreshold` (5), `attackWindowMinutes` (15). Counts `refused` with `csrf` or `cross_site` by address. A form on a page that was open since before the last sign-in, a step-up included, counts as `csrf` too, so a few such tabs behind one address can raise it |
| Secret shared with a guest, or many shares | `rules/shares.kql` | `enableShares` | `shareThreshold` (5), `shareWindowMinutes` (60). Counts `share.grant` by person, made, perhaps made (`outcome_unknown`, `cancelled`) or waiting for approval in PIM (`PendingApproval`): any share whose `SharePrincipalType` is `guest`, or more than the threshold in the window. A share to a group is recorded as `group`, so a guest in it isn't seen |
| No audit events while Key Vault saw Keyring | `rules/audit-gap.kql` | `enableAuditGap` | `auditGapHours` (6), and needs `keyringOutboundIps`. It needs a whole window with no Keyring event at all, so it can take nearly twice `auditGapHours` to notice. One event from any Keyring that writes to the table is enough to keep it quiet |
| SecretGet from Keyring with no audit event | `rules/unmatched-secret-get.kql` | `enableUnmatchedSecretGet` | Needs `keyringOutboundIps`. Leave off for now (below) |

**Bulk changes.** The working hours rule matches any action with `bulk` as a part of its name (split at `.` and `_`): today `secret.bulk_update`, `certificate.bulk_update` and `key.bulk_update` (#244), one event for the request and one for each item looked at, and any bulk action added later.

**Late rows.** Rows can reach the table some minutes after they happen. Every rule but the unmatched one (which looks at calls over an hour old) looks back `ingestionDelayMinutes` (default 10) further than its window, so a late row isn't missed. They go by when a row arrived (`ingestion_time()`), but for the one about a gap in the audit log, which goes by the time of the event and leaves that long for late ones. Measure the delay in your workspace with the checklist's "Sentinel: ingestion delay" row and set the parameter above it.

**Bursts.** The rules that count (many reveals, denied, forged requests, shares) run every 15 minutes, or every window if that is shorter, and look back that much further too. A burst is then never split between two runs that each see too little of it, though they may count up to 25 minutes more than the window, with the defaults. A burst that goes on raises an alert in each run: they join one incident for that person (for forged requests, that address) for five hours.

**Working hours** may run past midnight (`workStartHour` 22, `workEndHour` 6). They use a fixed offset from UTC, so they don't follow daylight saving. Set `utcOffsetMinutes` for the half of the year that matters more, or widen the hours.

**Keyring's addresses.** The last two rules compare with Key Vault's log, which sees Keyring's address, not the browser's. Keyring can't know that address, so give every one in `keyringOutboundIps`, each an address or a range:

- App Service without virtual network integration: the app's outbound IP addresses (`az webapp show --query outboundIpAddresses`).
- App Service with `vnetIntegrationSubnetId`, or Container Apps in your own network: the public address of the NAT gateway or firewall that the traffic leaves by. The app's own outbound addresses aren't used then.
- Vaults that Keyring reaches by private endpoint: the range of Keyring's own subnet, such as `10.20.0.0/27`.

With a wrong or missing address the rules say nothing, so check: look for one of Keyring's reads in Key Vault's log, and compare `CallerIPAddress`. With the list empty, those two rules aren't created at all. Name Keyring's own config vault in `keyringConfigVaults`: Azure reads the session secret from it when Keyring starts and on a refresh, from the same addresses and with no Keyring event, so without this a quiet night can look like a broken sink. Set `keyVaultTable` to the table your vaults' diagnostic settings write to.

**The unmatched SecretGet rule** joins Key Vault's `CorrelationId` to Keyring's `KvRequestId`. That Key Vault records Keyring's `x-ms-client-request-id` as `CorrelationId` hasn't been confirmed on a real vault yet (see the [checklist](real-vault-checklist.md), "Sentinel: kv_request_id is CorrelationId"). Until it has, the rule would alert on every read Keyring makes. Leave `enableUnmatchedSecretGet` off until that row passes. A rollback reads the old value and then writes it, so its event carries the write's request ID; the rule counts a read as matched if the same person has a reveal, rollback, copy or private key download on the same item within two minutes.

**Checking a rule.** Log Analytics can't run offline, so the rules are checked against sample rows in a workspace. `tests/fixtures/sentinel/sample-rows.kql` has the rows, and `tests/fixtures/sentinel/cases.json` the `let` lines and the expected count for each rule. Paste the sample rows, then a case's `lets`, then the rule's file, into **Logs** and run it. Nothing is written to the workspace.

## Hunting queries

Saved under "Hunting Queries", one for each fixed report on Keyring's audit page, so Key Vault's log and Keyring's can be read side by side:

| Query | File |
| --- | --- |
| Secret values read | `hunting/secret-values-read.kql` |
| Private keys downloaded | `hunting/private-keys-downloaded.kql` |
| Deletes, purges and recoveries | `hunting/deletes-purges-recoveries.kql` |
| Refused and denied, by person | `hunting/refused-and-denied.kql` |
| One person's activity | `hunting/person-activity.kql` |
| Key Vault's log beside Keyring's, for one vault | `hunting/side-by-side.kql` |

The first four take an optional `who` at the top, part of a sign-in name or a whole object ID. One person's activity needs it. The last needs `vaultName`, and relies on the `CorrelationId` match above.

## Workbook

The **Denied by Azure and refused by Keyring** panel and **Refused and denied, by person** query exclude `session.sign_in_required`. Opening a protected link without a session can be a normal sign-in. Refused form posts still count. For `request.refused`, the outcome distinguishes Azure's `denied` from Keyring's `refused`. [Anonymous event limits](deploy.md#audit-event-fields) apply before ingestion. Counts can understate a burst.

"Keyring audit", under the workspace's workbooks: reveals and private key downloads over time, top people by reveals, top vaults, what was denied and refused, sink health (events per hour by Keyring instance, and each instance's version, writer identity and last row), and one person's activity (type a sign-in name or object ID in **Person**).

The table can only show that rows stopped arriving. For the sink's live state, use `/healthz/audit` (see [deploy.md](deploy.md#audit-sink)).

## Example KQL

Who revealed what in the last day, through the parser:

```kusto
vimAuditEventKeyring(starttime = ago(1d), eventtype_in = dynamic(["Read"]))
| project TimeGenerated, ActorUsername, Object, EventResult, SrcIpAddr
```

Everything Keyring refused in the last week, by reason:

```kusto
KeyringAudit_CL
| where TimeGenerated > ago(7d) and Outcome == "refused"
| summarize count() by ReasonCode, Action
```

One Keyring event and Key Vault's own row for it (the `CorrelationId` match is still to be confirmed):

```kusto
KeyringAudit_CL
| where TimeGenerated > ago(1d) and Action == "secret.reveal"
| join kind=inner (AZKVAuditLogs | where TimeGenerated > ago(1d)) on $left.KvRequestId == $right.CorrelationId
| project TimeGenerated, ActorUpn, ItemName, ClientIp, CallerIpAddress, ResultSignature
```

## Keyring activity on the audit page

With `KEYRING_AUDIT_WORKSPACE_ID` set (the templates set it from `auditWorkspaceId`), each vault's audit page gains a **Keyring activity** view of this table's rows for that vault, read as the signed-in person with their own Log Analytics token. Each person needs Log Analytics Reader on the workspace. See [deploy.md](deploy.md#keyring-activity).

## Later

Showing the reason and ticket from #205 next to Key Vault's row in an item's "Who used it" needs the `kv_request_id` to `CorrelationId` join confirmed on a real vault first. It isn't done yet.
