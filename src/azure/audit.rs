//! Key Vault audit events from Log Analytics, read as the signed-in user.
//!
//! 1. Read the vault's diagnostic settings (ARM) to find Log Analytics
//!    workspaces it sends `AuditEvent` logs to.
//! 2. Query the workspace with the Log Analytics query API.
//!
//! User input never goes into the query as raw text. Every value is first
//! checked against a strict pattern, then written as a KQL string literal
//! by [`kql_string`], and only referenced through `let` bindings at the
//! top of the query.

use serde::Deserialize;
use serde_json::Value;

use crate::auth::session::Session;
use crate::azure::{AzureClient, AzureError, Resource};

pub const DIAGNOSTICS_API: &str = "2021-05-01-preview";
/// Most rows one query returns.
pub const MAX_ROWS: u32 = 500;

/// A workspace a vault sends audit logs to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Workspace {
    /// ARM resource ID of the workspace.
    pub resource_id: String,
    /// Whether the setting uses the resource-specific table
    /// (`AZKVAuditLogs`) rather than `AzureDiagnostics`.
    pub resource_specific: bool,
}

#[derive(Deserialize)]
struct SettingsList {
    value: Vec<Setting>,
}

#[derive(Deserialize)]
struct Setting {
    #[serde(default)]
    properties: SettingProps,
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct SettingProps {
    #[serde(default)]
    workspace_id: Option<String>,
    #[serde(default)]
    log_analytics_destination_type: Option<String>,
    #[serde(default)]
    storage_account_id: Option<String>,
    #[serde(default)]
    event_hub_authorization_rule_id: Option<String>,
    #[serde(default)]
    marketplace_partner_id: Option<String>,
    #[serde(default)]
    logs: Vec<LogSetting>,
}

impl SettingProps {
    /// True when the setting has `AuditEvent` (or the `audit` or `allLogs`
    /// group) turned on.
    fn sends_audit(&self) -> bool {
        self.logs.iter().any(|l| {
            l.enabled
                && (l.category.as_deref() == Some("AuditEvent")
                    || matches!(l.category_group.as_deref(), Some("audit") | Some("allLogs")))
        })
    }

    /// True when the setting names somewhere to send logs.
    fn has_destination(&self) -> bool {
        [
            &self.workspace_id,
            &self.storage_account_id,
            &self.event_hub_authorization_rule_id,
            &self.marketplace_partner_id,
        ]
        .iter()
        .any(|d| d.as_deref().is_some_and(|d| !d.trim().is_empty()))
    }
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct LogSetting {
    #[serde(default)]
    category: Option<String>,
    #[serde(default)]
    category_group: Option<String>,
    #[serde(default)]
    enabled: bool,
}

/// Pick the workspaces that receive `AuditEvent` logs.
fn workspaces_from(settings: SettingsList) -> Vec<Workspace> {
    let mut out: Vec<Workspace> = Vec::new();
    for s in settings.value {
        let p = s.properties;
        // Azure's own examples have a blank one beside another destination.
        if let (true, Some(ws)) = (p.sends_audit(), p.workspace_id)
            && !ws.trim().is_empty()
            && !out.iter().any(|w| w.resource_id.eq_ignore_ascii_case(&ws))
        {
            out.push(Workspace {
                resource_id: ws,
                resource_specific: p
                    .log_analytics_destination_type
                    .as_deref()
                    .is_some_and(|t| t.eq_ignore_ascii_case("Dedicated")),
            });
        }
    }
    out
}

/// An ARM resource ID Keyring will put into a URL path: starts with
/// `/subscriptions/`, and only letters, digits and `/ - _ . ( )`. A resource
/// group's may be of any alphabet. Rules out
/// anything that could change the host or add a query (`@`, `?`, `#`,
/// `:`, `\`) or climb the path (`..`).
pub fn is_safe_resource_id(id: &str) -> bool {
    id.len() <= 1024
        && id.to_ascii_lowercase().starts_with("/subscriptions/")
        && !id.contains("..")
        && id.chars().all(is_id_char)
}

/// A character of an ARM resource ID, resource group names included.
/// <https://learn.microsoft.com/azure/azure-resource-manager/management/resource-name-rules>
pub(crate) fn is_id_char(c: char) -> bool {
    c.is_alphanumeric() || matches!(c, '/' | '-' | '_' | '.' | '(' | ')')
}

/// Where a vault's audit logs go.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuditSinks {
    /// Diagnostic settings that send audit logs anywhere: a workspace, a
    /// storage account, an event hub or a partner.
    pub any: usize,
    /// Log Analytics workspaces among them, which the audit view reads.
    pub workspaces: usize,
}

fn audit_sinks_from(settings: SettingsList) -> AuditSinks {
    let any = settings
        .value
        .iter()
        .filter(|s| s.properties.sends_audit() && s.properties.has_destination())
        .count();
    AuditSinks {
        any,
        workspaces: workspaces_from(settings).len(),
    }
}

/// A vault's diagnostic settings, read through ARM. Needs Reader.
async fn settings(
    azure: &AzureClient,
    session: &Session,
    management_url: &str,
    vault_id: &str,
) -> Result<SettingsList, AzureError> {
    if !is_safe_resource_id(vault_id) {
        return Err(AzureError::Unreadable);
    }
    let url = format!(
        "{management_url}{vault_id}/providers/Microsoft.Insights/diagnosticSettings?api-version={DIAGNOSTICS_API}"
    );
    azure.get_json(session, Resource::Management, &url).await
}

/// Workspaces for a vault. `vault_id` is the vault's ARM resource ID.
pub async fn workspaces(
    azure: &AzureClient,
    session: &Session,
    management_url: &str,
    vault_id: &str,
) -> Result<Vec<Workspace>, AzureError> {
    Ok(workspaces_from(
        settings(azure, session, management_url, vault_id).await?,
    ))
}

/// Where a vault sends its audit logs. `any == 0` means it keeps none.
pub async fn audit_sinks(
    azure: &AzureClient,
    session: &Session,
    management_url: &str,
    vault_id: &str,
) -> Result<AuditSinks, AzureError> {
    Ok(audit_sinks_from(
        settings(azure, session, management_url, vault_id).await?,
    ))
}

/// Time ranges offered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Range {
    Hour,
    Day,
    Week,
    Month,
}

impl Range {
    pub const ALL: [Range; 4] = [Range::Hour, Range::Day, Range::Week, Range::Month];

    pub fn parse(s: &str) -> Self {
        match s {
            "1h" => Self::Hour,
            "7d" => Self::Week,
            // 30 until the end of 2026, and in links from then.
            "31d" | "30d" => Self::Month,
            _ => Self::Day,
        }
    }
    pub fn slug(self) -> &'static str {
        match self {
            Self::Hour => "1h",
            Self::Day => "24h",
            Self::Week => "7d",
            Self::Month => "31d",
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            Self::Hour => "Last hour",
            Self::Day => "Last 24 hours",
            Self::Week => "Last 7 days",
            Self::Month => "Last 31 days",
        }
    }
    /// KQL timespan. A fixed constant, never user text.
    pub(crate) fn kql(self) -> &'static str {
        self.slug()
    }
    /// Whole days, for how far back a log should go. An hour counts as one.
    pub(crate) fn days(self) -> u32 {
        match self {
            Self::Hour | Self::Day => 1,
            Self::Week => 7,
            // As long as any month, so that up to its last day is all of it.
            Self::Month => 31,
        }
    }
    pub(crate) fn seconds(self) -> i64 {
        match self {
            Self::Hour => 3_600,
            _ => i64::from(self.days()) * 86_400,
        }
    }
    /// ISO 8601 duration for the API's `timespan` parameter.
    pub fn iso(self) -> &'static str {
        match self {
            Self::Hour => "PT1H",
            Self::Day => "P1D",
            Self::Week => "P7D",
            Self::Month => "P31D",
        }
    }
}

/// The time that a query is about: as long as [`Range`], up to now or to `end`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Period {
    pub range: Range,
    /// Unix seconds. What is from then or later is left out.
    pub end: Option<i64>,
    /// The same, for the older part of it that the events shown so far don't
    /// reach. It moves the start of the time no further back.
    pub before: Option<i64>,
}

impl From<Range> for Period {
    fn from(range: Range) -> Self {
        Self {
            range,
            end: None,
            before: None,
        }
    }
}

impl Period {
    /// Where it starts, in KQL. Fixed text and a time that Keyring wrote.
    pub(crate) fn start_kql(self) -> String {
        match self.end {
            None => format!("ago({})", self.range.kql()),
            Some(t) => format!(
                "datetime({}) - {}",
                crate::dates::rfc3339(t),
                self.range.kql()
            ),
        }
    }

    /// The API's `timespan`: a duration up to now, or two times.
    pub fn iso(self) -> String {
        match self.end {
            None => self.range.iso().to_owned(),
            Some(t) => {
                let start = t - self.range.seconds();
                format!(
                    "{}/{}",
                    crate::dates::rfc3339(start),
                    crate::dates::rfc3339(t)
                )
            }
        }
    }

    /// What is from then or later is left out.
    pub(crate) fn last(self) -> Option<i64> {
        self.end.into_iter().chain(self.before).min()
    }

    pub(crate) fn end_or(self, now: i64) -> i64 {
        self.end.unwrap_or(now)
    }
}

/// Filters, already checked. Build with [`AuditQuery::new`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditQuery {
    pub vault: String,
    pub period: Period,
    /// Item name (secret, certificate or key), exact match.
    pub item: Option<String>,
    /// `secrets` or `keys`, for only that kind of item. A certificate is all
    /// three: its private key is a secret and a key of the same name.
    collection: Option<&'static str>,
    /// Key Vault operation name, from [`OPERATIONS`] only.
    pub operation: Option<String>,
    /// Who: part of a UPN, app ID or object ID. See [`WHO_MATCHES_KQL`].
    pub person: Option<String>,
    /// Only what is older than this (Unix seconds).
    before: Option<i64>,
}

#[derive(Debug, PartialEq, Eq)]
pub struct BadFilter(pub &'static str);

/// What a sign-in name, an email address or an ID is made of. Entra takes
/// `' . - _ ! # ^ ~` in a sign-in name besides letters and digits, and a
/// guest's has `#EXT#` in it.
pub(crate) fn is_person(s: &str) -> bool {
    (1..=256).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"@.-_'!#^~+".contains(&b))
}

/// What a person filter that isn't one is told.
pub(crate) const PERSON_HELP: &str =
    "Search for a person by part of their sign-in name, email or ID, with no spaces.";

impl AuditQuery {
    pub fn new(
        vault: &str,
        period: impl Into<Period>,
        item: &str,
        operation: &str,
        person: &str,
    ) -> Result<Self, BadFilter> {
        if !crate::azure::vaults::is_valid_vault_name(vault) {
            return Err(BadFilter("vault"));
        }
        let item = item.trim();
        if !item.is_empty() && !crate::routes::vault_ctx::is_valid_object_name(item) {
            return Err(BadFilter("item"));
        }
        let operation = operation.trim();
        if !operation.is_empty() && !OPERATIONS.iter().any(|(op, _)| *op == operation) {
            return Err(BadFilter("operation"));
        }
        let person = person.trim();
        if !person.is_empty() && !is_person(person) {
            return Err(BadFilter("person"));
        }
        Ok(Self {
            vault: vault.to_owned(),
            period: period.into(),
            item: (!item.is_empty()).then(|| item.to_owned()),
            collection: None,
            operation: (!operation.is_empty()).then(|| operation.to_owned()),
            person: (!person.is_empty()).then(|| person.to_owned()),
            before: None,
        })
    }

    /// Only the item of this kind (`secret` or `key`), when an item is asked
    /// for: another kind may have one of the same name.
    pub fn of_kind(mut self, kind: &str) -> Self {
        self.collection = match kind {
            _ if self.item.is_none() => None,
            "secret" => Some("secrets"),
            "key" => Some("keys"),
            _ => None,
        };
        self
    }

    /// The one kind of item asked about, if it is one: `secrets` or `keys`.
    pub fn kind(&self) -> Option<String> {
        self.collection.map(str::to_owned)
    }

    /// The KQL. Values only appear as escaped string literals in `let`
    /// lines; the rest of the query is fixed text.
    pub fn kql(&self, resource_specific: bool) -> String {
        let lit = |v: &Option<String>| kql_string(v.as_deref().unwrap_or(""));
        let mut q = String::new();
        q.push_str(&format!("let vaultName = {};\n", kql_string(&self.vault)));
        q.push_str(&format!("let itemName = {};\n", lit(&self.item)));
        let collection = kql_string(self.collection.unwrap_or(""));
        q.push_str(&format!("let itemKind = {collection};\n"));
        q.push_str(&format!("let op = {};\n", lit(&self.operation)));
        q.push_str(&format!("let who = {};\n", lit(&self.person)));
        q.push_str(&kv_vault_events_kql(
            resource_specific,
            &self.period.start_kql(),
            self.before.into_iter().chain(self.period.last()).min(),
        ));
        q.push_str("let events = vaultEvents\n");
        q.push_str(kv_event_fields_kql(resource_specific));
        q.push_str("| where isempty(itemKind) or Collection == itemKind\n");
        q.push_str(&format!("| where isempty(who) or {WHO_MATCHES_KQL}\n"));
        q.push_str("| project TimeGenerated, Who, OperationName, Item, ResultSignature = tostring(column_ifexists('ResultSignature', '')), CallerIpAddress = Client, Status, ResultType = tostring(column_ifexists('ResultType', ''))\n");
        q.push_str("| where isempty(itemName) or Item =~ itemName\n");
        q.push_str("| where isempty(op) or OperationName == op\n");
        q.push_str(&format!(
            "| order by TimeGenerated desc\n| take {MAX_ROWS};\nunion events, {VAULT_SUMMARY_KQL}"
        ));
        q
    }
}

/// The person filter, for a `who` that isn't empty: part of what `Who` shows
/// (a person's UPN, an app's ID), or part of the caller's object ID, which
/// `Who` leaves out for anyone with either. Object IDs only from eight
/// characters, a GUID's first block: names such as `abe` are hex too, and
/// would match strangers.
pub(crate) const WHO_MATCHES_KQL: &str =
    "Who contains who or (strlen(who) >= 8 and ObjectId contains who)";

/// Shared KQL source header for Key Vault audit tables (`AZKVAuditLogs` or
/// `AzureDiagnostics`). `prefix` is empty or `let <name> = `, and `from` where
/// the time starts, such as `ago(7d)`.
pub(crate) fn kv_source_kql(
    prefix: &str,
    resource_specific: bool,
    from: &str,
    vault_filter: &str,
) -> String {
    if resource_specific {
        format!(
            "{prefix}AZKVAuditLogs\n\
             | where TimeGenerated >= {from}\n\
             | where {vault_filter}\n"
        )
    } else {
        format!(
            "{prefix}AzureDiagnostics\n\
             | where TimeGenerated >= {from}\n\
             | where ResourceProvider == 'MICROSOFT.KEYVAULT' and Category == 'AuditEvent'\n\
             | where {vault_filter}\n"
        )
    }
}

/// The item in a request's path, and the collection that it is in. A request
/// about the vault itself goes through Azure Resource Manager, and has none.
/// Nor has one about the vault's certificate issuers or contacts, or one that
/// restores a backup, whose paths have a word where an item's name would be.
macro_rules! item_kql {
    ($uri:literal) => {
        concat!(
            // As infra/alerts/access.bicep has it. The rest is for pages that
            // list every operation.
            "| extend Item = extract(@'(?i)^/(?:deleted)?(?:secrets|keys|certificates)/([^/]+)', 1, tostring(parse_url(",
            $uri,
            ").Path))\n",
            "| extend Path = tostring(parse_url(",
            $uri,
            ").Path)\n",
            "| extend Collection = tolower(extract(@'(?i)^/(?:deleted)?(secrets|keys|certificates)/', 1, Path))\n",
            "| extend Item = iff(Path matches regex @'(?i)^/certificates/(issuers|contacts)(/|$)' or OperationName endswith 'Restore', '', Item)\n"
        )
    };
}

/// A field of `AzureDiagnostics` that not every workspace has a column for. The
/// table takes 500: in one that is full, later fields go into the property bag
/// `AdditionalFields`, by their names without the suffix that a column has.
/// <https://learn.microsoft.com/azure/azure-monitor/reference/tables/azurediagnostics>
macro_rules! optional_field {
    ($name:literal, $suffix:literal) => {
        concat!(
            "tostring(column_ifexists('",
            $name,
            "_",
            $suffix,
            "', '')),\n    tostring(More['",
            $name,
            "'])"
        )
    };
}

/// Where [`optional_field`] looks second.
macro_rules! more_fields {
    () => {
        "| extend More = parse_json(tostring(column_ifexists('AdditionalFields', '')))\n"
    };
}

/// The caller's sign-in name, app ID, object ID and managed identity in
/// `AzureDiagnostics`.
macro_rules! diagnostics_claim {
    (upn) => {
        concat!(
            optional_field!(
                "identity_claim_http_schemas_xmlsoap_org_ws_2005_05_identity_claims_upn",
                "s"
            ),
            ",\n    ",
            optional_field!("identity_claim_upn", "s")
        )
    };
    (app) => {
        optional_field!("identity_claim_appid", "g")
    };
    (object) => {
        concat!(
            optional_field!(
                "identity_claim_http_schemas_microsoft_com_identity_claims_objectidentifier",
                "g"
            ),
            ",\n    ",
            optional_field!("identity_claim_oid", "g")
        )
    };
    (managed) => {
        optional_field!("identity_claim_xms_mirid", "s")
    };
}

/// Shared KQL column extraction (`Item`, `ObjectId`, `Who`, `Client`, `Status`) for
/// `audit` and `audit_across`.
pub(crate) fn kv_event_fields_kql(resource_specific: bool) -> &'static str {
    if resource_specific {
        concat!(
            item_kql!("column_ifexists('RequestUri', '')"),
            "| extend Claims = column_ifexists('Identity', dynamic(null)).claim\n\
         | extend Who = coalesce(\n\
             tostring(Claims['http://schemas.xmlsoap.org/ws/2005/05/identity/claims/upn']),\n\
             tostring(Claims.upn),\n\
             tostring(Claims.appid),\n\
             tostring(Claims['http://schemas.microsoft.com/identity/claims/objectidentifier']),\n\
             tostring(Claims.oid))\n\
         | extend ObjectId = coalesce(\n\
             tostring(Claims['http://schemas.microsoft.com/identity/claims/objectidentifier']),\n\
             tostring(Claims.oid))\n\
         | extend Client = tostring(column_ifexists('CallerIpAddress', ''))\n\
         | extend Status = toint(column_ifexists('HttpStatusCode', int(null)))\n"
        )
    } else {
        concat!(
            item_kql!("tostring(column_ifexists('requestUri_s', ''))"),
            more_fields!(),
            "| extend Who = coalesce(\n    ",
            diagnostics_claim!(upn),
            ",\n    ",
            diagnostics_claim!(app),
            ",\n    ",
            diagnostics_claim!(object),
            ")\n| extend ObjectId = coalesce(\n    ",
            diagnostics_claim!(object),
            ")\n\
         | extend Client = tostring(column_ifexists('CallerIPAddress', ''))\n\
         | extend Status = toint(column_ifexists('httpStatusCode_d', real(null)))\n"
        )
    }
}

macro_rules! diagnostics_caller {
    () => {
        concat!(
            "| extend Status = toint(column_ifexists('httpStatusCode_d', real(null)))\n",
            more_fields!(),
            "| extend Upn = coalesce(\n    ",
            diagnostics_claim!(upn),
            ")\n| extend AppId = coalesce(\n    ",
            diagnostics_claim!(app),
            ")\n| extend ObjectId = coalesce(\n    ",
            diagnostics_claim!(object),
            ")\n| extend ManagedId = coalesce(\n    ",
            diagnostics_claim!(managed),
            ")\n"
        )
    };
}

/// Shared KQL caller-claims extraction for `used_by` and `access_review`.
pub(crate) fn kv_caller_claims_kql(resource_specific: bool, with_client_ip: bool) -> &'static str {
    match (resource_specific, with_client_ip) {
        (true, true) => {
            "| extend Status = toint(column_ifexists('HttpStatusCode', int(null)))\n\
             | extend Claims = column_ifexists('Identity', dynamic(null)).claim\n\
             | extend Upn = coalesce(\n\
                 tostring(Claims['http://schemas.xmlsoap.org/ws/2005/05/identity/claims/upn']),\n\
                 tostring(Claims.upn))\n\
             | extend AppId = tostring(Claims.appid)\n\
             | extend ObjectId = coalesce(\n\
                 tostring(Claims['http://schemas.microsoft.com/identity/claims/objectidentifier']),\n\
                 tostring(Claims.oid))\n\
             | extend ManagedId = tostring(Claims.xms_mirid)\n\
             | extend ClientInfo = tostring(column_ifexists('ClientInfo', ''))\n\
             | extend CallerIp = tostring(column_ifexists('CallerIpAddress', ''))\n"
        }
        (true, false) => {
            "| extend Status = toint(column_ifexists('HttpStatusCode', int(null)))\n\
             | extend Claims = column_ifexists('Identity', dynamic(null)).claim\n\
             | extend Upn = coalesce(\n\
                 tostring(Claims['http://schemas.xmlsoap.org/ws/2005/05/identity/claims/upn']),\n\
                 tostring(Claims.upn))\n\
             | extend AppId = tostring(Claims.appid)\n\
             | extend ObjectId = coalesce(\n\
                 tostring(Claims['http://schemas.microsoft.com/identity/claims/objectidentifier']),\n\
                 tostring(Claims.oid))\n\
             | extend ManagedId = tostring(Claims.xms_mirid)\n"
        }
        (false, true) => concat!(
            diagnostics_caller!(),
            "| extend ClientInfo = tostring(column_ifexists('clientInfo_s', ''))\n\
             | extend CallerIp = tostring(column_ifexists('CallerIPAddress', ''))\n"
        ),
        (false, false) => diagnostics_caller!(),
    }
}

/// Shared KQL `let vaultEvents = ...;` preamble for single-vault caller
/// queries, from `from` on. `before` (Unix seconds) leaves out what is no older.
pub(crate) fn kv_vault_events_kql(
    resource_specific: bool,
    from: &str,
    before: Option<i64>,
) -> String {
    let mut vault_filter = if resource_specific {
        "_ResourceId endswith strcat('/vaults/', tolower(vaultName))".to_owned()
    } else {
        "Resource =~ vaultName".to_owned()
    };
    if let Some(t) = before {
        vault_filter.push_str(&format!(
            "\n| where TimeGenerated < datetime({})",
            crate::dates::rfc3339(t)
        ));
    }
    vault_filter.push(';');
    kv_source_kql("let vaultEvents = ", resource_specific, from, &vault_filter)
}

/// What one table has of a vault's log.
pub(crate) trait LogPart: Sized {
    /// Time of the vault's first event in it, empty when there is none.
    fn oldest(&self) -> &str;
    /// With `earlier`, the log for the time before this one's first event.
    fn after(self, earlier: Self) -> Self;
    /// Some of what there may be wasn't read.
    fn is_part(&self) -> bool;
    fn mark_part(&mut self);
}

/// One workspace's log of one vault, for a query of the `days` up to `end`
/// (Unix seconds).
///
/// A diagnostic setting sends to one of two tables, and changing which leaves
/// everything before in the other. So when the table it names now doesn't go
/// back far enough, the other is asked too, for the time before that.
/// `ask(resource_specific, before)` runs the query.
///
/// The other table isn't waited for past `until`. Without it the answer is a
/// part of the log, and says so, unless it has nothing: then the failure is
/// the answer, as an empty log would be taken for one nobody is in.
pub(crate) async fn both_tables<A: LogPart, F>(
    resource_specific: bool,
    (days, end): (u32, i64),
    until: tokio::time::Instant,
    ask: impl Fn(bool, Option<i64>) -> F,
) -> Result<A, AzureError>
where
    F: Future<Output = Result<A, AzureError>>,
{
    let up_to_now = end >= crate::azure::secrets::now_ts() - 60;
    let first = ask(resource_specific, None).await;
    let before = match &first {
        // A quiet day is common, and a change of table within it isn't. One
        // that has gone by may be from before the change, or the day of it.
        Ok(_) if days <= 1 && up_to_now => return first,
        Ok(a) if a.oldest().is_empty() => end,
        Ok(a) => {
            let late = match days {
                0 | 1 => starts_after(a.oldest(), end - DAY),
                _ => starts_late(a.oldest(), days, end),
            };
            match late {
                Some(t) => t,
                None => return first,
            }
        }
        Err(e) if super::used_by::is_missing_table(e) || super::used_by::is_other_plan(e) => end,
        Err(_) => return first,
    };
    let earlier = tokio::time::timeout_at(until, ask(!resource_specific, Some(before))).await;
    // Nothing in it, and all of it was read.
    let empty = |a: &A| a.oldest().is_empty() && !a.is_part();
    match (first, earlier) {
        (Ok(a), Ok(Ok(b))) if !empty(&b) => Ok(a.after(b)),
        (Err(e), Ok(Ok(mut b))) if !empty(&b) => {
            if super::used_by::is_other_plan(&e) {
                b.mark_part();
            }
            Ok(b)
        }
        (Err(e), _) if super::used_by::is_other_plan(&e) => Err(e),
        (Ok(mut a), other) if !a.oldest().is_empty() || a.is_part() => {
            let nothing_there = match other {
                Ok(Ok(_)) => true,
                Ok(Err(e)) => super::used_by::is_missing_table(&e),
                Err(_) => false,
            };
            if !nothing_there {
                a.mark_part();
            }
            Ok(a)
        }
        (_, Ok(Err(e))) if !super::used_by::is_missing_table(&e) => Err(e),
        (_, Err(_)) => Err(AzureError::Network(
            "Log Analytics didn't answer in time".into(),
        )),
        (first, _) => first,
    }
}

/// A KQL string literal. Double-quoted, with `\` and `"` escaped and any
/// control characters written as escapes, so the value can't end the
/// string or add query text. Callers also validate first; this is the
/// second guard.
pub fn kql_string(v: &str) -> String {
    let mut out = String::with_capacity(v.len() + 2);
    out.push('"');
    for c in v.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            // Unicode's own line breaks end a line as a control character does.
            c if c.is_control() || matches!(c, '\u{2028}' | '\u{2029}') => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// Key Vault operation names and what they mean in plain words.
pub const OPERATIONS: [(&str, &str); 42] = [
    ("SecretGet", "Viewed secret value"),
    ("SecretList", "Listed secrets"),
    ("SecretListVersions", "Listed secret versions"),
    ("SecretSet", "Set secret value"),
    ("SecretUpdate", "Changed secret details"),
    ("SecretDelete", "Deleted secret"),
    ("SecretRecover", "Recovered secret"),
    ("SecretPurge", "Permanently deleted secret"),
    ("SecretListDeleted", "Listed deleted secrets"),
    ("SecretGetDeleted", "Viewed deleted secret"),
    ("SecretBackup", "Backed up secret"),
    ("SecretRestore", "Restored secret from backup"),
    ("CertificateGet", "Viewed certificate"),
    ("CertificateList", "Listed certificates"),
    ("CertificateListVersions", "Listed certificate versions"),
    ("CertificateCreate", "Created certificate"),
    ("CertificateImport", "Uploaded certificate"),
    ("CertificateUpdate", "Changed certificate details"),
    ("CertificateDelete", "Deleted certificate"),
    ("CertificateRecover", "Recovered certificate"),
    ("CertificatePurge", "Permanently deleted certificate"),
    ("CertificateBackup", "Backed up certificate"),
    ("CertificateRestore", "Restored certificate from backup"),
    ("CertificatePolicyGet", "Viewed certificate policy"),
    ("CertificatePolicyUpdate", "Changed certificate policy"),
    (
        "CertificatePendingGet",
        "Checked pending certificate request",
    ),
    ("KeyGet", "Viewed key"),
    ("KeyList", "Listed keys"),
    ("KeyListVersions", "Listed key versions"),
    ("KeyCreate", "Created key"),
    ("KeyUpdate", "Changed key details"),
    ("KeyRotate", "Rotated key"),
    ("KeyDelete", "Deleted key"),
    ("KeyRecover", "Recovered key"),
    ("KeyPurge", "Permanently deleted key"),
    ("KeyEncrypt", "Encrypted with key"),
    ("KeyDecrypt", "Decrypted with key"),
    ("KeySign", "Signed with key"),
    ("KeyVerify", "Verified signature"),
    ("KeyWrap", "Wrapped a key"),
    ("KeyUnwrap", "Unwrapped a key"),
    ("VaultGet", "Viewed vault settings"),
];

/// Plain words for an operation. Unknown names are split at capitals
/// (`KeyRotationPolicyGet` becomes `Key rotation policy get`).
pub fn describe(op: &str) -> String {
    if let Some((_, label)) = OPERATIONS.iter().find(|(o, _)| *o == op) {
        return (*label).to_owned();
    }
    let mut out = String::new();
    for (i, c) in op.chars().enumerate() {
        if c.is_ascii_uppercase() && i > 0 {
            out.push(' ');
            out.push(c.to_ascii_lowercase());
        } else {
            out.push(c);
        }
    }
    out
}

/// One audit row.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Event {
    pub time: String,
    pub who: String,
    pub operation: String,
    pub item: String,
    /// `ResultSignature`, such as `OK`, `Accepted` or `Forbidden`.
    pub result: String,
    pub client_ip: String,
    /// The HTTP status Key Vault answered with (`HttpStatusCode` or
    /// `httpStatusCode_d`), when the row has one.
    pub status: Option<u16>,
    /// `ResultType`, such as `Success`.
    pub result_type: String,
}

impl Event {
    /// How the request ended. See [`Outcome::of`].
    pub fn outcome(&self) -> Outcome {
        Outcome::of(self.status, &self.result, &self.result_type)
    }
}

/// Rows from several workspaces as one list. Each diagnostic setting gets
/// its own full copy of a vault's log, so a row two workspaces both have is
/// kept once. Rows that are alike within one workspace are separate events
/// and are all kept.
pub fn without_copies<T: Clone + Eq + std::hash::Hash>(answers: Vec<Vec<T>>) -> Vec<T> {
    if answers.len() < 2 {
        return answers.into_iter().flatten().collect();
    }
    let mut kept: std::collections::HashMap<T, usize> = std::collections::HashMap::new();
    let mut out = Vec::new();
    for rows in answers {
        let mut here: std::collections::HashMap<T, usize> = std::collections::HashMap::new();
        for row in rows {
            let n = here.entry(row.clone()).or_default();
            *n += 1;
            let have = kept.entry(row.clone()).or_default();
            if *n > *have {
                *have = *n;
                out.push(row);
            }
        }
    }
    out
}

/// How a Key Vault request in the audit log ended. The page, the CSVs and
/// the reports across vaults all use this one rule; the reports' KQL
/// ([`outcome_kql`]) is built from the same lists.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// Done: 200, 201, 204 or any other 2xx but 202.
    Allowed,
    /// 202 Accepted: Key Vault took the request and finishes it shortly,
    /// as for every certificate create. Never a refusal.
    Accepted,
    /// 401 or 403.
    Refused,
    /// Any other 4xx or a 5xx, such as 404, 409, 429 or 500.
    Failed,
    /// No result, or one this rule doesn't know.
    Unknown,
}

/// `ResultSignature` values that mean done, when there is no status.
const SIGNATURES_ALLOWED: [&str; 3] = ["OK", "Created", "NoContent"];
/// `ResultSignature` values that mean accepted, when there is no status.
const SIGNATURES_ACCEPTED: [&str; 1] = ["Accepted"];
/// `ResultSignature` values that mean refused, when there is no status.
const SIGNATURES_REFUSED: [&str; 2] = ["Forbidden", "Unauthorized"];
/// `ResultType` that means done, when nothing above decides.
const RESULT_TYPE_SUCCESS: &str = "Success";

impl Outcome {
    /// The rule. The numeric HTTP status wins: it is the status, then a
    /// `ResultSignature` that is a number. Without one, a known
    /// `ResultSignature`, then `ResultType` `Success`. Anything else is
    /// [`Outcome::Unknown`], never a refusal.
    pub fn of(status: Option<u16>, signature: &str, result_type: &str) -> Self {
        let signature = signature.trim();
        if let Some(code) = status.or_else(|| signature.parse().ok()) {
            return match code {
                202 => Self::Accepted,
                200..=299 => Self::Allowed,
                401 | 403 => Self::Refused,
                400..=599 => Self::Failed,
                _ => Self::Unknown,
            };
        }
        let is = |list: &[&str]| list.iter().any(|s| s.eq_ignore_ascii_case(signature));
        if is(&SIGNATURES_ACCEPTED) {
            Self::Accepted
        } else if is(&SIGNATURES_ALLOWED) {
            Self::Allowed
        } else if is(&SIGNATURES_REFUSED) {
            Self::Refused
        } else if result_type.trim().eq_ignore_ascii_case(RESULT_TYPE_SUCCESS) {
            Self::Allowed
        } else {
            Self::Unknown
        }
    }

    /// The word shown on the page and written to the CSV.
    pub fn label(self) -> &'static str {
        match self {
            Self::Allowed => "Allowed",
            Self::Accepted => "Accepted",
            Self::Refused => "Refused",
            Self::Failed => "Failed",
            Self::Unknown => "Unknown",
        }
    }

    /// The value of the `Outcome` column [`outcome_kql`] adds.
    pub fn kql(self) -> &'static str {
        match self {
            Self::Allowed => "allowed",
            Self::Accepted => "accepted",
            Self::Refused => "refused",
            Self::Failed => "failed",
            Self::Unknown => "unknown",
        }
    }

    /// Allowed or accepted: the request went through.
    pub fn went_through(self) -> bool {
        matches!(self, Self::Allowed | Self::Accepted)
    }
}

/// KQL that adds an `Outcome` column holding [`Outcome::kql`], by the same
/// rule as [`Outcome::of`]. Needs a `Status` column (int, may be null) and
/// reads `ResultSignature` and `ResultType` through `column_ifexists`. Fixed
/// text.
pub(crate) fn outcome_kql() -> String {
    let list = |l: &[&str]| {
        l.iter()
            .map(|s| format!("'{s}'"))
            .collect::<Vec<_>>()
            .join(", ")
    };
    let sig = "tostring(column_ifexists('ResultSignature', ''))";
    format!(
        "| extend ResultCode = coalesce(Status, toint({sig}))\n\
         | extend Outcome = case(\
         ResultCode == 202, '{accepted}', \
         ResultCode between (200 .. 299), '{allowed}', \
         ResultCode in (401, 403), '{refused}', \
         ResultCode between (400 .. 599), '{failed}', \
         isnotnull(ResultCode), '{unknown}', \
         {sig} in~ ({sig_accepted}), '{accepted}', \
         {sig} in~ ({sig_allowed}), '{allowed}', \
         {sig} in~ ({sig_refused}), '{refused}', \
         tostring(column_ifexists('ResultType', '')) =~ '{RESULT_TYPE_SUCCESS}', '{allowed}', \
         '{unknown}')\n",
        accepted = Outcome::Accepted.kql(),
        allowed = Outcome::Allowed.kql(),
        refused = Outcome::Refused.kql(),
        failed = Outcome::Failed.kql(),
        unknown = Outcome::Unknown.kql(),
        sig_accepted = list(&SIGNATURES_ACCEPTED),
        sig_allowed = list(&SIGNATURES_ALLOWED),
        sig_refused = list(&SIGNATURES_REFUSED),
    )
}

#[derive(Default, Deserialize)]
pub(crate) struct QueryResult {
    #[serde(default)]
    pub(crate) error: Option<Value>,
    #[serde(default)]
    pub(crate) tables: Vec<Table>,
}

#[derive(Deserialize)]
#[serde(from = "WireTable")]
pub(crate) struct Table {
    pub(crate) columns: Vec<Column>,
    pub(crate) rows: Vec<Vec<Value>>,
    pub(crate) missing_rows: bool,
}

#[derive(Deserialize)]
struct WireTable {
    #[serde(default)]
    columns: Vec<Column>,
    rows: Option<Vec<Vec<Value>>>,
}

impl From<WireTable> for Table {
    fn from(t: WireTable) -> Self {
        Self {
            columns: t.columns,
            missing_rows: t.rows.is_none(),
            rows: t.rows.unwrap_or_default(),
        }
    }
}

#[derive(Deserialize)]
pub(crate) struct Column {
    pub(crate) name: String,
}

impl Table {
    pub(crate) fn col(&self, name: &str) -> Option<usize> {
        self.columns.iter().position(|c| c.name == name)
    }

    pub(crate) fn event_cols(&self) -> EventCols {
        EventCols {
            time: self.col("TimeGenerated"),
            who: self.col("Who"),
            operation: self.col("OperationName"),
            item: self.col("Item"),
            result: self.col("ResultSignature"),
            client_ip: self.col("CallerIpAddress"),
            status: self.col("Status"),
            result_type: self.col("ResultType"),
        }
    }

    /// Split the union by its detail columns. A missing count must never
    /// turn a summary into an anonymous caller or a blank audit event.
    pub(crate) fn vault_summary(&mut self) -> VaultSummary {
        self.take_summary("VaultEvents")
    }

    pub(crate) fn take_summary(&mut self, count: &str) -> VaultSummary {
        let (events, oldest, newest) = (self.col(count), self.col("Oldest"), self.col("Newest"));
        let mut summary = VaultSummary::default();
        let mut seen = false;
        self.rows.retain(|row| {
            if has_detail(row, &[events, oldest, newest]) {
                return true;
            }
            if seen {
                summary.events = None;
            } else {
                summary.events = row_count(row, events);
                summary.oldest = row_text(row, oldest);
                summary.newest = row_text(row, newest);
                seen = true;
            }
            false
        });
        if summary.events == Some(0) && !self.rows.is_empty() {
            summary.events = None;
        }
        summary
    }
}

/// A union pads the columns from its other branch with nulls or empty strings.
pub(crate) fn has_detail(row: &[Value], summary: &[Option<usize>]) -> bool {
    row.iter()
        .enumerate()
        .any(|(i, v)| !summary.contains(&Some(i)) && !v.is_null() && v.as_str() != Some(""))
}

/// Keep the confirmed subtotal when another part lacks its count.
/// The combined answer also carries the partial flag from that part.
pub(crate) fn confirmed_sum(a: Option<u64>, b: Option<u64>) -> Option<u64> {
    match (a, b) {
        (Some(a), Some(b)) => Some(a.saturating_add(b)),
        _ => a.or(b),
    }
}

/// Counts arrive as integers or decimal strings. Do not coerce malformed
/// cells to zero or clean control characters into an apparently valid number.
pub(crate) fn row_count(row: &[Value], col: Option<usize>) -> Option<u64> {
    match row.get(col?)? {
        Value::String(s) if s.bytes().all(|b| b.is_ascii_digit()) => s.parse().ok(),
        v => v.as_u64(),
    }
}

/// Added to what a query finds with `union`: how much of the vault's log there is in
/// the period, whatever it holds. An empty list can then be told apart from
/// logs that haven't arrived, or that don't go back far enough.
pub(crate) const VAULT_SUMMARY_KQL: &str = "(vaultEvents | summarize VaultEvents = count(), Oldest = min(TimeGenerated), Newest = max(TimeGenerated))";

#[derive(Default)]
pub(crate) struct VaultSummary {
    /// A successful ungrouped summary always has a count, even zero.
    pub(crate) events: Option<u64>,
    /// Times of the first and last event, as Log Analytics gave them.
    pub(crate) oldest: String,
    pub(crate) newest: String,
}

/// Where a log that starts at `oldest` leaves part of the `days` up to `end`
/// out: the day it starts. `None` when it covers them, near enough, or when
/// there is nothing to go by.
pub(crate) fn starts_late(oldest: &str, days: u32, end: i64) -> Option<i64> {
    starts_after(oldest, end - i64::from(days) * DAY + DAY)
}

const DAY: i64 = 86_400;

fn starts_after(oldest: &str, t: i64) -> Option<i64> {
    crate::dates::parse_rfc3339(oldest, true).filter(|first| *first > t)
}

pub(crate) struct EventCols {
    time: Option<usize>,
    who: Option<usize>,
    operation: Option<usize>,
    item: Option<usize>,
    result: Option<usize>,
    client_ip: Option<usize>,
    status: Option<usize>,
    result_type: Option<usize>,
}

impl EventCols {
    pub(crate) fn row(&self, r: &[Value]) -> Event {
        Event {
            time: row_text(r, self.time),
            who: row_text(r, self.who),
            operation: row_text(r, self.operation),
            item: row_text(r, self.item),
            result: row_text(r, self.result),
            client_ip: row_text(r, self.client_ip),
            status: status(self.status.and_then(|i| r.get(i))),
            result_type: row_text(r, self.result_type),
        }
    }
}

pub(crate) fn cell_text(v: Option<&Value>) -> String {
    match v {
        Some(Value::String(s)) => crate::text::clean_multiline(s),
        Some(Value::Null) | None => String::new(),
        Some(other) => crate::text::clean_multiline(&other.to_string()),
    }
}

pub(crate) fn row_text(row: &[Value], idx: Option<usize>) -> String {
    cell_text(idx.and_then(|i| row.get(i)))
}

pub(crate) async fn run_kql(
    azure: &AzureClient,
    session: &Session,
    loganalytics_url: &str,
    workspace_id: &str,
    query: String,
    timespan: &str,
) -> Result<Option<QueryResult>, AzureError> {
    if !is_safe_resource_id(workspace_id) {
        return Err(AzureError::Unreadable);
    }
    let url = format!("{loganalytics_url}/v1{workspace_id}/query");
    let body = serde_json::json!({ "query": query, "timespan": timespan });
    azure
        .send_json_or_no_content(
            session,
            Resource::LogAnalytics,
            reqwest::Method::POST,
            &url,
            &body,
        )
        .await
}

fn parse_events(result: QueryResult) -> VaultLog {
    let partial = result.error.is_some();
    let Some(mut t) = result.tables.into_iter().next() else {
        return VaultLog {
            partial: true,
            ..VaultLog::default()
        };
    };
    let (cols, vault) = (t.event_cols(), t.vault_summary());
    VaultLog {
        events: t.rows.iter().map(|r| cols.row(r)).collect(),
        partial: partial
            || vault.events.is_none()
            || (vault.events > Some(0) && vault.oldest.is_empty()),
        oldest: vault.oldest,
    }
}

/// An HTTP status from a query result cell: a number, or a string of one.
/// Null, empty or anything else is `None`.
pub(crate) fn status(v: Option<&Value>) -> Option<u16> {
    let code = match v? {
        Value::Number(n) => n
            .as_u64()
            .or_else(|| {
                n.as_f64()
                    .filter(|f| f.is_finite() && *f >= 0.0 && f.fract() == 0.0 && *f <= 65535.0)
                    .map(|f| f as u64)
            })
            .and_then(|n| u16::try_from(n).ok()),
        Value::String(s) => s.trim().parse().ok(),
        _ => None,
    }?;
    (100..=599).contains(&code).then_some(code)
}

/// Rows returned by Log Analytics, including incomplete successful responses.
pub struct QueryRows<T> {
    pub rows: T,
    pub partial: bool,
}

/// What one workspace has of a vault's log, for a time range and filters.
#[derive(Debug, Default)]
pub struct VaultLog {
    pub events: Vec<Event>,
    /// Time of the vault's first event in the range, whatever the filters.
    pub oldest: String,
    /// Log Analytics left some of the answer out.
    pub partial: bool,
}

impl LogPart for VaultLog {
    fn oldest(&self) -> &str {
        &self.oldest
    }

    fn is_part(&self) -> bool {
        self.partial
    }

    fn mark_part(&mut self) {
        self.partial = true;
    }

    fn after(mut self, earlier: Self) -> Self {
        self.events.extend(earlier.events);
        if !earlier.oldest.is_empty() {
            self.oldest = earlier.oldest;
        }
        self.partial |= earlier.partial;
        self
    }
}

/// Longest, from the start of the query, to wait for what a vault logged to its
/// other table.
const EARLIER_LIMIT: std::time::Duration = std::time::Duration::from_secs(15);

pub async fn query(
    azure: &AzureClient,
    session: &Session,
    loganalytics_url: &str,
    workspace: &Workspace,
    q: &AuditQuery,
) -> Result<VaultLog, AzureError> {
    let answer = both_tables(
        workspace.resource_specific,
        (
            q.period.range.days(),
            q.period.end_or(crate::azure::secrets::now_ts()),
        ),
        tokio::time::Instant::now() + EARLIER_LIMIT,
        |resource_specific, before| {
            let q = AuditQuery {
                before,
                ..q.clone()
            };
            async move {
                run_kql(
                    azure,
                    session,
                    loganalytics_url,
                    &workspace.resource_id,
                    q.kql(resource_specific),
                    &q.period.iso(),
                )
                .await
                .map(|reply| reply.map(parse_events).unwrap_or_default())
            }
        },
    )
    .await;
    match answer {
        // Neither table is there until the first event reaches it.
        Err(e) if super::used_by::is_missing_table(&e) => Ok(VaultLog::default()),
        answer => answer,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_list_is_not_an_empty_list() {
        let decode = serde_json::from_str::<SettingsList>;
        assert!(decode("{}").is_err());
        assert!(decode(r#"{"value":[]}"#).unwrap().value.is_empty());
    }

    /// Microsoft's own example of a setting that sends logs everywhere but to
    /// Log Analytics has a workspace with no ID.
    /// Two halves of a log are partial when either is, and start where the
    /// earlier one does.
    #[test]
    fn an_earlier_log_goes_behind() {
        for (a, b) in [(false, false), (false, true), (true, false), (true, true)] {
            let part = |partial, oldest: &str| VaultLog {
                partial,
                oldest: oldest.into(),
                ..VaultLog::default()
            };
            let whole = part(a, "2026-11-20").after(part(b, "2026-11-01"));
            assert_eq!(
                (whole.partial, whole.oldest.as_str()),
                (a || b, "2026-11-01")
            );
        }
    }

    #[test]
    fn a_blank_workspace_isnt_one() {
        let read = |workspace: Value| {
            let settings: SettingsList = serde_json::from_value(serde_json::json!({"value": [{
                "properties": {
                    "storageAccountId": "/subscriptions/s/resourceGroups/rg/providers/Microsoft.Storage/storageAccounts/a",
                    "workspaceId": workspace,
                    "logs": [{"category": "AuditEvent", "enabled": true}],
                }
            }]}))
            .unwrap();
            audit_sinks_from(settings)
        };
        for blank in [serde_json::json!(""), serde_json::json!(" "), Value::Null] {
            let sinks = read(blank);
            assert_eq!((sinks.any, sinks.workspaces), (1, 0));
        }
        let sinks = read(serde_json::json!("/subscriptions/s/workspaces/w"));
        assert_eq!((sinks.any, sinks.workspaces), (1, 1));
    }

    #[test]
    fn picks_audit_workspaces() {
        let s: SettingsList = serde_json::from_value(serde_json::json!({"value": [
            {"properties": {"workspaceId": "/subscriptions/s/resourceGroups/r/providers/Microsoft.OperationalInsights/workspaces/w1",
              "logAnalyticsDestinationType": "Dedicated",
              "logs": [{"category": "AuditEvent", "enabled": true}]}},
            {"properties": {"workspaceId": "/w2", "logs": [{"categoryGroup": "allLogs", "enabled": true}]}},
            {"properties": {"workspaceId": "/w3", "logs": [{"category": "AuditEvent", "enabled": false}]}},
            {"properties": {"storageAccountId": "/st", "logs": [{"category": "AuditEvent", "enabled": true}]}}
        ]}))
        .unwrap();
        let w = workspaces_from(s);
        assert_eq!(w.len(), 2);
        assert!(w[0].resource_specific);
        assert!(!w[1].resource_specific);
    }

    impl LogPart for String {
        fn oldest(&self) -> &str {
            self.trim_end_matches(" in part")
        }

        fn after(self, earlier: Self) -> Self {
            format!("{earlier}+{self}")
        }

        fn is_part(&self) -> bool {
            self.ends_with("in part")
        }

        fn mark_part(&mut self) {
            self.push_str(" in part");
        }
    }

    #[test]
    fn a_period_ends_now_or_where_it_is_told_to() {
        let end = crate::dates::parse_rfc3339("2026-12-01T00:00:00Z", false);
        for (range, end, start, iso) in [
            (Range::Week, None, "ago(7d)", "P7D"),
            (
                Range::Hour,
                end,
                "datetime(2026-12-01T00:00:00Z) - 1h",
                "2026-11-30T23:00:00Z/2026-12-01T00:00:00Z",
            ),
            (
                Range::Month,
                end,
                "datetime(2026-12-01T00:00:00Z) - 31d",
                "2026-10-31T00:00:00Z/2026-12-01T00:00:00Z",
            ),
        ] {
            let p = Period {
                range,
                end,
                before: None,
            };
            assert_eq!((p.start_kql().as_str(), p.iso().as_str()), (start, iso));
        }
        // The other table's part of the log ends at whichever comes first.
        let mut q = AuditQuery::new(
            "kv-a",
            Period {
                range: Range::Week,
                end,
                before: None,
            },
            "",
            "",
            "",
        )
        .unwrap();
        for (before, says) in [
            (None, "< datetime(2026-12-01T00:00:00Z)"),
            (end.map(|t| t - 86_400), "< datetime(2026-11-30T00:00:00Z)"),
            (end.map(|t| t + 86_400), "< datetime(2026-12-01T00:00:00Z)"),
        ] {
            q.before = before;
            let k = q.kql(true);
            assert!(k.contains(says), "{k}");
            assert_eq!(k.matches("TimeGenerated <").count(), 1, "{k}");
        }
        // Older events of the same week: it starts where it did.
        q.before = None;
        q.period.before = end.map(|t| t - 3_600);
        let k = q.kql(true);
        assert!(
            k.contains(">= datetime(2026-12-01T00:00:00Z) - 7d\n"),
            "{k}"
        );
        assert!(k.contains("< datetime(2026-11-30T23:00:00Z)"), "{k}");
    }

    /// Runs [`both_tables`] with an answer for each table, as the time of its
    /// first event. Gives the answer and what was asked.
    async fn asked(
        now: Result<&'static str, AzureError>,
        other: Option<Result<&'static str, AzureError>>,
    ) -> (Result<String, AzureError>, Vec<(bool, Option<i64>)>) {
        asked_of((30, crate::azure::secrets::now_ts()), now, other).await
    }

    async fn asked_of(
        time: (u32, i64),
        now: Result<&'static str, AzureError>,
        other: Option<Result<&'static str, AzureError>>,
    ) -> (Result<String, AzureError>, Vec<(bool, Option<i64>)>) {
        let asked = std::sync::Mutex::new(Vec::new());
        let answers = std::sync::Mutex::new((Some(now), other));
        let got = both_tables(
            true,
            time,
            tokio::time::Instant::now() + std::time::Duration::from_millis(40),
            |resource_specific, before| {
                asked.lock().unwrap().push((resource_specific, before));
                let mut a = answers.lock().unwrap();
                let answer = if resource_specific {
                    a.0.take()
                } else {
                    a.1.take()
                };
                async move {
                    match answer {
                        Some(a) => a.map(str::to_owned),
                        None => std::future::pending().await,
                    }
                }
            },
        )
        .await;
        (got, asked.into_inner().unwrap())
    }

    /// The table a setting no longer sends to is asked only for what the
    /// other doesn't have, and never holds up or replaces an answer.
    #[tokio::test]
    async fn the_other_table_is_asked_for_what_came_before() {
        const OLD: &str = "2020-01-01T00:00:00Z";
        // In the last 31 days whenever this runs.
        let now = crate::azure::secrets::now_ts();
        let t = now - 5 * 86_400;
        let late: &'static str = crate::dates::rfc3339(t).leak();
        let missing = || AzureError::Status {
            status: 400,
            code: Some("SEM0100".into()),
            message: None,
            inner_message: None,
        };
        let refused = || AzureError::Status {
            status: 403,
            code: None,
            message: None,
            inner_message: None,
        };

        let (got, asked_for) = asked(Ok(OLD), None).await;
        assert_eq!(got.unwrap(), OLD);
        assert_eq!(asked_for, [(true, None)], "it covers the period");

        let (got, asked_for) = asked(Ok(late), Some(Ok(OLD))).await;
        assert_eq!(got.unwrap(), format!("{OLD}+{late}"));
        assert_eq!(asked_for, [(true, None), (false, Some(t))]);

        for other in [Some(Ok("")), Some(Err(missing()))] {
            let (got, _) = asked(Ok(late), other).await;
            assert_eq!(got.unwrap(), late, "nothing came before");
        }
        for other in [Some(Err(refused())), None] {
            let (got, _) = asked(Ok(late), other).await;
            assert_eq!(got.unwrap(), format!("{late} in part"), "no telling");
        }

        // Cut short before it could say what it has: that isn't nothing.
        let cut: &'static str = " in part";
        let (got, _) = asked(Ok(late), Some(Ok(cut))).await;
        assert_eq!(got.unwrap(), format!("{cut}+{late}"));
        for first in [Ok(""), Err(missing())] {
            let (got, _) = asked(first, Some(Ok(cut))).await;
            assert!(got.unwrap().contains(cut));
        }

        // Nothing in the table the setting names, or no such table yet.
        for first in [Ok(""), Err(missing())] {
            let (got, asked_for) = asked(first, Some(Ok(OLD))).await;
            assert!(got.unwrap().starts_with(OLD));
            assert!(asked_for[1].1.unwrap() >= now);
        }
        // Nothing here, and no telling what is there: not an empty log.
        for other in [Some(Err(refused())), None] {
            for first in [Ok(""), Err(missing())] {
                let (got, _) = asked(first, other.clone()).await;
                let e = got.unwrap_err();
                assert!(!crate::azure::used_by::is_missing_table(&e), "{e:?}");
            }
        }
        let (got, _) = asked(Ok(""), Some(Err(missing()))).await;
        assert_eq!(got.unwrap(), "", "there is no other table");
        let (got, _) = asked(Err(missing()), Some(Err(missing()))).await;
        assert!(crate::azure::used_by::is_missing_table(&got.unwrap_err()));

        let (got, asked_for) = asked(Err(refused()), None).await;
        assert!(got.is_err());
        assert_eq!(asked_for.len(), 1);
    }

    /// The day that the setting changed has its morning in one table and its
    /// afternoon in the other.
    #[tokio::test]
    async fn the_other_table_has_the_start_of_a_day_that_has_gone_by() {
        let now = crate::azure::secrets::now_ts();
        let at = |t: i64| -> &'static str { crate::dates::rfc3339(t).leak() };
        let end = now - 10 * DAY;
        let (noon, dawn) = (at(end - DAY / 2), at(end - DAY));
        let (got, asked_for) = asked_of((1, end), Ok(noon), Some(Ok(dawn))).await;
        assert_eq!(got.unwrap(), format!("{dawn}+{noon}"));
        assert_eq!(asked_for, [(true, None), (false, Some(end - DAY / 2))]);
        // Ten minutes in is late too: what came before may be over there.
        let soon = at(end - DAY + 600);
        let (got, _) = asked_of((1, end), Ok(soon), Some(Ok(dawn))).await;
        assert_eq!(got.unwrap(), format!("{dawn}+{soon}"));
        // It starts with the day, or the day isn't over.
        for (end, first) in [(end, dawn), (now, at(now - DAY / 2)), (now, "")] {
            let (got, asked_for) = asked_of((1, end), Ok(first), None).await;
            assert_eq!(got.unwrap(), first);
            assert_eq!(asked_for.len(), 1, "{first}");
        }
    }

    #[test]
    fn a_log_starts_late_when_it_misses_more_than_a_day() {
        let now = 1_800_000_000;
        let at = |ago: i64| crate::dates::rfc3339(now - ago);
        assert_eq!(starts_late(&at(30 * 86_400), 30, now), None);
        assert_eq!(starts_late(&at(29 * 86_400), 30, now), None);
        let t = now - 29 * 86_400 + 1;
        assert_eq!(starts_late(&crate::dates::rfc3339(t), 30, now), Some(t));
        assert_eq!(starts_late("", 30, now), None);
    }

    #[test]
    fn counts_every_kind_of_audit_destination() {
        let s: SettingsList = serde_json::from_value(serde_json::json!({"value": [
            {"properties": {"workspaceId": "/w1", "logs": [{"category": "AuditEvent", "enabled": true}]}},
            {"properties": {"storageAccountId": "/st", "logs": [{"categoryGroup": "audit", "enabled": true}]}},
            {"properties": {"eventHubAuthorizationRuleId": "/eh", "logs": [{"categoryGroup": "allLogs", "enabled": true}]}},
            {"properties": {"marketplacePartnerId": "/p", "logs": [{"category": "AuditEvent", "enabled": true}]}},
            // Off, a metrics-only setting and one with nowhere to go.
            {"properties": {"workspaceId": "/w2", "logs": [{"category": "AuditEvent", "enabled": false}]}},
            {"properties": {"workspaceId": "/w3", "logs": [], "metrics": [{"category": "AllMetrics", "enabled": true}]}},
            {"properties": {"logs": [{"category": "AuditEvent", "enabled": true}]}}
        ]}))
        .unwrap();
        assert_eq!(
            audit_sinks_from(s),
            AuditSinks {
                any: 4,
                workspaces: 1
            }
        );
        let none: SettingsList = serde_json::from_value(serde_json::json!({"value": []})).unwrap();
        assert_eq!(audit_sinks_from(none).any, 0);
    }

    /// Each filter on the page narrows the query, for either kind of table. One
    /// left blank narrows nothing.
    #[test]
    fn every_filter_is_in_the_query() {
        let q = AuditQuery::new("kv-test", Range::Day, "db", "SecretGet", "alex").unwrap();
        for resource_specific in [true, false] {
            let kql = q.kql(resource_specific);
            for part in [
                "let itemName = \"db\";",
                "let op = \"SecretGet\";",
                "let who = \"alex\";",
                "| where isempty(itemName) or Item =~ itemName\n",
                "| where isempty(op) or OperationName == op\n",
                &format!("| where isempty(who) or {WHO_MATCHES_KQL}\n"),
            ] {
                assert!(kql.contains(part), "{part}\n{kql}");
            }
        }
    }

    #[test]
    fn filters_are_validated() {
        assert!(
            AuditQuery::new(
                "kv-test",
                Range::Day,
                "db-password",
                "SecretGet",
                "alex@example.com"
            )
            .is_ok()
        );
        assert_eq!(
            AuditQuery::new("bad vault", Range::Day, "", "", "").err(),
            Some(BadFilter("vault"))
        );
        assert_eq!(
            AuditQuery::new("kv-test", Range::Day, "x\" or 1==1", "", "").err(),
            Some(BadFilter("item"))
        );
        assert_eq!(
            AuditQuery::new("kv-test", Range::Day, "", "SecretGet | take 1", "").err(),
            Some(BadFilter("operation"))
        );
        assert_eq!(
            AuditQuery::new("kv-test", Range::Day, "", "", "a\"; drop").err(),
            Some(BadFilter("person"))
        );
        assert_eq!(
            AuditQuery::new("kv-test", Range::Day, "", "", "a b").err(),
            Some(BadFilter("person"))
        );
    }

    #[test]
    fn kql_puts_values_only_in_let_literals() {
        let q = AuditQuery::new(
            "kv-test",
            Range::Week,
            "db-password",
            "SecretGet",
            "alex@example.com",
        )
        .unwrap();
        let k = q.kql(true);
        assert!(k.starts_with("let vaultName = \"kv-test\";\nlet itemName = \"db-password\";\nlet itemKind = \"\";\nlet op = \"SecretGet\";\nlet who = \"alex@example.com\";\n"));
        assert!(k.contains("AZKVAuditLogs"));
        assert!(k.contains("ago(7d)"));
        // Each once, where the columns that they need are there.
        let at = |line: &str| k.find(line).unwrap_or_else(|| panic!("{line}: {k}"));
        assert!(
            at("| extend Collection = tolower(")
                < at("| where isempty(itemKind) or Collection == itemKind\n")
        );
        assert!(
            at("(issuers|contacts)(/|$)' or OperationName endswith 'Restore', '', Item)")
                < at("Item =~ itemName")
        );
        // Each value appears exactly once: in its let line.
        for v in ["kv-test", "db-password", "SecretGet\"", "alex@example.com"] {
            assert_eq!(k.matches(v).count(), 1, "{v}");
        }
        assert!(
            k.contains("_ResourceId endswith"),
            "resource-specific tables have _ResourceId, not Resource"
        );
        let d = q.kql(false);
        assert!(d.contains("AzureDiagnostics"));
        assert!(
            d.contains("column_ifexists('CallerIPAddress', '')"),
            "AzureDiagnostics spells it CallerIPAddress"
        );
        assert!(d.contains("column_ifexists('identity_claim_upn_s', '')"));
        assert!(
            !d.contains("CallerIpAddress)"),
            "no bare reference to a column that may not exist"
        );
        let empty = AuditQuery::new("kv-test", Range::Day, "", "", "")
            .unwrap()
            .kql(true);
        assert!(empty.contains("let itemName = \"\";"));
    }

    #[test]
    fn kql_string_escapes() {
        assert_eq!(kql_string("plain"), "\"plain\"");
        assert_eq!(kql_string("a\"b"), "\"a\\\"b\"");
        assert_eq!(kql_string("a\\b"), "\"a\\\\b\"");
        assert_eq!(kql_string("a\nb"), "\"a\\nb\"");
        assert_eq!(kql_string("\u{1}"), "\"\\u0001\"");
        // Whatever goes in, the result is one literal: starts and ends with
        // a quote and has no unescaped quote inside.
        for nasty in ["\"; AzureActivity | take 1; //", "\\\"", "x\" | union *"] {
            let lit = kql_string(nasty);
            let inner = &lit[1..lit.len() - 1];
            let mut prev_backslashes = 0;
            for c in inner.chars() {
                if c == '"' {
                    assert!(prev_backslashes % 2 == 1, "unescaped quote in {lit}");
                }
                prev_backslashes = if c == '\\' { prev_backslashes + 1 } else { 0 };
            }
        }
    }

    /// Read back by KQL's own rules, the literal is the whole of what went
    /// in and nothing is left over. A line break would end it early.
    #[test]
    fn a_kql_string_reads_back_as_what_went_in() {
        fn read(lit: &str) -> Option<(String, &str)> {
            let mut out = String::new();
            let mut chars = lit.strip_prefix('"')?.chars();
            loop {
                match chars.next()? {
                    '"' => return Some((out, chars.as_str())),
                    '\n' | '\r' | '\u{85}' | '\u{2028}' | '\u{2029}' => return None,
                    '\\' => out.push(match chars.next()? {
                        'n' => '\n',
                        'r' => '\r',
                        't' => '\t',
                        'u' => {
                            let hex: String = chars.by_ref().take(4).collect();
                            char::from_u32(u32::from_str_radix(&hex, 16).ok()?)?
                        }
                        c @ ('\\' | '"') => c,
                        _ => return None,
                    }),
                    c => out.push(c),
                }
            }
        }
        let pieces = [
            "\"", "\\", "\n", "\r", "\t", "'", "`", ";", "|", "//", " ", "\0", "\u{7f}", "\u{85}",
            "\u{2028}", "\u{2029}", "\u{200b}", "u0022", "x22", "a", "é", "🔑", "union *", "```",
        ];
        for seed in 0..5_000 {
            let given = crate::test_rng::Rng(seed).text(&pieces, 9);
            let lit = kql_string(&given);
            assert_eq!(read(&lit), Some((given, "")), "seed {seed}: {lit}");
        }
    }

    #[test]
    fn resource_ids_that_could_change_the_url_are_refused() {
        assert!(is_safe_resource_id(
            "/subscriptions/s/resourceGroups/rg-1/providers/Microsoft.KeyVault/vaults/kv"
        ));
        assert!(is_safe_resource_id(
            "/SUBSCRIPTIONS/s/resourceGroups/rg(1)/providers/x/y"
        ));
        for bad in [
            "@evil.example/x",
            ".evil.example/x",
            "/subscriptions/x?y",
            "/subscriptions/x#y",
            "/subscriptions/../../x",
            "/subscriptions/x@evil",
            "https://evil",
            "/subscriptions/x:443",
            "",
        ] {
            assert!(!is_safe_resource_id(bad), "{bad}");
        }
        // Letters and digits of any alphabet, as Azure allows in the name of a
        // resource group, but none of the look-alikes of a slash or a dot.
        let of = |rg: &str| format!("/subscriptions/s/resourceGroups/{rg}/providers/x");
        for good in ["donn\u{e9}es", "\u{65e5}\u{672c}", "\u{0665}"] {
            assert!(is_safe_resource_id(&of(good)), "{good}");
        }
        for bad in [
            "a\u{ff0f}b",
            "a\u{2024}b",
            "a\u{200b}b",
            "a\u{202e}b",
            "a b",
            "a%2Fb",
        ] {
            assert!(!is_safe_resource_id(&of(bad)), "{bad}");
        }
    }

    #[test]
    fn plain_words_for_operations() {
        assert_eq!(describe("SecretGet"), "Viewed secret value");
        assert_eq!(describe("KeyRotate"), "Rotated key");
        assert_eq!(describe("KeyRotationPolicyGet"), "Key rotation policy get");
    }

    #[test]
    fn one_rule_for_every_outcome() {
        use Outcome::*;
        let cases: &[(Option<u16>, &str, &str, Outcome)] = &[
            // Numeric status, any signature.
            (Some(200), "OK", "Success", Allowed),
            (Some(201), "Created", "Success", Allowed),
            (Some(202), "Accepted", "Success", Accepted),
            (Some(204), "NoContent", "Success", Allowed),
            (Some(401), "Unauthorized", "Failure", Refused),
            (Some(403), "Forbidden", "Failure", Refused),
            (Some(404), "NotFound", "Failure", Failed),
            (Some(409), "Conflict", "Failure", Failed),
            (Some(429), "TooManyRequests", "Failure", Failed),
            (Some(500), "InternalServerError", "Failure", Failed),
            (Some(503), "ServiceUnavailable", "Failure", Failed),
            // Conflicting fields: the numeric status wins.
            (Some(403), "OK", "Success", Refused),
            (Some(202), "Forbidden", "Failure", Accepted),
            (Some(500), "OK", "Success", Failed),
            // A status no rule knows is unknown, whatever the text says.
            (Some(102), "OK", "Success", Unknown),
            (Some(302), "Forbidden", "", Unknown),
            // No status: a signature that is a number counts as one.
            (None, "202", "", Accepted),
            (None, "204", "", Allowed),
            (None, "403", "Success", Refused),
            (None, "429", "", Failed),
            // No status: known signatures, any case.
            (None, "OK", "", Allowed),
            (None, "ok", "", Allowed),
            (None, "Created", "", Allowed),
            (None, "Accepted", "", Accepted),
            (None, "NoContent", "", Allowed),
            (None, "Forbidden", "", Refused),
            (None, "Unauthorized", "", Refused),
            // No status: a signature that is known wins over ResultType.
            (None, "Forbidden", "Success", Refused),
            (None, "Accepted", "Failure", Accepted),
            // Then ResultType Success.
            (None, "", "Success", Allowed),
            (None, "SomethingNew", "Success", Allowed),
            // Absent or unrecognised stays unknown, never refused.
            (None, "", "", Unknown),
            (None, "  ", "", Unknown),
            (None, "SomethingNew", "", Unknown),
            (None, "SomethingNew", "Failure", Unknown),
        ];
        for (status, sig, rt, want) in cases {
            assert_eq!(
                Outcome::of(*status, sig, rt),
                *want,
                "{status:?} {sig} {rt}"
            );
        }
        assert!(Accepted.went_through() && Allowed.went_through());
        assert!(!Refused.went_through() && !Failed.went_through() && !Unknown.went_through());
    }

    /// The reports' KQL is built from the same lists as [`Outcome::of`],
    /// in the same order: status first, then the signature, then ResultType.
    #[test]
    fn outcome_kql_follows_the_same_rule() {
        let k = outcome_kql();
        let at = |needle: &str| k.find(needle).unwrap_or_else(|| panic!("{needle} in {k}"));
        assert!(
            k.contains("coalesce(Status, toint(tostring(column_ifexists('ResultSignature', ''))))")
        );
        assert!(
            at("ResultCode == 202, 'accepted'") < at("ResultCode between (200 .. 299), 'allowed'")
        );
        assert!(
            at("ResultCode in (401, 403), 'refused'")
                < at("ResultCode between (400 .. 599), 'failed'")
        );
        assert!(at("isnotnull(ResultCode), 'unknown'") < at("in~ ('Accepted'), 'accepted'"));
        assert!(k.contains("in~ ('OK', 'Created', 'NoContent'), 'allowed'"));
        assert!(k.contains("in~ ('Forbidden', 'Unauthorized'), 'refused'"));
        assert!(at("in~ ('Forbidden', 'Unauthorized'), 'refused'") < at("=~ 'Success', 'allowed'"));
        assert!(k.trim_end().ends_with("'unknown')"));
        for o in [
            Outcome::Allowed,
            Outcome::Accepted,
            Outcome::Refused,
            Outcome::Failed,
            Outcome::Unknown,
        ] {
            assert!(k.contains(&format!("'{}'", o.kql())), "{o:?}");
        }
    }

    #[test]
    fn a_person_is_found_by_object_id_as_well_as_by_what_is_shown() {
        let id = "aaaaaaaa-0000-0000-0000-000000000001";
        let q = AuditQuery::new("kv-test", Range::Day, "", "", id).unwrap();
        for table in [true, false] {
            let k = q.kql(table);
            let at = |s: &str| k.find(s).unwrap_or_else(|| panic!("{s} in {k}"));
            let filter = format!("| where isempty(who) or {WHO_MATCHES_KQL}\n");
            // `ObjectId` is a column until the projection drops it.
            assert!(at("| extend ObjectId = ") < at(&filter));
            assert!(at(&filter) < at("| project "));
        }
    }

    #[test]
    fn kql_reads_the_status_and_result_type_of_both_tables() {
        let q = AuditQuery::new("kv-test", Range::Day, "", "", "").unwrap();
        let rs = q.kql(true);
        assert!(
            rs.contains("| extend Status = toint(column_ifexists('HttpStatusCode', int(null)))")
        );
        let d = q.kql(false);
        assert!(
            d.contains("| extend Status = toint(column_ifexists('httpStatusCode_d', real(null)))")
        );
        for k in [rs, d] {
            assert!(
                k.contains(", Status, ResultType = tostring(column_ifexists('ResultType', ''))")
            );
        }
    }

    #[test]
    fn reads_the_status_as_a_number_or_text() {
        assert_eq!(status(Some(&serde_json::json!(202))), Some(202));
        assert_eq!(status(Some(&serde_json::json!(202.0))), Some(202));
        assert_eq!(status(Some(&serde_json::json!("202"))), Some(202));
        assert_eq!(status(Some(&serde_json::json!(" 403 "))), Some(403));
        assert_eq!(status(Some(&serde_json::json!(null))), None);
        assert_eq!(status(Some(&serde_json::json!(""))), None);
        assert_eq!(status(Some(&serde_json::json!(70000))), None);
        assert_eq!(status(None), None);
    }

    #[test]
    fn parses_query_results() {
        let r: QueryResult = serde_json::from_value(serde_json::json!({"tables": [{
            "name": "PrimaryResult",
            "columns": [{"name": "TimeGenerated"}, {"name": "Who"}, {"name": "OperationName"}, {"name": "Item"}, {"name": "ResultSignature"}, {"name": "CallerIpAddress"}],
            "rows": [["2026-11-09T10:00:00Z", "alex@example.com", "SecretGet", "db-password", "OK", "203.0.113.5"]]
        }]}))
        .unwrap();
        let e = parse_events(r).events;
        assert_eq!(e[0].who, "alex@example.com");
        assert_eq!(e[0].operation, "SecretGet");
        assert_eq!((e[0].status, e[0].outcome()), (None, Outcome::Allowed));

        // A certificate create, as Key Vault logs it: queued, not refused.
        let r: QueryResult = serde_json::from_value(serde_json::json!({"tables": [{
            "columns": [{"name": "TimeGenerated"}, {"name": "Who"}, {"name": "OperationName"}, {"name": "Item"}, {"name": "ResultSignature"}, {"name": "CallerIpAddress"}, {"name": "Status"}, {"name": "ResultType"}],
            "rows": [["2026-11-17T03:12:45Z", "alex@example.com", "CertificateCreate", "web-tls", "Accepted", "203.0.113.5", 202, "Success"]]
        }]}))
        .unwrap();
        let e = parse_events(r).events;
        assert_eq!(e[0].status, Some(202));
        assert_eq!(e[0].result_type, "Success");
        assert_eq!(e[0].outcome(), Outcome::Accepted);
    }

    #[test]
    fn copies_in_another_workspace_are_dropped_and_repeats_in_one_kept() {
        let all = without_copies(vec![vec!["a", "b", "b"], vec!["b", "a", "c"]]);
        assert_eq!(all, ["a", "b", "b", "c"]);
        assert_eq!(without_copies(vec![vec!["a", "a"]]), ["a", "a"]);
    }

    #[test]
    fn malformed_summary_is_neither_a_quiet_log_nor_a_blank_event() {
        use serde_json::json;
        for count in [
            json!(null),
            json!(-1),
            json!(""),
            json!("oops"),
            json!(1.5),
            json!(false),
        ] {
            let result = serde_json::from_value(json!({"tables":[{
                "columns":[{"name":"OperationName"},{"name":"VaultEvents"},{"name":"Oldest"}],
                "rows":[["SecretGet",null,null],[null,count,"2026-11-10"]]
            }]}))
            .unwrap();
            let log = parse_events(result);
            assert!(log.partial);
            assert_eq!(log.events.len(), 1);
            assert_eq!(log.events[0].operation, "SecretGet");
        }
    }
}
