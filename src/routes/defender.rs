//! Defender alerts: Microsoft Defender for Key Vault's plan on each
//! subscription the person's vaults are in, and its alerts on Key Vaults,
//! with a CSV. Read-only, from Resource Graph, as the signed-in person.

use std::collections::{BTreeMap, HashMap};

use askama::Template;
use axum::extract::{Query, State};
use axum::response::IntoResponse;
use serde::Deserialize;

use crate::AppState;
use crate::auth::CurrentSession;
use crate::azure::AzureError;
use crate::azure::defender as azure_defender;
use crate::azure::vaults::{self, Vault};
use crate::defender::{
    ALERT_DAYS, Alert, Defender, MAX_ALERTS, PlanState, Severity, SeverityCounts, not_read_row,
    note_row, to_csv,
};
use crate::routes::assets::render;
use crate::routes::error::{Need, PageError, PageResult, Problem};
use crate::routes::shell::{Section, Shell};

#[derive(Debug, Default, Deserialize, Clone)]
pub(super) struct DefenderFilter {
    /// One vault, or empty for all.
    #[serde(default)]
    pub vault: String,
    /// A severity slug, or empty for all.
    #[serde(default)]
    pub severity: String,
    /// `open` (the default), or `all` to include resolved and dismissed.
    #[serde(default)]
    pub status: String,
}

impl DefenderFilter {
    fn known(mut self) -> Self {
        super::expiry::only_known(&mut self.severity, &Severity::ALL.map(Severity::slug));
        self
    }

    /// Fewer alerts are listed than the count above them is of.
    fn narrows(&self) -> bool {
        !self.vault.is_empty() || !self.severity.is_empty()
    }

    fn all_statuses(&self) -> bool {
        self.status == "all"
    }

    fn unknown_vault(&self, vaults: &[Vault]) -> bool {
        !self.vault.is_empty()
            && !vaults
                .iter()
                .any(|v| v.name.eq_ignore_ascii_case(&self.vault))
    }

    fn matches(&self, a: &Alert) -> bool {
        (self.all_statuses() || a.status.is_open())
            && (self.severity.is_empty()
                || a.severity.slug() == self.severity
                // Counted as informational, so found with those.
                || (a.severity == Severity::Unknown
                    && self.severity == Severity::Informational.slug()))
            && (self.vault.is_empty()
                || a.vault
                    .as_deref()
                    .is_some_and(|v| v.eq_ignore_ascii_case(&self.vault)))
    }

    fn query(&self) -> String {
        let enc = crate::auth::return_to::encode;
        format!(
            "vault={}&severity={}&status={}",
            enc(&self.vault),
            enc(&self.severity),
            enc(&self.status)
        )
    }
}

/// One subscription's plan, for the coverage table.
pub(super) struct PlanRow {
    pub subscription: String,
    pub vaults: usize,
    pub plan: PlanState,
}

pub(super) struct AlertRow {
    pub alert: Alert,
    /// The vault, if the person can see it, so the name can be a link.
    pub vault_link: Option<String>,
    pub subscription: String,
}

struct Loaded {
    defender: Defender,
    vaults: Vec<Vault>,
    sub_names: HashMap<String, String>,
}

async fn load(state: &AppState, session: &CurrentSession) -> Result<Loaded, AzureError> {
    let (vault_list, defender) = tokio::join!(
        vaults::list_vaults(&state.azure, &session.0, &state.config.management_url),
        azure_defender::read(&state.azure, &session.0, &state.config.management_url),
    );
    let vaults = vault_list?;
    let sub_names = vaults
        .iter()
        .map(|v| {
            (
                v.subscription_id.to_ascii_lowercase(),
                if v.subscription_name.is_empty() {
                    v.subscription_id.clone()
                } else {
                    v.subscription_name.clone()
                },
            )
        })
        .collect();
    Ok(Loaded {
        defender,
        vaults,
        sub_names,
    })
}

fn plan_rows(l: &Loaded) -> Vec<PlanRow> {
    let mut by_sub: BTreeMap<String, (String, usize)> = BTreeMap::new();
    for v in &l.vaults {
        let id = v.subscription_id.to_ascii_lowercase();
        let name = l.sub_names.get(&id).cloned().unwrap_or_else(|| id.clone());
        by_sub.entry(id).or_insert((name, 0)).1 += 1;
    }
    let mut rows: Vec<PlanRow> = by_sub
        .into_iter()
        .map(|(id, (subscription, vaults))| PlanRow {
            plan: l.defender.plan_for(&id),
            subscription,
            vaults,
        })
        .collect();
    rows.sort_by(|a, b| a.subscription.cmp(&b.subscription));
    rows
}

#[derive(Template)]
#[template(path = "defender.html")]
struct DefenderPage {
    shell: Shell,
    plans: Vec<PlanRow>,
    plans_error: Option<String>,
    alerts_error: Option<String>,
    rows: Vec<AlertRow>,
    open: SeverityCounts,
    plans_off: usize,
    plans_unknown: usize,
    vault_names: Vec<String>,
    severities: [Severity; 4],
    filter: DefenderFilter,
    csv_url: String,
    alert_days: u32,
    max_alerts: usize,
    capped: bool,
    open_capped: bool,
    any_alerts: bool,
    unknown_vault: bool,
}

impl DefenderPage {
    /// No open alert came back, and no subscription's plan could be read.
    fn open_unknown(&self) -> bool {
        self.open.total() == 0 && !self.plans.is_empty() && self.plans_unknown == self.plans.len()
    }
}

pub(super) async fn page(
    State(state): State<AppState>,
    session: CurrentSession,
    shell: Shell,
    Query(filter): Query<DefenderFilter>,
) -> PageResult {
    let filter = filter.known();
    let shell = shell.at(Section::Defender);
    let loaded = match load(&state, &session).await {
        Ok(l) => l,
        Err(e) => {
            return Err(PageError::new(
                shell,
                Problem::from_azure(&e, Need::ListVaults).returning_to("/defender"),
            )
            .into());
        }
    };
    let plans = plan_rows(&loaded);
    let visible: HashMap<String, String> = loaded
        .vaults
        .iter()
        .map(|v| (v.name.to_ascii_lowercase(), v.name.clone()))
        .collect();
    let mut vault_names: Vec<String> = visible.values().cloned().collect();
    vault_names.sort();
    // A vault that was deleted since may still have alerts to show.
    let unknown_vault = filter.unknown_vault(&loaded.vaults);
    let rows = match &loaded.defender.alerts {
        Ok(list) => list
            .iter()
            .filter(|a| filter.matches(a))
            .map(|a| AlertRow {
                vault_link: a.vault.as_ref().and_then(|v| visible.get(v).cloned()),
                subscription: loaded
                    .sub_names
                    .get(&a.subscription_id)
                    .cloned()
                    .unwrap_or_else(|| a.subscription_id.clone()),
                alert: a.clone(),
            })
            .collect(),
        Err(_) => Vec::new(),
    };
    Ok(render(&DefenderPage {
        plans_off: plans.iter().filter(|p| p.plan == PlanState::Off).count(),
        plans_unknown: plans
            .iter()
            .filter(|p| matches!(p.plan, PlanState::Unknown(_)))
            .count(),
        plans_error: loaded.defender.plans.as_ref().err().cloned(),
        alerts_error: loaded.defender.alerts.as_ref().err().cloned(),
        open: loaded.defender.open_counts(),
        csv_url: format!("/defender.csv?{}", filter.query()),
        shell,
        plans,
        rows,
        vault_names,
        severities: Severity::ALL,
        filter,
        alert_days: ALERT_DAYS,
        max_alerts: MAX_ALERTS,
        capped: loaded.defender.closed_capped(),
        open_capped: loaded.defender.too_many(),
        any_alerts: loaded
            .defender
            .alerts
            .as_ref()
            .is_ok_and(|list| !list.is_empty()),
        unknown_vault,
    })
    .into_response())
}

pub(super) async fn csv(
    State(state): State<AppState>,
    session: CurrentSession,
    shell: Shell,
    Query(filter): Query<DefenderFilter>,
) -> PageResult {
    let filter = filter.known();
    let loaded = match load(&state, &session).await {
        Ok(l) => l,
        Err(e) => {
            return Err(PageError::new(
                shell.at(Section::Defender),
                Problem::from_azure(&e, Need::ListVaults),
            )
            .into());
        }
    };
    let mut body =
        match &loaded.defender.alerts {
            Ok(list) => {
                let picked: Vec<Alert> =
                    list.iter().filter(|a| filter.matches(a)).cloned().collect();
                let mut out = to_csv(&picked, &loaded.sub_names);
                if loaded.defender.closed_capped() {
                    let missing = if filter.all_statuses() {
                        "More closed alerts may match."
                    } else {
                        "Closed alerts may be missing."
                    };
                    out.push_str(&note_row("CUT OFF", &format!(
                    "Only the first {MAX_ALERTS} alerts were read, open ones first. {missing}"
                )));
                }
                out
            }
            // The export says what it leaves out, so it can't pass for "no alerts".
            Err(why) if loaded.defender.too_many() => {
                to_csv(&[], &loaded.sub_names) + &note_row("CUT OFF", why)
            }
            Err(why) => to_csv(&[], &loaded.sub_names) + &not_read_row(why),
        };
    if filter.unknown_vault(&loaded.vaults) {
        body.push_str(&not_read_row(&format!(
            "Vault filter {} is not in the list of vaults you can see. Historical alerts may still name it.",
            crate::text::one_line(&filter.vault)
        )));
    }
    for p in plan_rows(&loaded) {
        match &p.plan {
            PlanState::On => {}
            PlanState::Off => body.push_str(&note_row(
                "DEFENDER OFF",
                &format!("No alerts are raised for the vaults in {}", p.subscription),
            )),
            PlanState::Unknown(why) => body.push_str(&not_read_row(&format!(
                "Defender plan for {}: {why}",
                p.subscription
            ))),
        }
    }
    Ok(crate::routes::forms::csv_response(
        "keyring-defender-alerts.csv",
        body,
    ))
}
