//! Continuous white-label executive client reports and org-wide stats loading.
//!
//! All routes here are read-only metadata views (no secret values, no private
//! keys, no stored state). White-label branding options ride in GET query
//! parameters so teams can bookmark and re-export client reports continuously.

use askama::Template;
use axum::extract::{Query, State};
use axum::http::header::{CONTENT_DISPOSITION, CONTENT_TYPE};
use axum::http::{HeaderValue, Method, StatusCode};
use axum::response::{IntoResponse, Response};
use serde::Deserialize;

use crate::AppState;
use crate::auth::CurrentSession;
use crate::azure::fanout::Limits;
use crate::azure::secrets::now_ts;
use crate::azure::vaults::{self, Vault, is_valid_vault_name};
use crate::environments::EnvLabel;
use crate::executive::{
    OrgSnapshot, ReportOptions, ReportScope, ReportTheme, default_period, format_generated_utc,
    safe_filename_slug, to_csv, to_json,
};
use crate::routes::assets::render;
use crate::routes::error::{Need, PageError, PageResult, Problem};
use crate::routes::every_vault::{self, MAX_VAULTS};
use crate::routes::secrets::reveal::no_store;
use crate::routes::shell::{Section, Shell};

/// Load an organisation-wide metadata snapshot for the signed-in user, of
/// `all_vaults`, the ones that they can see.
///
/// Reuses the session's short-lived metadata cache (`every_vault::read`).
/// Only names and properties are read, never secret values.
pub(crate) async fn load_org_snapshot(
    state: &AppState,
    session: &CurrentSession,
    scope: ReportScope,
    all_vaults: &[Vault],
    limits: Limits,
) -> OrgSnapshot {
    let now = now_ts();
    // Asked for production only, a vault nobody labelled would go missing
    // without a word.
    let left_out = all_vaults
        .iter()
        .filter(|v| is_valid_vault_name(&v.name) && !scope.matches_vault(v))
        .filter(|v| scope == ReportScope::Production && EnvLabel::of(v).is_empty())
        .count();
    let mut matching: Vec<_> = all_vaults
        .iter()
        .filter(|v| is_valid_vault_name(&v.name) && scope.matches_vault(v))
        .cloned()
        .collect();
    matching.sort_by(|a, b| a.name.cmp(&b.name));
    let visible = matching.len();
    matching.truncate(MAX_VAULTS);

    let wanted: Vec<String> = matching.iter().map(|v| v.name.clone()).collect();
    let lists = async {
        if wanted.is_empty() {
            crate::azure::fanout::Fanned {
                read: Vec::new(),
                skipped: Vec::new(),
            }
        } else {
            every_vault::read_within(state, session, wanted, limits).await
        }
    };
    let (read, defender) = tokio::join!(
        lists,
        crate::azure::defender::read(&state.azure, &session.0, &state.config.management_url),
    );
    let items: Vec<_> = read
        .read
        .iter()
        .flat_map(|(_, list)| list.iter())
        .filter(|i| !i.managed)
        .cloned()
        .collect();

    let mut snapshot = OrgSnapshot::build(
        &matching,
        &items,
        &read.skipped,
        visible,
        state.config.thresholds(),
        &defender,
        now,
    );
    // Alerts on vaults that this report was told to leave out aren't lost.
    if scope != ReportScope::All {
        snapshot.defender.open_elsewhere = 0;
    }
    snapshot.unlabelled_left_out = left_out;
    snapshot
}

#[derive(Debug, Default, Deserialize, Clone)]
pub(super) struct ReportQuery {
    #[serde(default)]
    pub client: String,
    #[serde(default)]
    pub title: String,
    #[serde(default)]
    pub prepared_by: String,
    #[serde(default)]
    pub period: String,
    #[serde(default)]
    pub theme: String,
    #[serde(default)]
    pub scope: String,
    #[serde(default)]
    pub white_label: String,
    #[serde(default)]
    pub charts: String,
    #[serde(default)]
    pub vaults: String,
    #[serde(default)]
    pub envs: String,
    #[serde(default)]
    pub actions: String,
    #[serde(default)]
    pub format: String,
    /// Present when the form has been submitted so unchecked checkboxes turn off.
    #[serde(default)]
    pub submitted: String,
}

impl ReportQuery {
    fn flag(&self, val: &str, default_when_fresh: bool) -> bool {
        if val == "1" || val == "on" || val.eq_ignore_ascii_case("true") {
            return true;
        }
        if val == "0" || val.eq_ignore_ascii_case("false") {
            return false;
        }
        if self.submitted == "1" {
            false
        } else {
            default_when_fresh
        }
    }

    fn options(&self, now: i64) -> ReportOptions {
        let def_period = default_period(now);
        ReportOptions {
            client_name: self.client.clone(),
            report_title: self.title.clone(),
            prepared_by: self.prepared_by.clone(),
            period: self.period.clone(),
            theme: ReportTheme::from_slug(&self.theme),
            scope: ReportScope::from_slug(&self.scope),
            white_label: self.flag(&self.white_label, false),
            include_charts: self.flag(&self.charts, true),
            include_vaults: self.flag(&self.vaults, true),
            include_environments: self.flag(&self.envs, true),
            include_actions: self.flag(&self.actions, true),
            this_month: false,
        }
        .cleaned(&def_period)
    }
}

#[derive(Template)]
#[template(path = "reports/executive.html")]
struct ExecutiveBuilderPage {
    shell: Shell,
    /// The period of a report that names none.
    this_month: String,
    opts: ReportOptions,
    snap: OrgSnapshot,
    continuous_url: String,
    themes: [ReportTheme; 6],
    scopes: [ReportScope; 3],
}

impl ExecutiveBuilderPage {
    fn is_theme(&self, t: &ReportTheme) -> bool {
        self.opts.theme == *t
    }

    fn is_scope(&self, s: &ReportScope) -> bool {
        self.opts.scope == *s
    }
}

#[derive(Template)]
#[template(path = "reports/export.html")]
struct StandaloneExportReport {
    opts: ReportOptions,
    snap: OrgSnapshot,
    generated_utc: String,
}

pub(super) async fn page(
    State(state): State<AppState>,
    session: CurrentSession,
    shell: Shell,
    Query(query): Query<ReportQuery>,
) -> PageResult {
    let shell = shell.at(Section::Reports);
    let now = now_ts();
    let opts = query.options(now);
    let url = &state.config.management_url;
    let vaults = match vaults::list_vaults(&state.azure, &session.0, url).await {
        Ok(v) => v,
        Err(e) => {
            return Err(PageError::new(
                shell,
                Problem::from_azure(&e, Need::ListVaults).returning_to("/reports/executive"),
            )
            .into());
        }
    };
    let snap = load_org_snapshot(&state, &session, opts.scope, &vaults, state.fanout).await;
    let continuous_url = format!(
        "{}/reports/executive?{}",
        state.config.base_url.trim_end_matches('/'),
        opts.query_string()
    );

    Ok(no_store(
        render(&ExecutiveBuilderPage {
            shell,
            this_month: default_period(now),
            opts,
            snap,
            continuous_url,
            themes: ReportTheme::ALL,
            scopes: [
                ReportScope::All,
                ReportScope::Production,
                ReportScope::NonProduction,
            ],
        })
        .into_response(),
    ))
}

pub(super) async fn export(
    method: Method,
    State(state): State<AppState>,
    session: CurrentSession,
    shell: Shell,
    Query(query): Query<ReportQuery>,
) -> PageResult {
    if method == Method::GET && query.format.trim().eq_ignore_ascii_case("csv") {
        crate::audit::set_action(crate::audit::Action::ExportCsv);
    }
    let shell = shell.at(Section::Reports);
    let now = now_ts();
    let opts = query.options(now);
    let url = &state.config.management_url;
    let vaults = match vaults::list_vaults(&state.azure, &session.0, url).await {
        Ok(v) => v,
        Err(e) => {
            return Err(PageError::new(
                shell,
                Problem::from_azure(&e, Need::ListVaults).returning_to("/reports/executive"),
            )
            .into());
        }
    };
    let snap = load_org_snapshot(&state, &session, opts.scope, &vaults, state.fanout).await;
    let generated_utc = format_generated_utc(now);
    let slug = safe_filename_slug(&opts.client_name, opts.white_label);

    match query.format.trim().to_ascii_lowercase().as_str() {
        "csv" => {
            let body = crate::marking::csv(to_csv(&snap, &opts, &generated_utc));
            let disp = format!("attachment; filename=\"{slug}-executive-report.csv\"");
            Ok(download_response("text/csv; charset=utf-8", &disp, body))
        }
        "json" => {
            let body = to_json(&snap, &opts, &generated_utc);
            let disp = format!("attachment; filename=\"{slug}-executive-report.json\"");
            Ok(download_response(
                "application/json; charset=utf-8",
                &disp,
                body,
            ))
        }
        _ => {
            let body = StandaloneExportReport {
                opts,
                snap,
                generated_utc,
            }
            .render()
            .expect("standalone executive report template renders");
            let disp = format!("attachment; filename=\"{slug}-executive-report.html\"");
            Ok(download_response("text/html; charset=utf-8", &disp, body))
        }
    }
}

fn download_response(content_type: &'static str, disposition: &str, body: String) -> Response {
    let mut res = (StatusCode::OK, body).into_response();
    res.headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static(content_type));
    if let Ok(val) = HeaderValue::from_str(disposition) {
        res.headers_mut().insert(CONTENT_DISPOSITION, val);
    }
    no_store(res)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Everything but the branding is in a report nobody has set up yet.
    /// Once the form is sent, a box counts only if it was ticked.
    #[test]
    fn each_box_turns_on_its_own_part() {
        let parts = |q: &ReportQuery| {
            let o = q.options(1_790_000_000);
            [
                o.white_label,
                o.include_charts,
                o.include_vaults,
                o.include_environments,
                o.include_actions,
            ]
        };
        assert_eq!(
            parts(&ReportQuery::default()),
            [false, true, true, true, true]
        );
        let sent = ReportQuery {
            submitted: "1".into(),
            ..ReportQuery::default()
        };
        assert_eq!(parts(&sent), [false; 5]);
        for part in 0..5 {
            for (value, on) in [
                ("1", true),
                ("on", true),
                ("True", true),
                ("0", false),
                ("False", false),
            ] {
                for submitted in ["", "1"] {
                    let mut q = ReportQuery {
                        submitted: submitted.into(),
                        ..ReportQuery::default()
                    };
                    let boxes = [
                        &mut q.white_label,
                        &mut q.charts,
                        &mut q.vaults,
                        &mut q.envs,
                        &mut q.actions,
                    ];
                    for (i, b) in boxes.into_iter().enumerate() {
                        *b = if (i == part) == on { "1" } else { "0" }.into();
                        if i == part {
                            *b = value.into();
                        }
                    }
                    let want: [bool; 5] = std::array::from_fn(|i| (i == part) == on);
                    assert_eq!(parts(&q), want, "{part} {value} {submitted}");
                }
            }
        }
    }
}
