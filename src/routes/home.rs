use std::time::Duration;

use askama::Template;
use axum::extract::State;
use axum::response::Html;

use crate::AppState;
use crate::auth::CurrentSession;
use crate::azure::fanout::Limits;
use crate::azure::{AzureError, vaults};
use crate::executive::{OrgSnapshot, ReportScope};
use crate::routes::assets::render;
use crate::routes::reports::load_org_snapshot;
use crate::routes::shell::{Section, Shell};

/// Maximum time Home will wait for the live organisation snapshot before
/// rendering the navigation shell without charts. Shorter than the 60-second
/// report fan-out deadline and covers the list of vaults as well.
const HOME_SNAPSHOT_TIMEOUT: Duration = Duration::from_secs(12);

/// How long Home waits for one vault, and for all of them. A few behind a
/// network that never answers are said to be unread, and the rest are shown:
/// waiting out [`HOME_SNAPSHOT_TIMEOUT`] would show none, each time.
const HOME_VAULT_TIMEOUT: Duration = Duration::from_secs(4);
const HOME_VAULTS_DEADLINE: Duration = Duration::from_secs(9);
const _: () = assert!(HOME_VAULTS_DEADLINE.as_secs() < HOME_SNAPSHOT_TIMEOUT.as_secs());

#[derive(Template)]
#[template(path = "home.html")]
struct HomePage {
    shell: Shell,
    allow_purge: bool,
    snapshot: Option<OrgSnapshot>,
    /// Why there is no summary, when that's because it couldn't be read. A
    /// person who can see no vaults gets none and no reason.
    no_summary: Option<&'static str>,
}

pub(super) async fn index(
    State(state): State<AppState>,
    session: CurrentSession,
    shell: Shell,
) -> Html<String> {
    // Load live organisation-wide metadata stats for the signed-in user.
    // Bounded by `HOME_SNAPSHOT_TIMEOUT` so stalled private vaults never hold
    // up the Home page; errors and timeouts are logged before degrading.
    let (snapshot, no_summary) = match tokio::time::timeout(HOME_SNAPSHOT_TIMEOUT, async {
        let url = &state.config.management_url;
        let vaults = vaults::recent_vaults(&state.azure, &session.0, url, "").await?;
        let limits = Limits {
            vault_timeout: state.fanout.vault_timeout.min(HOME_VAULT_TIMEOUT),
            deadline: state.fanout.deadline.min(HOME_VAULTS_DEADLINE),
            ..state.fanout
        };
        Ok::<_, AzureError>(
            load_org_snapshot(&state, &session, ReportScope::All, &vaults, limits).await,
        )
    })
    .await
    {
        Ok(Ok(snap)) => (Some(snap).filter(OrgSnapshot::has_vaults), None),
        Ok(Err(err)) => {
            tracing::warn!(error = %err, "home organisation snapshot failed; rendering without dashboard");
            (None, Some("Keyring couldn't read your vaults from Azure"))
        }
        Err(_) => {
            tracing::warn!(
                timeout_secs = HOME_SNAPSHOT_TIMEOUT.as_secs(),
                "home organisation snapshot timed out; rendering without dashboard"
            );
            (None, Some("Azure took too long to answer"))
        }
    };

    render(&HomePage {
        shell: shell.at(Section::Home),
        allow_purge: state.config.allow_purge,
        snapshot,
        no_summary,
    })
}
