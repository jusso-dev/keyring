//! What certificates add to delete, recover and purge
//! ([`crate::routes::lifecycle::handlers`]).

use crate::AppState;
use crate::auth::CurrentSession;
use crate::routes::error::{Halt, Need};
use crate::routes::lifecycle::handlers::{Lifecycle, Stage};
use crate::routes::lifecycle::{Checked, Kind};
use crate::routes::shell::Shell;
use crate::routes::vault_ctx::azure_problem;

use super::api;

pub(crate) struct Certificates;

impl Lifecycle for Certificates {
    const KIND: Kind = Kind::Certificate;
    const READ: Need = Need::ReadCertificates;
    const MANAGE: Need = Need::ManageCertificates;

    /// Make sure there's something to delete before asking for the name.
    async fn check_delete(
        state: &AppState,
        session: &CurrentSession,
        vault: &str,
        name: &str,
        shell: Shell,
        stage: Stage,
    ) -> Result<(Shell, Checked), Halt> {
        match api(state, session, vault).get_cert(name, None).await {
            Ok(cert) => Ok((shell, Checked::of(&cert.attributes, cert.tags.as_ref()))),
            Err(e) if stage == Stage::Form => Err(azure_problem(
                shell,
                &e,
                Need::ReadCertificates,
                &Self::KIND.item_url(vault, name),
            )),
            // It is only read for the message.
            Err(_) => Ok((shell, Checked::default())),
        }
    }
}
