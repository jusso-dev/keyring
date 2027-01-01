//! Consolidated integration test suite.
//!
//! All standard integration tests share one compiled binary and one copy of
//! `tests/support/`. Tests that install a process-wide `tracing` subscriber,
//! talk to a real Azure vault, drive screenshots, or run benchmarks stay in
//! their own binaries under `tests/`.

#[path = "../support/mod.rs"]
mod support;

mod access;
mod access_request;
mod access_review;
mod accessibility;
mod activity_emails;
mod age;
mod alert_queries;
mod at_once;
mod audit;
mod audit_across;
mod audit_keyring;
mod audit_sink;
mod audit_truth;
mod auth;
mod browser_accessibility;
mod bug_history_props;
mod bulk_changes;
mod certs_lifecycle;
mod certs_read;
mod certs_upload;
mod defender;
mod descriptions;
mod design;
mod docs;
mod environments;
mod eventgrid_webhook;
mod executive_reports;
mod expiry;
mod fault_sweep;
mod federated;
mod filters;
mod generator;
mod hardening;
mod hints;
mod keys;
mod long_day;
mod markings;
mod notify;
mod obo;
mod odd_answers;
mod one_line_rows;
mod owner_tags;
mod pages_agree;
mod password_policy;
mod pim;
mod pins;
mod pressed_twice;
mod program;
mod proxy;
mod reason;
mod reveal_limits;
mod roles_day;
mod rotation_tags;
mod route_sweep;
mod search;
mod secret_types;
mod secrets_copy;
mod secrets_delete;
mod secrets_edit;
mod secrets_import;
mod secrets_list;
mod secrets_reveal;
mod secrets_versions;
mod sentinel;
mod serve;
mod settings_together;
mod share;
mod shell;
mod smoke;
mod step_up;
mod tag_rows;
mod unread;
mod untouched_forms;
mod used_by;
mod vault_health;
mod vault_urls;
mod vaults;
mod vm_scripts;
