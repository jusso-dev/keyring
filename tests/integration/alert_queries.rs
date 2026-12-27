//! The access alert template (`infra/alerts/access.bicep`) queries the same
//! audit logs as Keyring's audit view. These tests fail when the two drift
//! apart: an operation name the audit view doesn't know, or a column read
//! differently from `src/azure/audit.rs`. They read the files at build time,
//! so they need no network and no Azure.

use keyring::azure::audit::{AuditQuery, OPERATIONS, Range};

const TEMPLATE: &str = include_str!("../../infra/alerts/access.bicep");

/// The text of a `var name = '''...'''` block in the template.
fn block(name: &str) -> &'static str {
    let start = format!("var {name} = '''\n");
    let from = TEMPLATE
        .find(&start)
        .unwrap_or_else(|| panic!("access.bicep has no {name}"))
        + start.len();
    let len = TEMPLATE[from..].find("'''").expect("block is closed");
    &TEMPLATE[from..from + len]
}

/// Every `'Name'` inside `OperationName in (...)` or `!in (...)`.
fn operations_in(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let text = text.replace(" !in (", " in (");
    for part in text.split("OperationName in (").skip(1) {
        let list = &part[..part.find(')').expect("list is closed")];
        for name in list.split(',') {
            out.push(name.trim().trim_matches('\'').to_owned());
        }
    }
    out
}

/// Every column named through `column_ifexists('Name'`.
fn optional_columns(text: &str) -> Vec<String> {
    text.split("column_ifexists('")
        .skip(1)
        .map(|s| s[..s.find('\'').expect("name is closed")].to_owned())
        .collect()
}

/// Lines with runs of spaces collapsed, so indentation doesn't matter.
fn squash(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn audit_kql(resource_specific: bool) -> String {
    AuditQuery::new("kv-test", Range::Day, "", "", "")
        .expect("valid filter")
        .kql(resource_specific)
}

#[test]
fn template_operations_are_ones_the_audit_view_knows() {
    let ops: Vec<String> = ["readsQuery", "purgeQuery"]
        .iter()
        .flat_map(|b| operations_in(block(b)))
        .collect();
    assert_eq!(
        ops,
        [
            "SecretGet",
            "CertificateGet",
            "SecretBackup",
            "CertificateBackup",
            "SecretPurge",
            "CertificatePurge",
            "KeyPurge"
        ]
    );
    for op in &ops {
        assert!(
            OPERATIONS.iter().any(|(known, _)| known == op),
            "{op} is in access.bicep but not in audit::OPERATIONS"
        );
    }
}

#[test]
fn template_reads_columns_the_way_the_audit_view_does() {
    // The status code is only used by the alert, so it is the one column
    // the audit view doesn't read.
    for (name, resource_specific, status_column) in [
        ("diagnosticsSource", false, "httpStatusCode_d"),
        ("resourceSpecificSource", true, "HttpStatusCode"),
    ] {
        let template = block(name);
        let audit = audit_kql(resource_specific);
        let audit_columns = optional_columns(&audit);
        for column in optional_columns(template) {
            assert!(
                column == status_column || audit_columns.contains(&column),
                "{name} reads {column}, which src/azure/audit.rs doesn't"
            );
        }
        // Table, vault filter, item, who and caller IP lines match exactly.
        let squashed_audit = squash(&audit);
        for line in template.split("\n| ") {
            let line = squash(line);
            // Nor does it go by when a row arrived: see the next test.
            if line.contains("Status") || line.contains("ingestion_time") {
                continue;
            }
            assert!(
                squashed_audit.contains(&line),
                "{name} line differs from src/azure/audit.rs: {line}"
            );
        }
    }
}

/// The lists that Keyring's own pages ask for aren't somebody trying names.
#[test]
fn a_refused_list_is_no_refusal_to_count() {
    let lists = operations_in(block("refusedQuery"));
    assert_eq!(lists, ["SecretList", "CertificateList", "KeyList"]);
    for op in &lists {
        assert!(OPERATIONS.iter().any(|(known, _)| known == op), "{op}");
    }
    assert!(block("refusedQuery").contains("| where OperationName !in ("));
}

/// An Azure SDK first asks without a token, and Key Vault logs the 401. An
/// alert for it would name nobody, beside the one for the read itself.
#[test]
fn a_request_with_no_token_is_neither_a_read_nor_a_purge() {
    for name in ["readsQuery", "purgeQuery"] {
        assert!(
            block(name).contains("| where isnotempty(Who) or Status != 401\n"),
            "{name}"
        );
    }
    // The refusal rule counts 403 only.
    assert!(block("refusedQuery").starts_with("| where Status == 403\n"));
}

/// Key Vault's log takes minutes to reach the workspace, so a rule that went
/// by the time of the event would miss what arrived after it ran.
#[test]
fn every_rule_goes_by_when_a_row_arrived() {
    for name in ["diagnosticsSource", "resourceSpecificSource"] {
        let second = block(name).lines().nth(1).unwrap();
        assert_eq!(second, "| where ingestion_time() > ago(ARRIVED)", "{name}");
    }
    let queries: Vec<&str> = TEMPLATE
        .lines()
        .filter(|l| l.trim_start().starts_with("query: '"))
        .collect();
    assert_eq!(queries.len(), 3);
    for q in queries {
        assert!(
            q.contains("${sinceLastRun}") || q.contains("${lastQuarterHour}"),
            "{q}"
        );
    }
    // Longer than any of the evaluationFrequency values.
    assert!(TEMPLATE.contains("var lookBack = 'PT2H'\n"));
    assert!(TEMPLATE.contains("      windowSize: lookBack\n"));
    // Azure Monitor takes no ingestion_time() in a rule that runs each minute.
    assert!(!TEMPLATE.contains("'PT1M'"));
}

#[test]
fn template_projects_the_audit_view_columns() {
    let project = "| project TimeGenerated, Who, OperationName, Item, ResultSignature = tostring(column_ifexists(\\'ResultSignature\\', \\'\\')), CallerIpAddress = Client";
    assert!(
        TEMPLATE.contains(project),
        "access.bicep should project the same columns as the audit view"
    );
    let audit = audit_kql(true).replace('\'', "\\'");
    assert!(audit.contains(project));
}

#[test]
fn template_puts_names_into_kql_only_as_json() {
    // Names reach the query only through dynamic(...) built with string(),
    // so a name can't end a literal and add query text.
    assert!(
        TEMPLATE.contains("var vaultLiteral = 'tostring(dynamic(${string(vaultNameList)})[0])'")
    );
    assert!(TEMPLATE.contains("var namesLiteral = 'dynamic(${string(watchedSecretNames)})'"));
    for (i, line) in TEMPLATE.lines().enumerate() {
        if line.contains("query:") || line.starts_with("var ") {
            assert!(
                !line.contains("${vaultName}") && !line.contains("${watchedSecretNames"),
                "line {} puts a raw parameter into KQL",
                i + 1
            );
        }
    }
}

/// Azure Linux's own firewall lets in SSH and nothing else, whatever the
/// network security group says, so everything that sets a VM up opens
/// Keyring's port in it.
#[test]
fn every_vm_opens_the_port_in_its_own_firewall() {
    let packer = include_str!("../../infra/vm/packer/keyring.pkr.hcl");
    let rule = "-A INPUT -p tcp -m tcp --dport 3000 -j ACCEPT";
    for (name, text) in [
        ("keyring.pkr.hcl", packer),
        ("main.bicep", include_str!("../../infra/vm/main.bicep")),
        (
            "cloud-init.yaml",
            include_str!("../../infra/vm/cloud-init.yaml"),
        ),
        (
            "main.tf",
            include_str!("../../infra/terraform/stacks/vm/main.tf"),
        ),
    ] {
        assert!(text.contains(rule), "{name}");
        assert!(text.contains("/etc/systemd/scripts/ip4save"), "{name}");
    }
    // Two paths Azure Linux 3 doesn't have.
    assert!(!packer.contains("/usr/sbin/waagent") && !packer.contains("sshd_config.d"));
}
