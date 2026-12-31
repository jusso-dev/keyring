//! What every page with a filter form promises: the filter you set is still
//! there on the page you get, nothing else in the form has changed, and
//! **Clear** is offered when there is something to clear, and clears it.

use axum::http::StatusCode;

use crate::bug_history_props::Rng;
use crate::route_sweep::{fill, routes};
use crate::support::{self, browser};

const TYPED: &str = "zz9";
const WORKSPACE: &str = "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg/providers/Microsoft.OperationalInsights/workspaces/law";

/// Where the page's **Clear** link goes.
fn clear(html: &str) -> Option<String> {
    let end = html.find(">Clear</a>")?;
    let from = html[..end].rfind("href=\"").unwrap() + 6;
    Some(html[from..end - 1].replace("&#38;", "&"))
}

#[tokio::test]
async fn a_filter_stays_in_its_form_until_cleared() {
    let w = support::world_with(&[
        ("KEYRING_SHARING", "true"),
        ("KEYRING_AUDIT_WORKSPACE_ID", WORKSPACE),
    ])
    .await;
    let w = crate::hardening::seed(w).await;
    *w.arm.state.vaults.lock().unwrap() = vec![support::vault_row("kv-test", "sub-a", true)];
    let (mut pages, mut tried) = (0, 0);
    for (pattern, get, _) in routes() {
        // Not a page, and not text either.
        let file = pattern.ends_with("/cer");
        if !get || file {
            continue;
        }
        let page = fill(&mut Rng::from_env(1), &pattern, true);
        let (status, html) = w.page(&page).await;
        if status != StatusCode::OK {
            continue;
        }
        for form in browser::filter_forms(&html, TYPED) {
            pages += 1;
            let browser::FilterForm {
                action,
                fields,
                now: before,
            } = form;
            let filled = |html: &str| {
                browser::filter_forms(html, TYPED)
                    .into_iter()
                    .find(|f| f.action == action)
                    .unwrap_or_else(|| panic!("{action} lost its filters"))
                    .now
            };
            assert_eq!(clear(&html), None, "{page}: nothing to clear");
            let mut has_clear = None;
            for (name, picks) in &fields {
                for pick in picks {
                    let same = (name.clone(), pick.clone());
                    if before.contains(&same) {
                        continue;
                    }
                    tried += 1;
                    let query = body_of(&[(name, pick)]);
                    let url = format!("{action}?{query}");
                    let (status, html) = w.page(&url).await;
                    assert_eq!(status, StatusCode::OK, "{url}");
                    let after = filled(&html);
                    assert!(after.contains(&same), "{url} lost it: {after:?}");
                    let others = |all: &[(String, String)]| -> Vec<(String, String)> {
                        all.iter().filter(|(k, _)| k != name).cloned().collect()
                    };
                    assert_eq!(others(&after), others(&before), "{url}: the rest");
                    let link = clear(&html);
                    assert_eq!(
                        *has_clear.get_or_insert(link.is_some()),
                        link.is_some(),
                        "{url}: Clear for some filters only"
                    );
                    if let Some(link) = link {
                        let (_, html) = w.page(&link).await;
                        let cleared = filled(&html);
                        assert_eq!(cleared, before, "{url}: Clear goes to {link}");
                    }
                }
            }
        }
    }
    println!("{pages} forms, {tried} filters");
    assert!(pages >= 12 && tried >= 60, "{pages} forms, {tried} filters");
}

fn body_of(pairs: &[(&str, &str)]) -> String {
    url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs(pairs)
        .finish()
}

#[tokio::test]
async fn closed_filters_let_the_server_validate_days_and_focus_the_error() {
    let w = support::world().await;
    w.kv.state.put("example", "demo");
    for (days, invalid) in [("++2+", false), ("7d", true), ("0", true)] {
        let (_, html) = w.page(&format!("/v/kv-test/secrets?older={days}")).await;
        let element = |marker: &str| {
            html.split('<')
                .find(|e| e.contains(marker))
                .unwrap()
                .split('>')
                .next()
                .unwrap()
        };
        let form = element("data-live-filter=\"secret-table\"");
        assert!(
            form.contains("novalidate"),
            "a hidden field can block Apply"
        );
        let field = element("id=\"older\"");
        assert_eq!(field.contains("autofocus"), invalid);
        assert_eq!(html.contains("id=\"older-error\""), invalid);
        assert_eq!(html.contains("Not changed in over 2 days"), !invalid);
    }
}

#[tokio::test]
async fn secondary_filter_links_keep_the_other_fields_and_drop_invalid_days() {
    let w = support::world().await;
    w.kv.state.put("example", "demo");
    let path = "/v/kv-test/secrets";
    let page =
        |days: &str| format!("{path}?q=example&show=disabled&tag=team%3Da%26b&mine=1&older={days}");
    for (days, count) in [("1", 3), ("01", 3), ("30", 3), ("0", 2), ("abc", 2)] {
        let (status, html) = w.page(&page(days)).await;
        assert_eq!(status, StatusCode::OK);
        assert!(html.contains(&format!("class=\"filter-count\">{count}</span>")));
        assert_eq!(html.contains("class=\"filter-more\" open"), count == 2);
        assert_eq!(html.contains("id=\"older-error\""), count == 2);
        let links = html
            .split_once("class=\"filter-chips\">")
            .unwrap()
            .1
            .split_once("</div>")
            .unwrap()
            .0;
        if count == 3 {
            let elapsed = if days == "30" { "30 days" } else { "1 day" };
            assert!(links.contains(&format!("Not changed in over {elapsed} ")));
        }
        let queries: Vec<_> = links
            .split("href=\"?")
            .skip(1)
            .map(|a| a.split('"').next().unwrap().replace("&#38;", "&"))
            .collect();
        assert_eq!(queries.len(), count);
        assert!(html.contains("<summary id=\"filter-options\">"));
        assert!(html.contains("</span> <span class=\"filter-date-error\">Check date"));
        for q in &queries {
            let q = q
                .strip_suffix("#filter-options")
                .expect("return focus to Filter");
            assert!(q.starts_with("q=example&show=disabled&"));
            assert!(!q.contains("older=") || (count == 3 && q.contains(&format!("older={days}"))));
        }
        assert_eq!(
            queries
                .iter()
                .filter(|q| q.contains("tag=team%3Da%26b"))
                .count(),
            count - 1
        );
        assert_eq!(
            queries.iter().filter(|q| q.contains("mine=1")).count(),
            count - 1
        );
    }
}
