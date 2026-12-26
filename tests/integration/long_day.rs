//! A long day with two vaults: hundreds of random actions through Keyring's
//! own forms, one after another, and after each the vault holds exactly what
//! a plain model of it says. Nothing is lost from a secret's history, and
//! nothing changes that wasn't asked to. Then the same for keys and
//! certificates.

use std::collections::BTreeMap;

use crate::bug_history_props::Rng;
use crate::support::{self, World, browser::untouched_form, keyvault::KvState};
use std::sync::Arc;

const VAULTS: [&str; 2] = ["kv-test", "kv-two"];
/// In lower case, as the model has them. Key Vault takes a name in any case
/// and keeps the one it was made with, so people type them in all sorts.
const NAMES: [&str; 4] = ["alpha", "beta", "gamma-1", "d"];
const TYPES: [&str; 2] = ["text/plain", "application/json"];
const TAGS: [&str; 4] = ["env", "team", "Owner", "a=b"];

#[derive(Clone, Debug, Default, PartialEq)]
struct Version {
    value: String,
    content_type: String,
    tags: BTreeMap<String, String>,
    /// The day it expires, `2027-01-31`.
    expires: String,
    enabled: bool,
}

/// Each secret's versions, oldest first: the live ones and the deleted, by
/// name in lower case, and the name each was made with.
#[derive(Clone, Debug, Default, PartialEq)]
struct Model {
    live: BTreeMap<String, Vec<Version>>,
    deleted: BTreeMap<String, Vec<Version>>,
    own: BTreeMap<String, String>,
}

impl Model {
    /// The versions of the live secret `name`. If there is none yet, it is
    /// made with the name as it was `typed`.
    fn versions(&mut self, name: &str, typed: &str) -> &mut Vec<Version> {
        if !self.live.contains_key(name) {
            self.own.insert(name.into(), typed.into());
        }
        self.live.entry(name.into()).or_default()
    }

    /// The name as its pages have it.
    fn own<'a>(&'a self, name: &'a str) -> &'a str {
        self.own.get(name).map_or(name, String::as_str)
    }
}

/// `name` as somebody may type it.
fn any_case(r: &mut Rng, name: &str) -> String {
    match r.usize(3) {
        0 => name.to_uppercase(),
        1 => name[..1].to_uppercase() + &name[1..],
        _ => name.to_owned(),
    }
}

/// The tag that holds a reveal limit.
const LIMIT: &str = "keyring-reveal";

type Tags = BTreeMap<String, String>;

/// How strict a limit is: none of it, copy only, or no reveal at all.
fn strict(tags: &Tags) -> usize {
    match tags.get(LIMIT).map(String::as_str) {
        None => 0,
        Some("copy-only") => 1,
        Some(_) => 2,
    }
}

/// `tags` with the stricter of its own limit and that of `other`.
fn carry(mut tags: Tags, other: &Tags) -> Tags {
    if strict(other) > strict(&tags) {
        tags.insert(LIMIT.into(), other[LIMIT].clone());
    }
    tags
}

impl Version {
    /// What becomes of a secret given this from outside its own pages, by
    /// Set across environments or an import: what is given wins, what is
    /// left blank stays, and a disabled one stays disabled.
    fn over(self, now: Option<&Version>) -> Version {
        let Some(now) = now else { return self };
        let or = |a: String, b: &String| if a.is_empty() { b.clone() } else { a };
        let mut tags = now.tags.clone();
        tags.extend(self.tags);
        let tags = carry(tags, &now.tags);
        Version {
            value: self.value,
            content_type: or(self.content_type, &now.content_type),
            tags,
            expires: or(self.expires, &now.expires),
            enabled: self.enabled && now.enabled,
        }
    }
}

fn stored(kv: &KvState) -> Model {
    let plain = |s: &support::keyvault::StoredSecret| {
        s.versions
            .iter()
            .map(|v| Version {
                value: v.value.clone(),
                content_type: v.content_type.clone().unwrap_or_default(),
                tags: v.tags.clone(),
                expires: v.exp.map(keyring::dates::iso_date).unwrap_or_default(),
                enabled: v.enabled,
            })
            .collect()
    };
    let live = kv.secrets.lock().unwrap();
    let gone = kv.deleted.lock().unwrap();
    let mut m = Model::default();
    let live = live.iter().map(|(n, s)| (n, s, true));
    for (n, s, live) in live.chain(gone.iter().map(|(n, d)| (n, &d.secret, false))) {
        let low = n.to_lowercase();
        let twice = m.own.insert(low.clone(), n.clone());
        assert_eq!(twice, None, "one secret by two names: {n}");
        let there = if live { &mut m.live } else { &mut m.deleted };
        there.insert(low, plain(s));
    }
    m
}

type Form = Vec<(String, String)>;

fn put(form: &mut Form, field: &str, value: &str) {
    match form.iter_mut().find(|(k, _)| k == field) {
        Some((_, v)) => *v = value.to_owned(),
        None => form.push((field.to_owned(), value.to_owned())),
    }
}

/// The form token on a page of `vault`.
async fn token(w: &World, vault: &str) -> String {
    let (_, html) = w.page(&format!("/v/{vault}/secrets/-/new")).await;
    support::hidden_value(&html, "csrf").unwrap()
}

/// Post a form as a browser does, with the token that was on its page.
async fn send(w: &World, to: &str, form: &Form) -> (u16, String) {
    let mut form = form.clone();
    if !form.iter().any(|(k, _)| k == "csrf") {
        let vault = to.split('/').nth(2).unwrap();
        form.push(("csrf".into(), token(w, vault).await));
    }
    let body: String = url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs(&form)
        .finish();
    let req = axum::http::Request::post(to)
        .header("origin", "http://localhost:3000")
        .header("cookie", &w.cookie)
        .header("content-type", "application/x-www-form-urlencoded")
        .body(axum::body::Body::from(body))
        .unwrap();
    let res = tower::ServiceExt::oneshot(w.app.clone(), req)
        .await
        .unwrap();
    let status = res.status().as_u16();
    (status, support::body_text(res).await)
}

/// Fill in a tag row: change the tag if it is there, or use an empty row.
fn set_tag(form: &mut Form, name: &str, value: &str) {
    let rows = |f: &Form| -> Vec<(String, String)> {
        f.iter()
            .filter_map(|(k, v)| Some((k.strip_prefix("tag-name-")?.to_owned(), v.clone())))
            .collect()
    };
    let all = rows(form);
    let n = all
        .iter()
        .find(|(_, v)| v == name)
        .or_else(|| all.iter().find(|(_, v)| v.is_empty()))
        .map(|(n, _)| n.clone())
        .expect("an empty row");
    put(form, &format!("tag-name-{n}"), name);
    put(form, &format!("tag-value-{n}"), value);
}

/// One random change to the fields of a form about `now`, made to both.
fn change(r: &mut Rng, form: &mut Form, now: &mut Version) {
    match r.usize(7) {
        0 => {
            let (k, v) = (*r.pick(&TAGS), format!("v{}", r.usize(4)));
            set_tag(form, k, &v);
            now.tags.insert(k.into(), v);
        }
        1 => {
            if let Some(k) = now
                .tags
                .keys()
                .find(|k| *k != "description" && *k != LIMIT)
                .cloned()
            {
                let row = form
                    .iter()
                    .find_map(|(f, v)| (*v == k).then(|| f.strip_prefix("tag-name-")).flatten())
                    .unwrap()
                    .to_owned();
                put(form, &format!("tag-name-{row}"), "");
                put(form, &format!("tag-value-{row}"), "");
                now.tags.remove(&k);
            }
        }
        6 => {
            // Never looser: that asks for a reason and a fresh sign-in.
            let limits = ["copy-only", "none"];
            let limit = limits[r.usize(2).max(strict(&now.tags).saturating_sub(1))];
            put(form, "reveal", limit);
            now.tags.insert(LIMIT.into(), limit.into());
        }
        2 => {
            let note = format!("Note {} & <b>", r.usize(9));
            put(form, "description", &note);
            now.tags.insert("description".into(), note);
        }
        3 => {
            let day = keyring::azure::secrets::now_ts() + (30 + r.usize(300) as i64) * 86_400;
            now.expires = keyring::dates::iso_date(day);
            put(form, "expires", &now.expires);
        }
        4 => {
            now.content_type = (*r.pick(&TYPES)).into();
            put(form, "content_type", &now.content_type);
        }
        _ => {
            now.enabled = !now.enabled;
            form.retain(|(k, _)| k != "enabled");
            if now.enabled {
                put(form, "enabled", "on");
            }
        }
    }
}

/// Copy a secret to a name in either vault, with some of what it has.
/// What was done, if there was anything to press.
async fn copy(
    w: &World,
    r: &mut Rng,
    m: &mut [Model; 2],
    from: usize,
    name: &str,
) -> Option<String> {
    let (to, new_name) = (r.usize(2), *r.pick(&NAMES));
    let typed = any_case(r, new_name);
    let own = m[from].own(name).to_owned();
    let [ct, tags, dates, on] = [0; 4].map(|_| r.usize(4) > 0);
    let source = m[from].live[name].last().unwrap().clone();
    let mut review = format!(
        "/v/{}/secrets/{own}/copy/review?to_vault={}&to_name={typed}",
        VAULTS[from], VAULTS[to]
    );
    for (box_, ticked) in [
        ("content_type", ct),
        ("tags", tags),
        ("dates", dates),
        ("enabled", on),
    ] {
        if ticked {
            review += &format!("&{box_}=on");
        }
    }
    let (_, html) = w.page(&review).await;
    let action = format!("/v/{}/secrets/{own}/copy", VAULTS[from]);
    let can = source.enabled
        && strict(&source.tags) < 2
        && !m[to].deleted.contains_key(new_name)
        && (from, name) != (to, new_name);
    let said = format!("copy {from}/{own} to {to}/{typed}, {ct} {tags} {dates} {on}");
    assert_eq!(
        html.contains(&format!("action=\"{action}\"")),
        can,
        "{said}: {html}"
    );
    if !can {
        return None;
    }
    let (status, html) = send(w, &action, &untouched_form(&html, &action)).await;
    assert_eq!(status, 303, "{said}: {html}");
    let there = m[to].versions(new_name, &typed);
    let mut v = there.last().cloned().unwrap_or_default();
    v.value = source.value;
    v.enabled = on;
    if ct && !source.content_type.is_empty() {
        v.content_type = source.content_type;
    }
    let (theirs, ours) = (v.tags.clone(), source.tags);
    // The limit isn't one of the tags: it goes whatever is ticked.
    if tags && ours.keys().any(|k| k != LIMIT) {
        v.tags = ours.clone();
    }
    v.tags = carry(carry(v.tags, &theirs), &ours);
    if dates && !source.expires.is_empty() {
        v.expires = source.expires;
    }
    there.push(v);
    Some(said)
}

/// Set one name in one or both vaults at once.
async fn set_across(
    w: &World,
    r: &mut Rng,
    m: &mut [Model; 2],
    name: &str,
    made: &mut usize,
) -> Option<String> {
    let typed_name = any_case(r, name);
    let to = "/environments/set";
    let (_, html) = w
        .page(&format!(
            "{to}?vaults={}&name={typed_name}",
            VAULTS.join(",")
        ))
        .await;
    let mut form = untouched_form(&html, to);
    let mut typed = Version {
        enabled: true,
        ..Version::default()
    };
    change(r, &mut form, &mut typed);
    let mut said = format!("set across {typed_name}:");
    for n in 1..=2 {
        let vault = form
            .iter()
            .find(|(k, _)| *k == format!("env-vault-{n}"))
            .unwrap()
            .1
            .clone();
        let v = VAULTS.iter().position(|x| *x == vault).unwrap();
        // A try that can't work counts towards the ten in half a minute
        // after which Keyring makes the person wait, so not many of them.
        let skip = if m[v].deleted.contains_key(name) {
            6
        } else {
            1
        };
        if r.usize(7) < skip {
            continue;
        }
        *made += 1;
        let value = format!("value {made} <&\\\"'");
        put(&mut form, &format!("env-val-{n}"), &value);
        said += &format!(" {vault}");
        if m[v].deleted.contains_key(name) {
            continue;
        }
        let new = Version {
            value,
            ..typed.clone()
        };
        let there = m[v].versions(name, &typed_name);
        let new = new.over(there.last());
        there.push(new);
    }
    if !said.contains("kv-") {
        return None;
    }
    let (status, html) = send(w, to, &form).await;
    assert_eq!(status, 200, "{said}: {html}");
    assert!(html.contains("Results for"), "{said}: {html}");
    Some(said)
}

/// Import a CSV of one to three secrets into a vault.
async fn import(
    w: &World,
    r: &mut Rng,
    m: &mut Model,
    vault: &str,
    made: &mut usize,
) -> Option<String> {
    let mut csv = "name,value,content_type,expires,tags,description\n".to_owned();
    let mut said = format!("import into {vault}:");
    let mut any = false;
    for name in &NAMES {
        if r.usize(2) == 0 {
            continue;
        }
        let typed = any_case(r, name);
        *made += 1;
        let mut v = Version {
            value: format!("=value, {made}\nmore"),
            enabled: true,
            ..Version::default()
        };
        if r.usize(3) == 0 {
            v.content_type = (*r.pick(&TYPES)).into();
        }
        if r.usize(3) == 0 {
            let day = keyring::azure::secrets::now_ts() + (30 + r.usize(300) as i64) * 86_400;
            v.expires = keyring::dates::iso_date(day);
        }
        let mut tags = String::new();
        if r.usize(2) == 0 {
            v.tags.insert("team".into(), format!("i{}", r.usize(3)));
            tags = format!("team={}", v.tags["team"]);
        }
        let mut note = String::new();
        if r.usize(3) == 0 {
            note = format!("From a file {made}");
            v.tags.insert("description".into(), note.clone());
        }
        csv += &format!(
            "{typed},\"{}\",{},{},{tags},{note}\n",
            v.value, v.content_type, v.expires
        );
        said += &format!(" {typed}");
        if m.deleted.contains_key(*name) {
            continue;
        }
        any = true;
        let there = m.versions(name, &typed);
        let v = v.over(there.last());
        there.push(v);
    }
    if !said.contains(": ") {
        return None;
    }
    let base = format!("/v/{vault}/secrets/-/import");
    let file = support::Part::File("file", "secrets.csv", csv.as_bytes());
    let csrf = token(w, vault).await;
    let res = w.post_multipart_with_csrf(&csrf, &base, &[file]).await;
    let html = support::body_text(res).await;
    let to = format!("{base}/confirm");
    assert_eq!(
        html.contains(&format!("action=\"{to}\"")),
        any,
        "{said}: {html}"
    );
    if !any {
        return None;
    }
    let (status, html) = send(w, &to, &untouched_form(&html, &to)).await;
    assert_eq!(status, 200, "{said}: {html}");
    Some(said)
}

/// Expiry reads the lists that Keyring keeps for a minute, and drops at
/// every change: it has each secret there is in either vault, with the day
/// it expires, and none that has gone.
async fn on_expiry(w: &World, both: &[Model; 2], said: &str) {
    let (_, html) = w.page("/expiry").await;
    for (vault, m) in VAULTS.iter().zip(both) {
        for name in NAMES {
            let link = format!("href=\"/v/{vault}/secrets/{}\"", m.own(name));
            let row = html.split("<tr").find(|r| r.contains(&link));
            let now = m.live.get(name).and_then(|v| v.last());
            assert_eq!(row.is_some(), now.is_some(), "{said}: {vault} {name}");
            let (Some(row), Some(now)) = (row, now) else {
                continue;
            };
            let day = keyring::dates::parse_iso_date(&now.expires);
            let day = day.map_or("No expiry".into(), keyring::dates::format_date);
            assert!(row.contains(&day), "{said}: {vault} {name}: {day}: {row}");
            assert_eq!(row.contains(">Disabled<"), !now.enabled, "{said}: {row}");
        }
    }
}

#[tokio::test]
async fn a_long_day_leaves_what_the_model_says() {
    let mut did: BTreeMap<&str, usize> = BTreeMap::new();
    let mut r = Rng::from_env(0x5eed_0020);
    for day in 0..4 {
        let states: [Arc<KvState>; 2] = Default::default();
        let vaults = VAULTS.into_iter().zip(states.clone()).collect();
        let w = support::world_of_vaults_with(vaults, &[("KEYRING_ALLOW_PURGE", "true")]).await;
        let mut both = [Model::default(), Model::default()];
        let mut made = 0;
        let mut refused: BTreeMap<(usize, &str), usize> = BTreeMap::new();
        for step in 0..160 {
            let name = *r.pick(&NAMES);
            let at_vault = r.usize(2);
            let base = format!("/v/{}/secrets", VAULTS[at_vault]);
            // The three that write to more than one name or vault.
            let done = match r.usize(8) {
                0 if both[at_vault].live.contains_key(name) => {
                    ("copy", copy(&w, &mut r, &mut both, at_vault, name).await)
                }
                1 => (
                    "set across",
                    set_across(&w, &mut r, &mut both, name, &mut made).await,
                ),
                2 => {
                    let m = &mut both[at_vault];
                    (
                        "import",
                        import(&w, &mut r, m, VAULTS[at_vault], &mut made).await,
                    )
                }
                _ => ("", None),
            };
            if let (what, Some(said)) = done {
                *did.entry(what).or_default() += 1;
                for (kv, m) in states.iter().zip(&both) {
                    assert_eq!(stored(kv), *m, "day {day} step {step}: {said}");
                }
                on_expiry(&w, &both, &said).await;
                continue;
            } else if !done.0.is_empty() {
                continue;
            }
            let m = &mut both[at_vault];
            let kv = &states[at_vault];
            let own = m.own(name).to_owned();
            let at = format!("{base}/{own}");
            let typed = any_case(&mut r, name);
            let live = m.live.contains_key(name);
            let gone = m.deleted.contains_key(name);
            let mut value = || {
                made += 1;
                format!("value {made} <&\\\"'\nsecond line ")
            };
            // What was done, and whether it should have worked.
            let (what, to, form, works): (&str, String, Form, bool) = match r.usize(10) {
                0 | 1 => {
                    let to = format!("{base}/-/new");
                    let mut form = untouched_form(&w.page(&to).await.1, &to);
                    let mut v = Version {
                        value: value(),
                        enabled: true,
                        ..Default::default()
                    };
                    put(&mut form, "name", &typed);
                    put(&mut form, "value", &v.value);
                    change(&mut r, &mut form, &mut v);
                    let works = !live && !gone;
                    if !works {
                        // Not many, for the same reason.
                        let n = refused.entry((at_vault, name)).or_default();
                        *n += 1;
                        if *n > 4 {
                            continue;
                        }
                    }
                    if works {
                        m.versions(name, &typed).push(v);
                    }
                    ("create", to, form, works)
                }
                2 | 3 if live => {
                    let to = format!("{at}/value");
                    let mut form = untouched_form(&w.page(&to).await.1, &to);
                    let versions = m.live.get_mut(name).unwrap();
                    let mut v = versions.last().unwrap().clone();
                    v.value = value();
                    put(&mut form, "value", &v.value);
                    change(&mut r, &mut form, &mut v);
                    versions.push(v);
                    ("new value", to, form, true)
                }
                4 if live => {
                    let to = format!("{at}/edit");
                    let mut form = untouched_form(&w.page(&to).await.1, &to);
                    let v = m.live.get_mut(name).unwrap().last_mut().unwrap();
                    change(&mut r, &mut form, v);
                    ("edit", to, form, true)
                }
                5 if live => {
                    let v = m.live.get_mut(name).unwrap().last_mut().unwrap();
                    v.enabled = !v.enabled;
                    let state = if v.enabled { "on" } else { "off" };
                    (
                        "enable",
                        format!("{at}/enabled"),
                        vec![("state".into(), state.into())],
                        true,
                    )
                }
                6 if live => {
                    let v = m.live.remove(name).unwrap();
                    m.deleted.insert(name.into(), v);
                    (
                        "delete",
                        format!("{at}/delete"),
                        vec![("confirm_name".into(), own.clone())],
                        true,
                    )
                }
                6 | 7 if gone => {
                    let v = m.deleted.remove(name).unwrap();
                    m.live.insert(name.into(), v);
                    (
                        "recover",
                        format!("{base}/-/deleted/{own}/recover"),
                        vec![],
                        true,
                    )
                }
                8 if gone => {
                    m.deleted.remove(name);
                    m.own.remove(name);
                    let form = vec![("confirm_name".into(), own.clone())];
                    ("purge", format!("{base}/-/deleted/{own}/purge"), form, true)
                }
                8 if live && m.live[name].len() > 1 => {
                    let versions = m.live.get_mut(name).unwrap();
                    let back = r.usize(versions.len() - 1);
                    let id = kv.secrets.lock().unwrap()[&own].versions[back]
                        .version
                        .clone();
                    let to = format!("{at}/rollback");
                    let (status, html) = w.page(&format!("{to}?version={id}")).await;
                    let old = versions[back].clone();
                    // A disabled version can't be read, so there is no form.
                    assert_eq!(status == 200, old.enabled, "{html}");
                    if !old.enabled {
                        continue;
                    }
                    let mut v = versions.last().unwrap().clone();
                    (v.value, v.content_type) = (old.value, old.content_type);
                    v.tags = carry(v.tags, &old.tags);
                    versions.push(v);
                    ("roll back", to.clone(), untouched_form(&html, &to), true)
                }
                9 if !m.live.is_empty() => {
                    let to = format!("{base}/-/bulk");
                    let (k, v) = (*r.pick(&TAGS), format!("bulk{}", r.usize(3)));
                    let picked: Vec<String> =
                        m.live.keys().filter(|_| r.usize(3) > 0).cloned().collect();
                    if picked.is_empty() {
                        continue;
                    }
                    let ticked = picked.iter().map(|n| ("item".into(), m.own(n).into()));
                    let mut form: Form = ticked.collect();
                    for (f, x) in [("op", "tag_set"), ("tag_name", k), ("tag_value", &v)] {
                        put(&mut form, f, x);
                    }
                    let (status, html) = send(&w, &to, &form).await;
                    assert_eq!(status, 200, "{html}");
                    let mut any = false;
                    for n in &picked {
                        let now = m.live.get_mut(n).unwrap().last_mut().unwrap();
                        any |= now.tags.insert(k.into(), v.clone()).as_ref() != Some(&v);
                    }
                    let to = format!("{to}/apply");
                    if !any {
                        assert!(!html.contains(&format!("action=\"{to}\"")), "{html}");
                        continue;
                    }
                    ("bulk", to.clone(), untouched_form(&html, &to), true)
                }
                _ => continue,
            };
            let (status, html) = send(&w, &to, &form).await;
            let worked = status == 303 || (what == "bulk" && status == 200);
            let said = format!("day {day} step {step}: {what} {name}: {status}");
            assert_eq!(worked, works, "{said}: {html}");
            // A recovered secret takes Key Vault a moment.
            for _ in 0..9 {
                if kv.recovering.lock().unwrap().is_empty() {
                    break;
                }
                w.page(&base).await;
            }
            let now = stored(kv);
            assert_eq!(now.deleted, m.deleted, "{said}");
            for (n, versions) in &m.live {
                assert_eq!(now.live.get(n), Some(versions), "{said}: {n}");
            }
            assert_eq!(now.live.len(), m.live.len(), "{said}");
            *did.entry(what).or_default() += 1;

            // And Keyring shows it: the list, and the value when asked.
            let (_, list) = w.page(&base).await;
            for n in NAMES {
                let there = list.contains(&format!("href=\"{base}/{}\"", m.own(n)));
                assert_eq!(there, m.live.contains_key(n), "{said}: {n} in the list");
            }
            if let Some(v) = m.live.get(name).and_then(|v| v.last()) {
                let (status, html) = send(&w, &format!("{at}/reveal"), &vec![]).await;
                let can = v.enabled && strict(&v.tags) < 2;
                assert_eq!(status == 200, can, "{said}: reveal");
                let shown = v
                    .value
                    .replace('&', "&#38;")
                    .replace('<', "&#60;")
                    .replace('"', "&#34;")
                    .replace('\'', "&#39;");
                assert_eq!(html.contains(&shown), can, "{said}: {html}");
            }
            on_expiry(&w, &both, &said).await;
        }
    }
    assert_eq!(did.len(), 12, "{did:?}");
}

/// A key or a certificate, but for its versions' contents.
#[derive(Clone, Debug, PartialEq)]
struct Thing {
    versions: usize,
    tags: Tags,
    enabled: bool,
}

/// What a vault has of one kind: the live ones and the deleted.
type Things = [BTreeMap<String, Thing>; 2];

fn things(kv: &KvState, kind: &str) -> Things {
    let thing = |versions: usize, tags: &Tags, enabled| Thing {
        versions,
        tags: tags.clone(),
        enabled,
    };
    let key = |k: &support::keys::StoredKey| {
        let v = k.versions.last().unwrap();
        thing(k.versions.len(), &v.tags, v.enabled)
    };
    let cert = |c: &support::certs::StoredCert| {
        let v = c.versions.last().unwrap();
        thing(c.versions.len(), &v.tags, v.enabled)
    };
    if kind == "keys" {
        let live = kv.keys.lock().unwrap();
        let gone = kv.deleted_keys.lock().unwrap();
        // Each certificate has a key of its own.
        [
            live.iter()
                .filter(|(_, k)| !k.managed)
                .map(|(n, k)| (n.clone(), key(k)))
                .collect(),
            gone.iter()
                .filter(|(_, k)| !k.key.managed)
                .map(|(n, k)| (n.clone(), key(&k.key)))
                .collect(),
        ]
    } else {
        let live = kv.certs.lock().unwrap();
        let gone = kv.deleted_certs.lock().unwrap();
        [
            live.iter().map(|(n, c)| (n.clone(), cert(c))).collect(),
            gone.iter()
                .map(|(n, c)| (n.clone(), cert(&c.cert)))
                .collect(),
        ]
    }
}

/// The same for keys and certificates: making them, editing, disabling,
/// deleting, recovering, purging, rotating, uploading over one and changing
/// many at once.
#[tokio::test]
async fn keys_and_certificates_have_long_days_too() {
    const PEM: &str = include_str!("../fixtures/test-bundle.pem");
    let mut did: BTreeMap<String, usize> = BTreeMap::new();
    let mut r = Rng::from_env(0x5eed_0021);
    for day in 0..4 {
        let w = support::world_with(&[("KEYRING_ALLOW_PURGE", "true")]).await;
        *w.arm.state.vaults.lock().unwrap() = vec![support::vault_row("kv-test", "sub-a", true)];
        let kv = &w.kv.state;
        let mut both: [Things; 2] = Default::default();
        for step in 0..140 {
            let k = r.usize(2);
            let kind = ["keys", "certificates"][k];
            // Never a name of the other kind: a certificate holds a key and a
            // secret of its own name.
            let name = format!("{}-{}", ["k", "c"][k], r.usize(4));
            let base = format!("/v/kv-test/{kind}");
            let at = format!("{base}/{name}");
            let gone_at = format!("{base}/-/deleted/{name}");
            let [live, gone] = &mut both[k];
            let (is_live, is_gone) = (live.contains_key(&name), gone.contains_key(&name));
            let edit = |r: &mut Rng, form: &mut Form, tags: &mut Tags| {
                if r.usize(2) == 0 {
                    let (t, v) = (*r.pick(&TAGS), format!("v{}", r.usize(4)));
                    set_tag(form, t, &v);
                    tags.insert(t.into(), v);
                } else {
                    let note = format!("Note {} & <b>", r.usize(9));
                    put(form, "description", &note);
                    tags.insert("description".into(), note);
                }
            };
            let confirm = vec![("confirm_name".to_owned(), name.clone())];
            let (what, to, form): (&str, String, Form) = match r.usize(9) {
                0 | 1 if k == 0 && !is_live && !is_gone => {
                    let to = format!("{base}/-/new");
                    let mut form = untouched_form(&w.page(&to).await.1, &to);
                    put(&mut form, "name", &name);
                    let mut new = Thing {
                        versions: 1,
                        tags: Tags::new(),
                        enabled: true,
                    };
                    edit(&mut r, &mut form, &mut new.tags);
                    live.insert(name.clone(), new);
                    ("create", to, form)
                }
                0..=2 if k == 1 && !is_gone => {
                    let up = format!("{base}/-/upload");
                    let mut form = untouched_form(&w.page(&up).await.1, &up);
                    put(&mut form, "name", &name);
                    let mut typed = Tags::new();
                    edit(&mut r, &mut form, &mut typed);
                    let csrf = form.iter().find(|(f, _)| f == "csrf").unwrap().1.clone();
                    let mut parts = vec![support::Part::File("file", "a.pem", PEM.as_bytes())];
                    let rest = form.iter().filter(|(f, _)| f != "csrf");
                    parts.extend(rest.map(|(f, v)| support::Part::Text(f, v)));
                    let html =
                        support::body_text(w.post_multipart_with_csrf(&csrf, &up, &parts).await)
                            .await;
                    // On top of one that is there: a new version, enabled as
                    // the form says, with what was typed over what it had.
                    let new = live.entry(name.clone()).or_insert(Thing {
                        versions: 0,
                        tags: Tags::new(),
                        enabled: true,
                    });
                    new.versions += 1;
                    new.tags.extend(typed);
                    new.enabled = true;
                    let to = format!("{up}/confirm");
                    ("upload", to.clone(), untouched_form(&html, &to))
                }
                2 if k == 0 && is_live && live[&name].enabled => {
                    live.get_mut(&name).unwrap().versions += 1;
                    let to = format!("{at}/rotate");
                    let form = untouched_form(&w.page(&to).await.1, &to);
                    ("rotate", to, form)
                }
                3 | 4 if is_live => {
                    let to = format!("{at}/details");
                    let mut form = untouched_form(&w.page(&to).await.1, &to);
                    edit(&mut r, &mut form, &mut live.get_mut(&name).unwrap().tags);
                    ("details", to, form)
                }
                5 if is_live => {
                    let t = live.get_mut(&name).unwrap();
                    t.enabled = !t.enabled;
                    let state = if t.enabled { "on" } else { "off" };
                    (
                        "enable",
                        format!("{at}/enabled"),
                        vec![("state".into(), state.into())],
                    )
                }
                6 if is_live => {
                    gone.insert(name.clone(), live.remove(&name).unwrap());
                    ("delete", format!("{at}/delete"), confirm)
                }
                6 | 7 if is_gone => {
                    live.insert(name.clone(), gone.remove(&name).unwrap());
                    ("recover", format!("{gone_at}/recover"), vec![])
                }
                0 if is_gone => {
                    gone.remove(&name);
                    ("purge", format!("{gone_at}/purge"), confirm)
                }
                8 if !live.is_empty() => {
                    let to = format!("{base}/-/bulk");
                    let v = format!("bulk{}", r.usize(3));
                    let mut form: Form = live.keys().map(|n| ("item".into(), n.clone())).collect();
                    for (f, x) in [("op", "tag_set"), ("tag_name", "team"), ("tag_value", &v)] {
                        put(&mut form, f, x);
                    }
                    let (_, html) = send(&w, &to, &form).await;
                    let mut any = false;
                    for t in live.values_mut() {
                        any |= t.tags.insert("team".into(), v.clone()).as_ref() != Some(&v);
                    }
                    if !any {
                        continue;
                    }
                    let to = format!("{to}/apply");
                    ("bulk", to.clone(), untouched_form(&html, &to))
                }
                _ => continue,
            };
            let said = format!("day {day} step {step}: {what} {name}");
            let (status, html) = send(&w, &to, &form).await;
            let worked = status == 303 || (what == "bulk" && status == 200);
            assert!(worked, "{said}: {status}: {html}");
            *did.entry(format!("{kind} {what}")).or_default() += 1;
            for (kind, m) in ["keys", "certificates"].into_iter().zip(&both) {
                assert_eq!(things(kv, kind), *m, "{said}: {kind}");
            }
            let (_, html) = w.page("/expiry").await;
            for (kind, [live, _]) in ["keys", "certificates"].into_iter().zip(&both) {
                let there = html.matches(&format!("href=\"/v/kv-test/{kind}/")).count();
                assert_eq!(there, live.len(), "{said}: {kind} on Expiry");
            }
        }
    }

    assert!(did.len() >= 13, "{did:?}");
}
