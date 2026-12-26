//! Fills in a form the way a browser does with nobody typing: every field as
//! the page set it, ready to be posted back.

/// One tag's attributes, entities decoded. A bare attribute is `""`.
struct Tag {
    name: String,
    attributes: Vec<(String, String)>,
}

impl Tag {
    fn get(&self, name: &str) -> Option<&str> {
        self.attributes
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
    }
}

fn decode(s: &str) -> String {
    let mut out = String::new();
    let mut rest = s;
    while let Some(at) = rest.find('&') {
        out.push_str(&rest[..at]);
        rest = &rest[at..];
        let Some(end) = rest.find(';') else { break };
        let c = match &rest[1..end] {
            "amp" => Some('&'),
            "lt" => Some('<'),
            "gt" => Some('>'),
            "quot" => Some('"'),
            n => n
                .strip_prefix('#')
                .and_then(|n| match n.strip_prefix('x') {
                    Some(h) => u32::from_str_radix(h, 16).ok(),
                    None => n.parse().ok(),
                })
                .and_then(char::from_u32),
        };
        match c {
            Some(c) => {
                out.push(c);
                rest = &rest[end + 1..];
            }
            None => {
                out.push('&');
                rest = &rest[1..];
            }
        }
    }
    out.push_str(rest);
    out
}

/// The tag starting at `html[at..]` (just after `<`), and where it ends.
fn tag_at(html: &str, at: usize) -> (Tag, usize) {
    let b = html.as_bytes();
    let mut i = at;
    while i < b.len() && !b[i].is_ascii_whitespace() && b[i] != b'>' {
        i += 1;
    }
    let name = html[at..i].trim_end_matches('/').to_ascii_lowercase();
    let mut attributes = Vec::new();
    loop {
        while i < b.len() && (b[i].is_ascii_whitespace() || b[i] == b'/') {
            i += 1;
        }
        if i >= b.len() || b[i] == b'>' {
            break;
        }
        let from = i;
        while i < b.len() && !b[i].is_ascii_whitespace() && b[i] != b'=' && b[i] != b'>' {
            i += 1;
        }
        let key = html[from..i].to_ascii_lowercase();
        let mut value = String::new();
        if i < b.len() && b[i] == b'=' {
            i += 1;
            assert_eq!(b[i], b'"', "every attribute is quoted: {}", &html[from..i]);
            let end = i + 1 + html[i + 1..].find('"').expect("a closing quote");
            value = decode(&html[i + 1..end]);
            i = end + 1;
        }
        attributes.push((key, value));
    }
    (Tag { name, attributes }, i + 1)
}

/// What a browser takes out of a one-line box.
fn one_line(v: &str) -> String {
    v.replace(['\r', '\n'], "")
}

/// What it sends for a text area: line breaks as CR LF.
fn text_area(v: &str) -> String {
    // The parser drops one line break straight after the tag.
    let v = v.strip_prefix('\n').unwrap_or(v);
    v.replace("\r\n", "\n")
        .replace('\r', "\n")
        .replace('\n', "\r\n")
}

/// Every form on the page: its own tag, and where its content is.
fn forms(html: &str) -> Vec<(Tag, std::ops::Range<usize>)> {
    html.match_indices("<form")
        .map(|(at, _)| {
            let (tag, start) = tag_at(html, at + 1);
            let stop = start + html[start..].find("</form>").expect("the form ends");
            (tag, start..stop)
        })
        .collect()
}

pub(crate) struct FilterForm {
    pub action: String,
    /// Each field, and what could be picked in it.
    pub fields: Vec<(String, Vec<String>)>,
    /// What it would send as it stands.
    pub now: Vec<(String, String)>,
}

/// Every filter form on the page. `typed` is the pick for a box to type in.
pub(crate) fn filter_forms(html: &str, typed: &str) -> Vec<FilterForm> {
    forms(html)
        .into_iter()
        .filter(|(form, _)| {
            form.get("class") == Some("filters") && form.get("method") == Some("get")
        })
        .map(|(form, at)| {
            let now = fields_in(html, at.clone());
            let mut fields: Vec<(String, Vec<String>)> = Vec::new();
            let mut in_list = false;
            for (lt, _) in html[at.clone()].match_indices('<') {
                let (tag, _) = tag_at(html, at.start + lt + 1);
                let value = tag.get("value").unwrap_or("on").to_owned();
                match (tag.name.as_str(), tag.get("name")) {
                    ("datalist", _) => in_list = true,
                    ("select", Some(name)) => {
                        in_list = false;
                        fields.push((name.to_owned(), Vec::new()));
                    }
                    ("option", _) if !in_list => fields.last_mut().unwrap().1.push(value),
                    ("input", Some(name)) => {
                        let picks = match tag.get("type").unwrap_or("text") {
                            "hidden" => continue,
                            "checkbox" | "radio" => value,
                            // A browser sends nothing else from one of these.
                            "date" => "2026-11-30".to_owned(),
                            _ => typed.to_owned(),
                        };
                        fields.push((name.to_owned(), vec![picks]));
                    }
                    _ => {}
                }
            }
            let action = form.get("action").unwrap().to_owned();
            FilterForm {
                action,
                fields,
                now,
            }
        })
        .collect()
}

/// What the drop-down with this name offers: each value and its words.
pub(crate) fn options(html: &str, select: &str) -> Vec<(String, String)> {
    let start = html
        .find(&format!("<select id=\"{select}\""))
        .unwrap_or_else(|| panic!("no drop-down {select}"));
    let list = &html[start..start + html[start..].find("</select>").unwrap()];
    list.match_indices("<option")
        .map(|(at, _)| {
            let (tag, end) = tag_at(list, at + 1);
            let words = list[end..].split("</").next().unwrap();
            (tag.get("value").unwrap().to_owned(), decode(words))
        })
        .collect()
}

/// The fields of the form that posts to `action`, in order, whatever its
/// address has after a question mark.
pub(crate) fn untouched_form(html: &str, action: &str) -> Vec<(String, String)> {
    let path = |a: &str| a.split('?').next() == Some(action);
    let (_, at) = forms(html)
        .into_iter()
        .find(|(form, _)| form.get("action").is_some_and(path))
        .unwrap_or_else(|| panic!("no form to {action}"));
    fields_in(html, at)
}

fn fields_in(html: &str, at: std::ops::Range<usize>) -> Vec<(String, String)> {
    let mut fields = Vec::new();
    let (mut i, stop) = (at.start, at.end);
    // The select being read: its name, its first option, the chosen one.
    let mut select: Option<(String, Option<String>, Option<String>)> = None;
    while let Some(lt) = html[i..stop].find('<') {
        i += lt + 1;
        if html[i..].starts_with('/') {
            if html[i..].starts_with("/select")
                && let Some((name, first, chosen)) = select.take()
                && let Some(value) = chosen.or(first)
            {
                fields.push((name, value));
            }
            continue;
        }
        let (tag, end) = tag_at(html, i);
        i = end;
        let value = || tag.get("value").unwrap_or_default().to_owned();
        let name = tag.get("name").unwrap_or_default().to_owned();
        if tag.get("disabled").is_some() {
            continue;
        }
        match tag.name.as_str() {
            "input" => match tag.get("type").unwrap_or("text") {
                "submit" | "button" | "file" => {}
                "checkbox" | "radio" => {
                    if tag.get("checked").is_some() {
                        let v = tag.get("value").unwrap_or("on").to_owned();
                        fields.push((name, v));
                    }
                }
                "hidden" => fields.push((name, value())),
                _ => fields.push((name, one_line(&value()))),
            },
            "select" => select = Some((name, None, None)),
            "option" => {
                // One in a datalist is only a suggestion.
                let Some((_, first, chosen)) = select.as_mut() else {
                    continue;
                };
                first.get_or_insert_with(value);
                if tag.get("selected").is_some() {
                    *chosen = Some(value());
                }
            }
            "textarea" => {
                let close = i + html[i..].find("</textarea>").expect("a closing tag");
                fields.push((name, text_area(&decode(&html[i..close]))));
                i = close;
            }
            _ => {}
        }
    }
    fields.retain(|(name, _)| !name.is_empty());
    fields
}

/// What is wrong with a page's structure, if anything: a tag left open or
/// closed twice, an id used twice, a label or link to an id that isn't
/// there, or an element inside one it can't be in, which a browser would
/// quietly move somewhere else.
pub(crate) fn structure_problem(html: &str) -> Option<String> {
    const VOID: [&str; 8] = [
        "!doctype", "meta", "link", "input", "br", "hr", "img", "rect",
    ];
    // Elements that end an open paragraph when they start.
    const BLOCKS: [&str; 16] = [
        "p", "div", "ul", "ol", "dl", "table", "form", "fieldset", "section", "nav", "h1", "h2",
        "h3", "h4", "pre", "details",
    ];
    let mut open: Vec<String> = Vec::new();
    let mut ids: Vec<String> = Vec::new();
    let mut wanted: Vec<String> = Vec::new();
    let mut i = 0;
    while let Some(lt) = html[i..].find('<') {
        i += lt + 1;
        let near = || {
            html[i.saturating_sub(60)..]
                .chars()
                .take(160)
                .collect::<String>()
        };
        if html[i..].starts_with("!--") {
            let Some(end) = html[i..].find("-->") else {
                return Some(format!("a comment left open: {}", near()));
            };
            i += end + 3;
            continue;
        }
        if let Some(rest) = html[i..].strip_prefix('/') {
            let Some(end) = rest.find('>') else {
                return Some(format!("a closing tag left open: {}", near()));
            };
            let name = rest[..end].trim().to_ascii_lowercase();
            // An option may be left open: the next one, or the end of the
            // list, closes it.
            if matches!(name.as_str(), "datalist" | "select") {
                open.pop_if(|o| o == "option");
            }
            match open.pop() {
                Some(top) if top == name => {}
                top => return Some(format!("</{name}> closes {top:?}: {}", near())),
            }
            continue;
        }
        let (tag, end) = tag_at(html, i);
        let closed_itself = html[..end - 1].ends_with('/');
        if tag.name.is_empty()
            || !tag
                .name
                .starts_with(|c: char| c.is_ascii_alphabetic() || c == '!')
        {
            return Some(format!("a bare <: {}", near()));
        }
        if let Some(id) = tag.get("id") {
            if ids.iter().any(|x| x == id) {
                return Some(format!("id {id:?} twice"));
            }
            ids.push(id.to_owned());
        }
        for (k, v) in &tag.attributes {
            match k.as_str() {
                "for" | "list" => wanted.push(v.clone()),
                "aria-describedby" | "aria-labelledby" | "aria-controls" => {
                    wanted.extend(v.split_whitespace().map(str::to_owned));
                }
                "href" if v.starts_with('#') && v.len() > 1 => wanted.push(v[1..].to_owned()),
                _ => {}
            }
        }
        if tag.name == "option" {
            open.pop_if(|o| o == "option");
        }
        let inside = |what: &str| open.iter().any(|o| o == what);
        let name = tag.name.as_str();
        let misplaced = (inside("p") && BLOCKS.contains(&name))
            || (inside("a") && matches!(name, "a" | "button" | "input" | "select" | "textarea"))
            || (inside("button") && matches!(name, "a" | "button" | "input" | "select"))
            || (inside("form") && name == "form");
        if misplaced {
            return Some(format!("<{name}> inside {open:?}: {}", near()));
        }
        if matches!(name, "ul" | "ol") {
            // Its children are checked as they come.
        } else if let Some(parent) = open.last() {
            let ok = match parent.as_str() {
                "ul" | "ol" => name == "li",
                "tbody" | "thead" => name == "tr",
                "tr" => matches!(name, "td" | "th"),
                "select" => matches!(name, "option" | "optgroup"),
                "dl" => matches!(name, "dt" | "dd" | "div"),
                _ => true,
            };
            if !ok {
                return Some(format!("<{name}> straight inside <{parent}>: {}", near()));
            }
        }
        i = end;
        if VOID.contains(&name) || closed_itself {
            continue;
        }
        if matches!(name, "script" | "style" | "textarea" | "title") {
            let Some(end) = html[i..].find(&format!("</{name}>")) else {
                return Some(format!("<{name}> left open"));
            };
            i += end + name.len() + 3;
            continue;
        }
        open.push(tag.name);
    }
    if !open.is_empty() {
        return Some(format!("left open: {open:?}"));
    }
    wanted
        .into_iter()
        .find(|w| !ids.contains(w))
        .map(|w| format!("nothing has the id {w:?}"))
}
