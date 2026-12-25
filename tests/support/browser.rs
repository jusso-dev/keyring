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

/// The fields of the form that posts to `action`, in order.
pub(crate) fn untouched_form(html: &str, action: &str) -> Vec<(String, String)> {
    let mut at = 0;
    let start = loop {
        let form = at
            + html[at..]
                .find("<form")
                .unwrap_or_else(|| panic!("no form to {action}"));
        let (tag, end) = tag_at(html, form + 1);
        if tag.get("action") == Some(action) {
            break end;
        }
        at = end;
    };
    let stop = start + html[start..].find("</form>").expect("the form ends");
    let mut fields = Vec::new();
    let mut i = start;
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
