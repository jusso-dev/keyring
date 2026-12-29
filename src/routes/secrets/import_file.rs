//! Reading a `.env` or CSV file of secrets for import. Pure functions, so
//! the rules are easy to test.
//!
//! Values are kept exactly as typed, including ones that look like
//! spreadsheet formulas (`=SUM(A1)`): this is input to Key Vault, not a
//! file anyone opens in a spreadsheet. Values go straight into [`Secret`],
//! and errors never quote a value.

use std::collections::{BTreeMap, HashMap};

use zeroize::Zeroizing;

use crate::dates;
use crate::routes::forms::name_problem;
use crate::routes::lifecycle::Kind;
use crate::routes::secrets::form::{
    MAX_CONTENT_TYPE, MAX_TAG_NAME, MAX_TAG_VALUE, MAX_TAGS, MAX_VALUE_UNITS, value_len,
};
use crate::secret::Secret;
use crate::secret_types::{ContentKind, classify};

/// Largest file accepted.
pub(crate) const MAX_FILE_BYTES: usize = 1024 * 1024;
/// Request size limit for the import route (file plus form fields).
pub(crate) const MAX_BODY_BYTES: usize = MAX_FILE_BYTES + 16 * 1024;
/// Most secrets in one file.
pub(crate) const MAX_ROWS: usize = 500;

/// The problem for a row with one of Keyring's own content types.
pub(crate) const KEYRING_TYPE: &str = "Its content type is one of Keyring's own secret types (application/vnd.keyring.). Typed secrets are made on the Create form, not imported.";

/// The two file formats.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Format {
    Env,
    Csv,
}

impl Format {
    /// CSV for a `.csv` file name, otherwise `.env`.
    pub(crate) fn from_file_name(name: &str) -> Self {
        if name.to_ascii_lowercase().ends_with(".csv") {
            Self::Csv
        } else {
            Self::Env
        }
    }
}

/// One secret from the file, checked against Key Vault's rules.
pub(crate) struct Row {
    /// Line in the file the row starts on, from 1.
    pub line: usize,
    /// The name as written in the file.
    pub original: String,
    /// The Key Vault name it becomes.
    pub name: String,
    pub value: Secret,
    pub content_type: Option<String>,
    /// End of the expiry day, Unix seconds.
    pub expires: Option<i64>,
    pub tags: BTreeMap<String, String>,
    /// Why this row can't be imported, if it can't. Never quotes the value.
    pub problem: Option<String>,
    /// The value ended at a comment, which may have been meant as part of it.
    pub cut: bool,
}

impl std::fmt::Debug for Row {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Row")
            .field("line", &self.line)
            .field("name", &self.name)
            .finish_non_exhaustive()
    }
}

/// A row before Key Vault's rules are applied.
struct Raw {
    line: usize,
    name: String,
    /// Wiped when dropped. A quoted `.env` value stops growing once it is
    /// over Key Vault's limit, and `too_long` says so.
    value: Zeroizing<String>,
    too_long: bool,
    /// See [`Row::cut`].
    cut: bool,
    content_type: String,
    expires: String,
    tags: String,
    /// The optional `description` column: the note, merged into the tags.
    description: String,
    /// The optional `owner` and `notify` columns.
    owner: String,
    notify: String,
}

/// Read a whole file. An `Err` is a message for the person about why the
/// file as a whole can't be used.
pub(crate) fn parse(
    bytes: &[u8],
    format: Format,
    now: i64,
    rules: crate::owner::Rules<'_>,
) -> Result<Vec<Row>, String> {
    // What .xlsx and .xls begin with.
    if bytes.starts_with(b"PK\x03\x04") || bytes.starts_with(b"\xD0\xCF\x11\xE0") {
        return Err(
            "This is an Excel workbook. Save it as \"CSV UTF-8\" and choose that file.".into(),
        );
    }
    let bytes = bytes.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(bytes);
    let text = std::str::from_utf8(bytes).map_err(|_| {
        "This file isn't UTF-8 text. Save it as UTF-8 and try again. In Excel, that is \"CSV UTF-8\"."
            .to_owned()
    })?;
    let raws = match (separator(text), format) {
        (Some(sep), _) => parse_csv(text, sep)?,
        (None, Format::Csv) => parse_csv(text, ',')?,
        (None, Format::Env) => parse_env(text)?,
    };
    if raws.is_empty() {
        return Err("This file has no secrets in it.".into());
    }
    let rows: Vec<Row> = raws.into_iter().map(|r| check(r, now, rules)).collect();
    clashes(&rows)?;
    Ok(rows)
}

/// Stops a file at [`MAX_ROWS`], before the next row is made: a small file can
/// have hundreds of thousands, each many times the size of its line.
fn room_for_one(rows: usize) -> Result<(), String> {
    if rows < MAX_ROWS {
        return Ok(());
    }
    Err(format!(
        "This file has more than {MAX_ROWS} secrets. Keyring imports up to {MAX_ROWS} at a time. Split it into smaller files."
    ))
}

/// Turn a name into one Key Vault accepts: every character other than a
/// letter, digit or hyphen becomes a hyphen, and leading hyphens go.
/// `DB_PASSWORD` becomes `DB-PASSWORD`.
pub(crate) fn convert_name(name: &str) -> String {
    let converted: String = name
        .trim()
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' {
                c
            } else {
                '-'
            }
        })
        .collect();
    converted.trim_start_matches('-').to_owned()
}

fn check(raw: Raw, now: i64, rules: crate::owner::Rules<'_>) -> Row {
    let original = raw.name.trim().to_owned();
    let name = convert_name(&original);
    let mut problem = name_problem(Kind::Secret, &name).map(|m| {
        if original.is_empty() {
            "It has no name.".to_owned()
        } else {
            m
        }
    });
    let value = crate::routes::secrets::form::normalise_newlines(&raw.value);
    if problem.is_none() && value.is_empty() {
        problem = Some("It has no value. Key Vault needs one.".into());
    }
    if problem.is_none() && (raw.too_long || value_len(&value) > MAX_VALUE_UNITS) {
        problem = Some("Its value is over 25,600 characters, Key Vault's limit.".into());
    }
    let content_type = raw.content_type.trim().to_owned();
    if problem.is_none() && value_len(&content_type) > MAX_CONTENT_TYPE {
        problem = Some("Its content type is over 255 characters.".into());
    }
    // Import writes plain secrets only. A Keyring content type would mark
    // a value whose fields nothing here checks as a Login or other typed
    // secret, the same rule the create form applies.
    if problem.is_none()
        && classify((!content_type.is_empty()).then_some(content_type.as_str()))
            != ContentKind::Plain
    {
        problem = Some(KEYRING_TYPE.into());
    }
    let mut expires = None;
    let raw_exp = raw.expires.trim();
    if !raw_exp.is_empty() {
        match dates::parse_iso_date(raw_exp) {
            // End of the day, as the create form does.
            Some(d) if d + 86_399 > now => expires = Some(d + 86_399),
            Some(_) => {
                problem.get_or_insert_with(|| "Its expiry date has already passed.".into());
            }
            None => {
                problem.get_or_insert_with(|| "Its expiry isn't a date. Use YYYY-MM-DD.".into());
            }
        }
    }
    // The owner columns follow the form's rules, but never the "required"
    // one here: the preview applies it, so it can write its own event.
    let owner_rules = crate::owner::Rules {
        require: false,
        ..rules
    };
    let tags = parse_tags(&raw.tags)
        .and_then(|t| {
            let owner = crate::owner::clean_owner(&raw.owner, owner_rules)?;
            let t = crate::owner::merge(&t, crate::owner::OWNER_TAG, owner.as_deref())?;
            let notify = crate::owner::clean_notify(&raw.notify, owner_rules)?;
            crate::owner::merge(&t, crate::owner::NOTIFY_TAG, notify.as_deref())
        })
        .and_then(|t| {
            crate::description::clean(&raw.description)
                .and_then(|n| crate::description::merge(&t, n.as_deref()))
        })
        .unwrap_or_else(|m| {
            problem.get_or_insert(m);
            BTreeMap::new()
        });
    Row {
        line: raw.line,
        original,
        name,
        value: Secret::new(value),
        content_type: (!content_type.is_empty()).then_some(content_type),
        expires,
        tags,
        problem,
        cut: raw.cut,
    }
}

/// Tags in a CSV cell: `name=value` pairs separated by `;`.
fn parse_tags(raw: &str) -> Result<BTreeMap<String, String>, String> {
    let mut tags = BTreeMap::new();
    for part in raw.split(';') {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        let (k, v) = part.split_once('=').unwrap_or((part, ""));
        let (k, v) = (k.trim(), v.trim());
        if k.is_empty() {
            return Err("A tag has no name before the =.".into());
        }
        if crate::description::is_reserved(k) {
            return Err("Put the description in the description column, not in tags.".into());
        }
        if crate::reveal_limit::is_tag(k) {
            return Err("A file can't set the keyring-reveal tag. Set the reveal limit on each secret after the import.".into());
        }
        if crate::owner::is_reserved(k) {
            return Err(
                "Put the owner and notify addresses in the owner and notify columns, not in tags."
                    .into(),
            );
        }
        if k.contains(['\r', '\n', '\0']) || v.contains(['\r', '\n', '\0']) {
            return Err("Tag names and values can't contain line breaks.".into());
        }
        if value_len(k) > MAX_TAG_NAME || value_len(v) > MAX_TAG_VALUE {
            return Err("A tag is too long. Names can be 512 characters and values 256.".into());
        }
        if tags.insert(k.to_owned(), v.to_owned()).is_some() {
            return Err("A tag name is given twice.".into());
        }
    }
    if tags.len() > MAX_TAGS {
        return Err(format!("Key Vault allows up to {MAX_TAGS} tags."));
    }
    Ok(tags)
}

/// Two rows that become the same Key Vault name. Key Vault names ignore
/// case, so `db-password` and `DB_PASSWORD` clash.
fn clashes(rows: &[Row]) -> Result<(), String> {
    let mut seen: HashMap<String, &Row> = HashMap::new();
    let mut found = Vec::new();
    // Only names that pass Key Vault's rules are quoted. Any other row
    // already has a problem of its own, so it can't be imported anyway.
    for r in rows
        .iter()
        .filter(|r| name_problem(Kind::Secret, &r.name).is_none())
    {
        if let Some(first) = seen.get(&r.name.to_ascii_lowercase()) {
            found.push(if first.original == r.original {
                format!(
                    "{} is on line {} and line {}",
                    r.original, first.line, r.line
                )
            } else {
                format!(
                    "{} (line {}) and {} (line {}) both become {}",
                    first.original, first.line, r.original, r.line, first.name
                )
            });
        } else {
            seen.insert(r.name.to_ascii_lowercase(), r);
        }
    }
    if found.is_empty() {
        return Ok(());
    }
    let shown: Vec<String> = found.iter().take(5).cloned().collect();
    let more = found.len().saturating_sub(shown.len());
    Err(format!(
        "Each secret needs its own Key Vault name, and Key Vault ignores case. {}{}. Rename them in the file and try again.",
        shown.join("; "),
        if more > 0 {
            format!("; and {more} more")
        } else {
            String::new()
        }
    ))
}

// ---------------------------------------------------------------------
// .env
// ---------------------------------------------------------------------

/// `NAME=value` lines. Blank lines and `#` comments are skipped, and an
/// `export ` in front is allowed. Values may be in double quotes (with
/// `\n`, `\r`, `\t`, `\"` and `\\` escapes, and line breaks), single quotes
/// (as written, line breaks allowed) or bare (to a ` #` comment, trimmed).
fn parse_env(text: &str) -> Result<Vec<Raw>, String> {
    let mut out = Vec::new();
    let mut lines = text.split('\n').enumerate().peekable();
    while let Some((i, line)) = lines.next() {
        let line_no = i + 1;
        let line = line.strip_suffix('\r').unwrap_or(line);
        let trimmed = line.trim_start();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let trimmed = trimmed
            .strip_prefix("export")
            .filter(|rest| rest.starts_with([' ', '\t']))
            .map(str::trim_start)
            .unwrap_or(trimmed);
        let Some((name, rest)) = trimmed.split_once('=') else {
            return Err(format!(
                "Line {line_no} has no = sign. Each line needs NAME=value."
            ));
        };
        let name = name.trim();
        if name.is_empty() {
            return Err(format!("Line {line_no} has no name before the =."));
        }
        let spaced = rest.starts_with([' ', '\t']);
        let rest = rest.trim_start();
        let (value, too_long, cut) = match rest.chars().next() {
            Some(q @ ('"' | '\'')) => {
                // Each character is looked at once, however many lines the
                // value runs over, and the value stops growing at the limit.
                let mut value = Quoted::new(q);
                let mut seg = &rest[1..];
                let after = loop {
                    if let Some(after) = value.feed(seg) {
                        break after;
                    }
                    match lines.next() {
                        Some((_, next)) => {
                            value.line_break();
                            seg = next.strip_suffix('\r').unwrap_or(next);
                        }
                        None => {
                            return Err(format!(
                                "The quote that starts on line {line_no} is never closed."
                            ));
                        }
                    }
                };
                let after = after.trim();
                if !after.is_empty() && !after.starts_with('#') {
                    return Err(format!("Line {line_no} has text after the closing quote."));
                }
                (value.value, value.too_long, false)
            }
            _ => {
                // A comment starts at a # with a space before it, which may
                // be the one between the = and an empty value.
                let end = rest
                    .char_indices()
                    .find(|&(i, c)| {
                        c == '#' && (rest[..i].ends_with([' ', '\t']) || (i == 0 && spaced))
                    })
                    .map_or(rest.len(), |(i, _)| i);
                let value = rest[..end].trim_end();
                let cut = end < rest.len() && !value.is_empty();
                (Zeroizing::new(value.to_owned()), false, cut)
            }
        };
        room_for_one(out.len())?;
        out.push(Raw {
            line: line_no,
            name: name.to_owned(),
            value,
            too_long,
            cut,
            content_type: String::new(),
            expires: String::new(),
            tags: String::new(),
            description: String::new(),
            owner: String::new(),
            notify: String::new(),
        });
    }
    Ok(out)
}

/// A quoted `.env` value, read a line at a time. Double quotes take
/// escapes. The quote and escape state carry over from one line to the
/// next, so a value over many lines is read in one pass.
struct Quoted {
    q: char,
    /// Wiped when dropped, on every way out of the parser.
    value: Zeroizing<String>,
    /// A `\` was the last character, and the next one says what it means.
    escape: bool,
    /// The value went over Key Vault's limit and stopped growing.
    too_long: bool,
    /// The value's length in UTF-16 code units, as Key Vault counts it.
    units: usize,
}

impl Quoted {
    fn new(q: char) -> Self {
        Self {
            q,
            value: Zeroizing::new(String::new()),
            escape: false,
            too_long: false,
            units: 0,
        }
    }

    fn push(&mut self, c: char) {
        if self.too_long {
            return;
        }
        // CRLF counts as one line break, as the value is stored.
        if c == '\n' && self.value.ends_with('\r') {
            self.value.pop();
            self.units -= 1;
        }
        if self.units + c.len_utf16() > MAX_VALUE_UNITS {
            self.too_long = true;
            return;
        }
        self.units += c.len_utf16();
        self.value.push(c);
    }

    /// Read one piece of a line. What follows the closing quote, or `None`
    /// if the quote is still open at the end of `seg`.
    fn feed<'a>(&mut self, seg: &'a str) -> Option<&'a str> {
        for (i, c) in seg.char_indices() {
            if self.escape {
                self.escaped(c);
            } else if c == self.q {
                return Some(&seg[i + 1..]);
            } else if c == '\\' && self.q == '"' {
                self.escape = true;
            } else {
                self.push(c);
            }
        }
        None
    }

    /// The line break between two lines inside the quotes.
    fn line_break(&mut self) {
        if self.escape {
            self.escaped('\n');
        } else {
            self.push('\n');
        }
    }

    fn escaped(&mut self, c: char) {
        self.escape = false;
        match c {
            'n' => self.push('\n'),
            'r' => self.push('\r'),
            't' => self.push('\t'),
            '"' => self.push('"'),
            '\\' => self.push('\\'),
            // Anything else is kept as written.
            other => {
                self.push('\\');
                self.push(other);
            }
        }
    }
}

// ---------------------------------------------------------------------
// CSV
// ---------------------------------------------------------------------

const COLUMNS: [&str; 8] = [
    "name",
    "value",
    "content_type",
    "expires",
    "tags",
    "description",
    "owner",
    "notify",
];

/// Where each column of a CSV is, from its first line.
fn columns(header: &[String]) -> Result<HashMap<&'static str, usize>, String> {
    let mut at: HashMap<&'static str, usize> = HashMap::new();
    for (i, h) in header.iter().enumerate() {
        let h = h.trim().to_ascii_lowercase();
        // The column is given by its place, never its text: a file with no
        // header row has a value there.
        let Some(col) = COLUMNS.iter().find(|c| **c == h) else {
            return Err(format!(
                "The first line needs column names: name, value, and optionally content_type, expires, tags, description, owner and notify. Keyring doesn't know the column name in column {} of the first line.",
                i + 1
            ));
        };
        if at.insert(col, i).is_some() {
            return Err(format!("The column {col} is in the first line twice."));
        }
    }
    if !at.contains_key("name") || !at.contains_key("value") {
        return Err(
            "The first line needs column names, including name and value. For example: name,value,content_type,expires,tags".into(),
        );
    }
    Ok(at)
}

/// What is between the columns, when that makes the whole first line names
/// that Keyring knows. Excel saves a CSV with semicolons where a comma is the
/// decimal point, and a table with tabs as a `.txt`.
fn separator(text: &str) -> Option<char> {
    let first = text.lines().find(|l| !l.is_empty()).unwrap_or_default();
    let known = |sep: char| {
        first.split(sep).all(|h| {
            let h = h.trim().trim_matches('"').to_ascii_lowercase();
            COLUMNS.contains(&h.as_str())
        })
    };
    let of = |sep: &char| first.contains(*sep) && known(*sep);
    [',', ';', '\t'].into_iter().find(of)
}

/// `Server=x`, as in a connection string or a list of tags.
fn is_pair(field: &str) -> bool {
    field
        .split_once('=')
        .is_some_and(|(k, v)| !k.trim().is_empty() && !v.trim().is_empty())
}

/// How a message names `sep`.
fn named(sep: char) -> &'static str {
    match sep {
        ';' => "semicolon",
        '\t' => "tab",
        _ => "comma",
    }
}

/// RFC 4180 CSV with a header row, and its other separators. `name` and `value` are needed;
/// `content_type`, `expires`, `tags`, `description`, `owner` and `notify`
/// are optional. Fields may be quoted,
/// with `""` for a quote, and quoted fields may hold commas and line
/// breaks. Blank lines are skipped.
fn parse_csv(text: &str, sep: char) -> Result<Vec<Raw>, String> {
    let records = csv_records(text, sep)?;
    let mut records = records.into_iter();
    let Some((_, header)) = records.next() else {
        return Ok(Vec::new());
    };
    let at = columns(&header)?;
    let mut out = Vec::new();
    for (line, mut fields) in records {
        if fields.len() != header.len() {
            let n = fields.len();
            return Err(format!(
                "Line {line} has {n} fields, but the first line has {}. Put a value that holds a {} in double quotes.",
                header.len(),
                named(sep)
            ));
        }
        let mut take = |col: &str| {
            at.get(col)
                .map(|&i| std::mem::take(&mut fields[i]))
                .unwrap_or_default()
        };
        let raw = Raw {
            line,
            name: take("name"),
            value: Zeroizing::new(take("value")),
            too_long: false,
            cut: false,
            content_type: take("content_type"),
            expires: take("expires"),
            tags: take("tags"),
            description: take("description"),
            owner: take("owner"),
            notify: take("notify"),
        };
        drop(take);
        out.push(raw);
    }
    Ok(out)
}

/// One CSV record's fields, zeroised when dropped, so a file refused part
/// way through leaves no values behind.
type Fields = Zeroizing<Vec<String>>;

/// Split CSV text into records, each with the line it starts on. A record
/// that is one empty field (a blank line) is skipped. Stops at more records
/// than a header and [`MAX_ROWS`], and at more fields than there are columns.
fn csv_records(text: &str, sep: char) -> Result<Vec<(usize, Fields)>, String> {
    let mut out = Vec::new();
    let mut fields: Fields = Zeroizing::new(Vec::new());
    let mut field = Zeroizing::new(String::new());
    let mut line = 1;
    let mut start = 1;
    let mut chars = text.chars().peekable();
    let mut quoted = false;
    let mut field_started = false;
    // Two pairs side by side with nothing quoted: a connection string, which
    // is full of semicolons, would leave its password in the next column.
    let (mut was_quoted, mut after_pair) = (false, false);
    let split_in_two = |line: usize| {
        format!(
            "Line {line} looks as if a value in it has a semicolon, which is what is between the columns. Put that value in double quotes."
        )
    };
    let end_record = |fields: &mut Fields,
                      field: &mut Zeroizing<String>,
                      out: &mut Vec<(usize, Fields)>,
                      start: usize|
     -> Result<(), String> {
        fields.push(std::mem::take(&mut **field));
        let record = std::mem::replace(fields, Zeroizing::new(Vec::new()));
        if !(record.len() == 1 && record[0].is_empty()) {
            room_for_one(out.len().saturating_sub(1))?;
            out.push((start, record));
        }
        Ok(())
    };
    while let Some(c) = chars.next() {
        if quoted {
            match c {
                '"' if chars.peek() == Some(&'"') => {
                    chars.next();
                    field.push('"');
                }
                '"' => {
                    quoted = false;
                    let ok = match chars.peek() {
                        None | Some('\n') => true,
                        Some(c) if *c == sep => true,
                        Some('\r') => {
                            let mut next = chars.clone();
                            next.next();
                            matches!(next.peek(), None | Some('\n'))
                        }
                        Some(_) => false,
                    };
                    if !ok {
                        return Err(format!(
                            "Line {line} has text straight after a closing quote. Inside quotes, write a quote as two quotes (\"\")."
                        ));
                    }
                }
                '\n' => {
                    line += 1;
                    field.push('\n');
                }
                _ => field.push(c),
            }
            continue;
        }
        match c {
            '"' if !field_started => {
                quoted = true;
                was_quoted = true;
                field_started = true;
            }
            c if c == sep => {
                let pair = sep == ';' && !was_quoted && is_pair(&field);
                if pair && after_pair {
                    return Err(split_in_two(start));
                }
                (was_quoted, after_pair) = (false, pair);
                fields.push(std::mem::take(&mut *field));
                field_started = false;
                if fields.len() > COLUMNS.len() {
                    if out.is_empty() {
                        // Too many names to be all ones Keyring knows.
                        columns(&fields)?;
                    }
                    return Err(format!(
                        "Line {start} has more than {} fields, which is every column there is. Put a value that holds a {} in double quotes.",
                        COLUMNS.len(),
                        named(sep)
                    ));
                }
            }
            // A line end, or a file cut off in the middle of one.
            '\r' if matches!(chars.peek(), None | Some('\n')) => {}
            '\n' => {
                if after_pair && !was_quoted && is_pair(&field) {
                    return Err(split_in_two(start));
                }
                (was_quoted, after_pair) = (false, false);
                end_record(&mut fields, &mut field, &mut out, start)?;
                field_started = false;
                line += 1;
                start = line;
            }
            _ => {
                field.push(c);
                field_started = true;
            }
        }
    }
    if quoted {
        return Err(format!(
            "The quote that starts on line {start} is never closed."
        ));
    }
    if after_pair && !was_quoted && is_pair(&field) {
        return Err(split_in_two(start));
    }
    if !field.is_empty() || !fields.is_empty() {
        end_record(&mut fields, &mut field, &mut out, start)?;
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: i64 = 1_790_000_000;

    fn env(text: &str) -> Vec<Row> {
        parse(text.as_bytes(), Format::Env, NOW, crate::owner::Rules::OFF).unwrap()
    }

    fn csv(text: &str) -> Vec<Row> {
        parse(text.as_bytes(), Format::Csv, NOW, crate::owner::Rules::OFF).unwrap()
    }

    fn values(rows: &[Row]) -> Vec<(&str, &str)> {
        rows.iter()
            .map(|r| (r.name.as_str(), r.value.expose()))
            .collect()
    }

    #[test]
    fn a_csv_can_quote_from_its_first_character() {
        let rows = csv("\"name\",\"value\"\n\"a\",\"x,y\"\n");
        assert_eq!(values(&rows), [("a", "x,y")]);
    }

    #[test]
    fn env_basics_comments_and_export() {
        let rows = env(
            "# a comment\n\nDB_PASSWORD=hunter2\nexport API_KEY = abc123 # trailing\n  PLAIN=a#b\nURL=http://x/#frag\n",
        );
        assert_eq!(
            values(&rows),
            [
                ("DB-PASSWORD", "hunter2"),
                ("API-KEY", "abc123"),
                ("PLAIN", "a#b"),
                ("URL", "http://x/#frag"),
            ]
        );
        assert_eq!(rows[0].original, "DB_PASSWORD");
        assert_eq!(rows[1].line, 4);
        assert!(rows.iter().all(|r| r.problem.is_none()));
    }

    /// A bare value ends at a comment. Whoever has a password with a # in it
    /// has to hear of that before it is saved without its end.
    #[test]
    fn a_value_that_ended_at_a_comment_says_so() {
        for (line, value, cut) in [
            ("A=correct horse #7 battery", "correct horse", true),
            ("A=secret # rotate in May", "secret", true),
            ("A=pass#word", "pass#word", false),
            (
                "A='correct horse #7 battery'",
                "correct horse #7 battery",
                false,
            ),
            ("A=\"x\" # a comment", "x", false),
            ("A=plain", "plain", false),
        ] {
            let raws = parse_env(line).unwrap();
            assert_eq!(
                (raws[0].value.as_str(), raws[0].cut),
                (value, cut),
                "{line}"
            );
        }
        // Nothing before the comment is no value, which is said by itself.
        assert!(!parse_env("A= # todo").unwrap()[0].cut);
    }

    #[test]
    fn env_quoting_and_escapes() {
        let rows = env(concat!(
            "A=\"two words # not a comment\"\n",
            "B='single $NO \\n escapes'\n",
            "C=\"line\\nbreak \\\"quoted\\\" tab\\t back\\\\slash \\x kept\"\n",
            "D=\"multi\nline\" # after\n",
            "E='also\nmulti'\n",
            "F=\"\"\n",
        ));
        assert_eq!(rows[0].value.expose(), "two words # not a comment");
        assert_eq!(rows[1].value.expose(), "single $NO \\n escapes");
        assert_eq!(
            rows[2].value.expose(),
            "line\nbreak \"quoted\" tab\t back\\slash \\x kept"
        );
        assert_eq!(rows[3].value.expose(), "multi\nline");
        assert_eq!(rows[4].value.expose(), "also\nmulti");
        assert_eq!(rows[4].line, 6, "line numbers count the extra lines");
        assert!(rows[5].problem.as_deref().unwrap().contains("no value"));
    }

    #[test]
    fn env_errors_name_the_line_never_the_value() {
        let e = parse(
            b"A=1\nnot a pair\n",
            Format::Env,
            NOW,
            crate::owner::Rules::OFF,
        )
        .err()
        .unwrap();
        assert!(e.contains("Line 2"), "{e}");
        let e = parse(
            b"A=\"never closed hunter2\n",
            Format::Env,
            NOW,
            crate::owner::Rules::OFF,
        )
        .err()
        .unwrap();
        assert!(e.contains("line 1") && !e.contains("hunter2"), "{e}");
        let e = parse(
            b"A=\"x\" junk\n",
            Format::Env,
            NOW,
            crate::owner::Rules::OFF,
        )
        .err()
        .unwrap();
        assert!(e.contains("after the closing quote"), "{e}");
        let e = parse(b"=x\n", Format::Env, NOW, crate::owner::Rules::OFF)
            .err()
            .unwrap();
        assert!(e.contains("no name"), "{e}");
    }

    #[test]
    fn bom_and_crlf() {
        // A file cut off in the middle of its last line end.
        let rows = csv("name,value\r\nA,\"secret\"\r");
        assert_eq!(values(&rows), [("A", "secret")]);
        let rows = csv("name,value\r\nA,secret\r");
        assert_eq!(values(&rows), [("A", "secret")]);
        // `export` may have any space after it, and is a name without one.
        let rows = env("export\tA=1\nexport  B=2\nexported=3\nexport=4\n");
        assert_eq!(
            values(&rows),
            [("A", "1"), ("B", "2"), ("exported", "3"), ("export", "4")]
        );
        let rows = env("\u{feff}A=1\r\nB=\"x\r\ny\"\r\n");
        assert_eq!(values(&rows), [("A", "1"), ("B", "x\ny")]);
        let rows = csv("\u{feff}name,value\r\nA,1\r\nB,\"x\r\ny\"\r\n");
        assert_eq!(values(&rows), [("A", "1"), ("B", "x\ny")]);
    }

    #[test]
    fn empty_values_are_kept_as_rows_with_a_problem() {
        let rows = env("A=\nB=''\n");
        assert_eq!(rows.len(), 2);
        assert!(rows.iter().all(|r| r.problem.is_some()));
        let rows = csv("name,value\nA,\n");
        assert!(rows[0].problem.as_deref().unwrap().contains("no value"));
    }

    #[test]
    fn duplicate_and_clashing_names_are_refused() {
        let e = parse(b"A=1\nA=2\n", Format::Env, NOW, crate::owner::Rules::OFF)
            .err()
            .unwrap();
        assert!(e.contains("A is on line 1 and line 2"), "{e}");
        let e = parse(
            b"DB_PASSWORD=1\ndb-password=2\n",
            Format::Env,
            NOW,
            crate::owner::Rules::OFF,
        )
        .err()
        .unwrap();
        assert!(
            e.contains("DB_PASSWORD (line 1) and db-password (line 2) both become DB-PASSWORD"),
            "{e}"
        );
        assert!(!e.contains('1') || !e.contains("=1"));
    }

    #[test]
    fn names_are_converted() {
        assert_eq!(convert_name("DB_PASSWORD"), "DB-PASSWORD");
        assert_eq!(convert_name("app.db.url"), "app-db-url");
        assert_eq!(convert_name("_LEADING"), "LEADING");
        assert_eq!(convert_name("naïve"), "na-ve");
        let rows = env("___=x\n");
        assert!(rows[0].problem.is_some());
    }

    /// An expiry date lasts to the end of its day, so today is one that can
    /// be given.
    #[test]
    fn an_expiry_of_today_hasnt_passed() {
        let day = |n: i64| dates::iso_date(NOW + n * 86_400);
        let today = dates::parse_iso_date(&day(0)).unwrap();
        let rows = csv(&format!(
            "name,value,expires\na,v,{}\nb,v,{}\n",
            day(0),
            day(-1)
        ));
        assert_eq!(
            (rows[0].expires, rows[0].problem.as_deref()),
            (Some(today + 86_399), None)
        );
        let passed = Some("Its expiry date has already passed.");
        assert_eq!(
            (rows[1].expires, rows[1].problem.as_deref()),
            (None, passed)
        );
    }

    /// The line in a message is the file's own, past values that take up
    /// several.
    #[test]
    fn a_csv_problem_names_the_line_it_is_on() {
        let refused = |text: &str| {
            parse(text.as_bytes(), Format::Csv, NOW, crate::owner::Rules::OFF)
                .err()
                .unwrap()
        };
        let long = "name,value\na,\"one\ntwo\nthree\"\n";
        let e = refused(&format!("{long}b,x,y\n"));
        assert!(e.starts_with("Line 5 has 3 fields"), "{e}");
        let e = refused(&format!("{long}b,\"x\ny\" z\n"));
        assert!(e.starts_with("Line 6 has text straight after"), "{e}");
        let e = refused(&format!("{long}b,x,3,4,5,6,7,8,9,10\n"));
        assert!(e.starts_with("Line 5 has more than"), "{e}");
    }

    #[test]
    fn csv_columns_quotes_and_optional_fields() {
        let rows = csv(concat!(
            "Name,Value,content_type,expires,tags\n",
            "db_password,\"a,b \"\"c\"\"\",text/plain,2030-01-02,env=prod; team = ops\n",
            "\n",
            "plain, keeps spaces ,,,\n",
        ));
        // An optional description column, merged into the tags.
        let noted = csv(concat!(
            "name,value,tags,description\n",
            "a,v,env=prod,\"Used by the \"\"billing\"\" job\nline two\"\n",
            "b,v,description=x,\n",
            "c,v,,\"bad\u{202E}note\"\n",
        ));
        assert_eq!(
            noted[0].tags["description"],
            "Used by the \"billing\" job\nline two"
        );
        assert_eq!(noted[0].tags["env"], "prod");
        assert!(noted[0].problem.is_none());
        assert!(
            noted[1]
                .problem
                .as_deref()
                .unwrap()
                .contains("description column")
        );
        assert!(
            noted[2]
                .problem
                .as_deref()
                .unwrap()
                .contains("hidden character")
        );
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].name, "db-password");
        assert_eq!(rows[0].value.expose(), "a,b \"c\"");
        assert_eq!(rows[0].content_type.as_deref(), Some("text/plain"));
        assert_eq!(
            rows[0].expires,
            Some(dates::parse_iso_date("2030-01-02").unwrap() + 86_399)
        );
        assert_eq!(
            rows[0].tags.iter().collect::<Vec<_>>(),
            [
                (&"env".to_owned(), &"prod".to_owned()),
                (&"team".to_owned(), &"ops".to_owned())
            ]
        );
        assert_eq!(rows[1].value.expose(), " keeps spaces ");
        assert_eq!(rows[1].line, 4);
        // Only name and value.
        let rows = csv("value,name\nv,n\n");
        assert_eq!(values(&rows), [("n", "v")]);
    }

    #[test]
    fn csv_formula_values_are_stored_as_typed() {
        let rows =
            csv("name,value\na,=SUM(A1:A2)\nb,+1\nc,-2\nd,@cmd\ne,\"=HYPERLINK(\"\"x\"\")\"\n");
        assert_eq!(
            values(&rows),
            [
                ("a", "=SUM(A1:A2)"),
                ("b", "+1"),
                ("c", "-2"),
                ("d", "@cmd"),
                ("e", "=HYPERLINK(\"x\")")
            ]
        );
        assert!(rows.iter().all(|r| r.problem.is_none()));
    }

    #[test]
    fn csv_errors() {
        for (text, expect) in [
            ("name,secret\na,b\n", "doesn't know the column"),
            ("name\na\n", "including name and value"),
            ("name,value,name\na,b,c\n", "twice"),
            ("name,value\na,b,c\n", "Line 2 has 3 fields"),
            ("name,value\na,\"open\n", "never closed"),
            ("name,value\na,\"x\"y\n", "after a closing quote"),
            ("name,value\n", "no secrets"),
        ] {
            let e = parse(text.as_bytes(), Format::Csv, NOW, crate::owner::Rules::OFF)
                .err()
                .unwrap();
            assert!(e.contains(expect), "{text:?}: {e}");
        }
    }

    /// Excel's own ways of saving a sheet come to the same rows.
    #[test]
    fn semicolons_and_tabs_between_columns_will_do() {
        let file = |sep: &str| {
            let rows = [
                ["Name", "value", "tags", "notify"],
                [
                    "one",
                    "a,b",
                    "\"env=prod;team=ops\"",
                    "\"a@x.example,b@x.example\"",
                ],
                ["two", "\"has;all\tof, them \"\"\"", "", ""],
            ];
            rows.map(|r| r.join(sep)).join("\r\n")
        };
        let as_commas = file(",").replace("a,b,", "\"a,b\",");
        let want: Vec<_> = csv(&as_commas).into_iter().map(shape).collect();
        assert_eq!(want[0].1, "a,b");
        assert_eq!(want[1].1, "has;all\tof, them \"");
        for sep in [";", "\t"] {
            let got: Vec<_> = csv(&file(sep)).into_iter().map(shape).collect();
            assert_eq!(got, want, "{sep:?}");
        }
        // Anything else is read with commas, as it always was: a value of a
        // file with no names, and names that a comma is between too.
        for text in [
            "name;secret\na;b\n",
            "name;value,tags\na;b,c\n",
            "PASS;WORD\n",
        ] {
            let e = parse(text.as_bytes(), Format::Csv, NOW, crate::owner::Rules::OFF)
                .err()
                .unwrap();
            assert!(e.contains("doesn't know the column"), "{text:?}: {e}");
        }
        let e = parse(
            b"name;value\na;b;c\n",
            Format::Csv,
            NOW,
            crate::owner::Rules::OFF,
        )
        .err()
        .unwrap();
        assert!(e.contains("holds a semicolon in double quotes"), "{e}");
        // Whatever the file is called, a first line of names says what it is.
        let text = file("\t");
        let rows = parse(text.as_bytes(), Format::Env, NOW, crate::owner::Rules::OFF).unwrap();
        assert_eq!(rows.into_iter().map(shape).collect::<Vec<_>>(), want);
        // Leading blank lines don't hide a ; or \t header.
        let leading_semi = "\n\nname;value\na;1\n";
        let rows = parse(
            leading_semi.as_bytes(),
            Format::Csv,
            NOW,
            crate::owner::Rules::OFF,
        )
        .unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!((rows[0].name.as_str(), rows[0].value.expose()), ("a", "1"));
        let leading_tsv = "\nname\tvalue\na\t1\n";
        let rows = parse(
            leading_tsv.as_bytes(),
            Format::Env,
            NOW,
            crate::owner::Rules::OFF,
        )
        .unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!((rows[0].name.as_str(), rows[0].value.expose()), ("a", "1"));
        // Line breaks or NUL inside a CSV tag value are refused so the tag
        // isn't locked in Keyring's edit UI.
        let nl_tag = "name,value,tags\ns1,v1,\"env=prod\nline2\"\n";
        let rows = parse(
            nl_tag.as_bytes(),
            Format::Csv,
            NOW,
            crate::owner::Rules::OFF,
        )
        .unwrap();
        assert!(
            rows[0]
                .problem
                .as_deref()
                .is_some_and(|p| p.contains("line breaks")),
            "{:?}",
            rows[0].problem
        );
    }

    /// With as many fields as columns, a connection string's password would be
    /// in the one after it, for the preview to show.
    #[test]
    fn a_value_that_semicolons_would_split_stops_the_file() {
        let of = |rows: &str| {
            let text = format!("name;value;description\n{rows}");
            parse(text.as_bytes(), Format::Csv, NOW, crate::owner::Rules::OFF).map_err(|e| {
                assert!(!e.contains("x1") && !e.contains("y1"), "{e}");
                e
            })
        };
        for rows in [
            "db;Server=x1;Password=y1",
            "db;Server=x1;Password=y1\n",
            "ok;a;b\ndb; Server=x1 ; Password=y1\r\nok2;a;b\n",
        ] {
            let e = of(rows).expect_err(rows);
            assert!(e.contains("Put that value in double quotes."), "{e}");
        }
        for rows in [
            "db;\"Server=x1;Password=y1\";note\n",
            "a;k=v;note\nb;QUJD=;also\n",
            "a;\"k=v\";\"env=prod\"\n",
            "a;x;k=v\nb;k=v;x\n",
            // With no line end after the last.
            "a;x;k=v",
            // A pair in quotes was put there on purpose.
            "a;\"k=v\";env=prod\n",
            // Nor is it a pair without both sides.
            "a;QUJD=;also=\n",
            "a;=x;=y\n",
        ] {
            assert!(of(rows).is_ok(), "{rows}");
        }
    }

    fn shape(r: Row) -> (String, String, BTreeMap<String, String>, Option<String>) {
        (r.name, r.value.expose().to_owned(), r.tags, r.problem)
    }

    #[test]
    fn a_workbook_is_said_to_be_one() {
        for start in [&b"PK\x03\x04\x14\0"[..], b"\xD0\xCF\x11\xE0\xA1\xB1"] {
            for format in [Format::Csv, Format::Env] {
                let e = parse(start, format, NOW, crate::owner::Rules::OFF)
                    .err()
                    .unwrap();
                assert!(e.starts_with("This is an Excel workbook."), "{e}");
            }
        }
    }

    #[test]
    fn errors_never_quote_a_value_looking_header() {
        // A .csv with no header row: its first line is a value.
        for text in [
            "PASSWORD=TopSecret42\na,b\n",
            "name,TopSecret42\na,b\n",
            "\"TopSecret42\",name,value\nx,a,b\n",
        ] {
            let e = parse(text.as_bytes(), Format::Csv, NOW, crate::owner::Rules::OFF)
                .err()
                .unwrap();
            assert!(!e.to_ascii_lowercase().contains("topsecret42"), "{e}");
            assert!(e.contains("column"), "{e}");
        }
        let e = parse(
            b"name,value\nPASSWORD=TopSecret42\n",
            Format::Csv,
            NOW,
            crate::owner::Rules::OFF,
        )
        .err()
        .unwrap();
        assert!(!e.to_ascii_lowercase().contains("topsecret42"), "{e}");
        // Tag names aren't quoted either.
        let rows = csv("name,value,tags\na,v,TopSecret42=1;TopSecret42=2\n");
        let p = rows[0].problem.as_deref().unwrap();
        assert!(p.contains("twice") && !p.contains("TopSecret42"), "{p}");
    }

    #[test]
    fn quoted_values_over_many_lines_are_read_in_one_pass() {
        // Just under 1 MB: one quote that never closes, over about 450,000
        // one-character lines.
        let mut text = String::from("A=\"");
        while text.len() < 900 * 1024 {
            text.push_str("x\n");
        }
        let t = std::time::Instant::now();
        let e = parse(text.as_bytes(), Format::Env, NOW, crate::owner::Rules::OFF)
            .err()
            .unwrap();
        assert!(e.contains("never closed"), "{e}");
        assert!(
            t.elapsed() < std::time::Duration::from_millis(500),
            "{:?}",
            t.elapsed()
        );
        // Closed at the end: the value is over Key Vault's limit.
        text.push_str("\"\n");
        let t = std::time::Instant::now();
        let rows = env(&text);
        assert!(t.elapsed() < std::time::Duration::from_millis(500));
        assert!(
            rows[0]
                .problem
                .as_deref()
                .unwrap()
                .contains("25,600 characters")
        );
        assert!(rows[0].value.expose().len() <= MAX_VALUE_UNITS);
        // An escape at the end of a line carries on to the next.
        assert_eq!(env("A=\"x\\\ny\"\n")[0].value.expose(), "x\\\ny");
        // Exactly at the limit is fine.
        let at = format!("A=\"{}\"\n", "x".repeat(MAX_VALUE_UNITS));
        assert!(env(&at)[0].problem.is_none());
    }

    #[test]
    fn keyring_content_types_are_refused() {
        let rows = csv(concat!(
            "name,value,content_type\n",
            "a,{},application/vnd.keyring.login+json;v=1\n",
            "b,x,APPLICATION/VND.KEYRING.DATABASE+JSON; v=1\n",
            "c,x,application/vnd.keyring.future+json;v=9\n",
            "d,x,application/vnd.keyring.login+json\n",
            "e,x,text/plain\n",
            "f,x,application/x-pem-file\n",
        ));
        for r in &rows[..4] {
            assert_eq!(r.problem.as_deref(), Some(KEYRING_TYPE), "{}", r.name);
        }
        assert!(rows[4].problem.is_none() && rows[5].problem.is_none());
    }

    #[test]
    fn row_problems() {
        let rows = csv(concat!(
            "name,value,expires,tags\n",
            "a,v,2001-01-01,\n",
            "b,v,next week,\n",
            "c,v,,=x\n",
            "d,v,,k=1;k=2\n",
        ));
        let p: Vec<&str> = rows.iter().map(|r| r.problem.as_deref().unwrap()).collect();
        assert!(p[0].contains("already passed"));
        assert!(p[1].contains("YYYY-MM-DD"));
        assert!(p[2].contains("no name"));
        assert!(p[3].contains("twice"));
        let big = format!("a={}\n", "x".repeat(MAX_VALUE_UNITS + 1));
        assert!(
            env(&big)[0]
                .problem
                .as_deref()
                .unwrap()
                .contains("25,600 characters")
        );
    }

    /// Each thing that Key Vault or Keyring won't take is said of its row, at
    /// the first length that is too long and not before.
    #[test]
    fn each_row_problem_is_named_at_its_limit() {
        let one = |column: &str, value: &str| -> Option<String> {
            let cell = value.replace('"', "\"\"");
            let rows = csv(&format!("name,value,{column}\na,v,\"{cell}\"\n"));
            assert_eq!(rows.len(), 1);
            rows[0].problem.clone()
        };
        let x = |n: usize| "x".repeat(n);
        let tags = |n: usize| (0..n).map(|i| format!("t{i}=v;")).collect::<String>();
        for (column, fine, refused, says) in [
            ("content_type", x(255), x(256), "over 255 characters"),
            ("tags", tags(15), tags(16), "allows up to 15 tags"),
            ("tags", x(512), x(513), "A tag is too long"),
            (
                "tags",
                format!("t={}", x(256)),
                format!("t={}", x(257)),
                "A tag is too long",
            ),
            (
                "tags",
                "Owner=a".into(),
                "owner=a@example.com".into(),
                "in the owner and notify columns",
            ),
            (
                "tags",
                "Owner=a".into(),
                "notify=a@example.com".into(),
                "in the owner and notify columns",
            ),
            (
                "tags",
                "Description=a".into(),
                "description=a".into(),
                "in the description column",
            ),
            (
                "tags",
                "reveal=a".into(),
                "keyring-reveal=none".into(),
                "can't set the keyring-reveal tag",
            ),
            ("description", x(256), x(257), "256 characters"),
            (
                "owner",
                "a@example.com".into(),
                "nobody".into(),
                "email address",
            ),
            (
                "notify",
                "a@example.com, b@example.com".into(),
                "nobody".into(),
                "email address",
            ),
        ] {
            assert_eq!(one(column, &fine), None, "{column}: {fine:.20}");
            let problem = one(column, &refused).expect(&refused);
            assert!(problem.contains(says), "{column}: {problem}");
        }
    }

    /// Only the first five clashes are listed, and the rest counted.
    #[test]
    fn many_clashes_are_counted() {
        let clashing = |n: usize| -> String {
            let text: String = (0..n).map(|i| format!("S_{i}=1\ns-{i}=2\n")).collect();
            let rules = crate::owner::Rules::OFF;
            parse(text.as_bytes(), Format::Env, NOW, rules)
                .err()
                .unwrap()
        };
        assert!(!clashing(5).contains("more"), "{}", clashing(5));
        let seven = clashing(7);
        assert!(
            seven.contains("both become S-4; and 2 more. Rename"),
            "{seven}"
        );
        assert!(!seven.contains("S-5"), "{seven}");
    }

    #[test]
    fn limits_and_encoding() {
        let refused = |text: &str, format| {
            parse(text.as_bytes(), format, NOW, crate::owner::Rules::OFF).err()
        };
        let rows =
            |n: usize, eq: char| -> String { (0..n).map(|i| format!("S{i}{eq}v\n")).collect() };
        for (format, head, eq) in [(Format::Env, "", '='), (Format::Csv, "name,value\n", ',')] {
            let full = format!("{head}{}", rows(MAX_ROWS, eq));
            assert_eq!(refused(&full, format), None);
            // The row past the last is where reading stops: what comes after
            // it would be refused for something else.
            let more = format!("{full}one{eq}more\n\"never closed");
            let e = refused(&more, format).unwrap();
            assert!(
                e.contains("more than 500") && e.contains("up to 500"),
                "{e}"
            );
        }
        // A password manager's export: its columns are what's wrong with it.
        let export = "name,value,folder,favorite,type,notes,fields,reprompt,uri,username\n";
        let e = refused(export, Format::Csv).unwrap();
        assert!(e.contains("the column name in column 3"), "{e}");
        let e = refused(&format!("name{}\n", ",name".repeat(9)), Format::Csv).unwrap();
        assert!(e.contains("name is in the first line twice"), "{e}");
        let wide = format!("name,value\na,b{}\"", ",".repeat(1_000));
        let e = refused(&wide, Format::Csv).unwrap();
        assert!(e.contains("Line 2 has more than 8 fields"), "{e}");
        let e = parse(b"A=\xff\n", Format::Env, NOW, crate::owner::Rules::OFF)
            .err()
            .unwrap();
        assert!(e.contains("UTF-8"));
        assert_eq!(Format::from_file_name("Secrets.CSV"), Format::Csv);
        assert_eq!(Format::from_file_name(".env"), Format::Env);
    }

    /// `KEY= # note` is an empty value with a comment, not a value.
    #[test]
    fn a_value_that_is_only_a_comment_is_empty() {
        for (line, want) in [
            ("KEY= # set in prod", ""),
            ("KEY=\t# set in prod", ""),
            ("KEY=#abc", "#abc"),
            ("KEY= abc # note", "abc"),
        ] {
            let raws = parse_env(line).unwrap();
            assert_eq!(raws[0].value.as_str(), want, "{line}");
        }
    }

    // -----------------------------------------------------------------
    // Properties, over generated text that leans on what the two formats
    // treat specially. Seeded, so a failure repeats.
    // -----------------------------------------------------------------

    use crate::test_rng::Rng;

    const PIECES: [&str; 24] = [
        "\"",
        "\"\"",
        "'",
        ",",
        "\n",
        "\r\n",
        "\r",
        "\\",
        "\\n",
        "=",
        "#",
        " #",
        " ",
        "\t",
        "export ",
        "a",
        "Z9",
        "-",
        "_",
        "\u{e9}",
        "\u{1f511}",
        "\u{feff}",
        ";",
        "name,value",
    ];

    /// Never blank, and stored as it is: every line break already LF.
    fn value(r: &mut Rng) -> String {
        let mut v = r.text(&PIECES, 12);
        while v.contains("\r\n") {
            v = v.replace("\r\n", "\n");
        }
        if v.is_empty() { "x".into() } else { v }
    }

    const ROUNDS: u64 = 3_000;

    /// Whatever is in a value, a CSV written by the rules gives it back.
    #[test]
    fn prop_csv_values_come_back_as_written() {
        for seed in 0..ROUNDS {
            let mut r = Rng(seed);
            let values: Vec<String> = (0..1 + r.next(4)).map(|_| value(&mut r)).collect();
            let eol = ["\n", "\r\n"][r.next(2)];
            let mut file = format!("name,value,description{eol}");
            for (i, v) in values.iter().enumerate() {
                let quoted = v.replace('"', "\"\"").replace('\n', eol);
                file.push_str(&format!("k{i},\"{quoted}\",\"\"{eol}"));
            }
            // The last line end is optional.
            let file = if r.next(2) == 0 {
                file.trim_end_matches(['\r', '\n'])
            } else {
                &file
            };
            let rows = parse(file.as_bytes(), Format::Csv, NOW, crate::owner::Rules::OFF)
                .unwrap_or_else(|e| panic!("seed {seed}: {e}\n{file:?}"));
            let got: Vec<&str> = rows.iter().map(|r| r.value.expose()).collect();
            assert_eq!(got, values, "seed {seed}: {file:?}");
            assert!(rows.iter().all(|r| r.problem.is_none()), "seed {seed}");
        }
    }

    /// The same for a double-quoted `.env` value, by its escapes.
    #[test]
    fn prop_env_values_come_back_as_written() {
        for seed in 0..ROUNDS {
            let mut r = Rng(seed);
            let values: Vec<String> = (0..1 + r.next(4)).map(|_| value(&mut r)).collect();
            let eol = ["\n", "\r\n"][r.next(2)];
            let mut file = String::new();
            for (i, v) in values.iter().enumerate() {
                let mut quoted = v.replace('\\', "\\\\").replace('"', "\\\"");
                // A line break may be written as `\n` or as itself.
                quoted = quoted.replace('\n', if r.next(2) == 0 { "\\n" } else { eol });
                let export = ["", "export ", "export\t"][r.next(3)];
                let after = ["", " ", " # note", "\t#\""][r.next(4)];
                file.push_str(&format!("{export}k{i}=\"{quoted}\"{after}{eol}"));
            }
            let rows = parse(file.as_bytes(), Format::Env, NOW, crate::owner::Rules::OFF)
                .unwrap_or_else(|e| panic!("seed {seed}: {e}\n{file:?}"));
            let got: Vec<&str> = rows.iter().map(|r| r.value.expose()).collect();
            assert_eq!(got, values, "seed {seed}: {file:?}");
        }
    }

    /// Any bytes at all: no panic, and nothing from the file is in what is
    /// said about it, except a name Key Vault would take.
    #[test]
    fn prop_a_bad_file_is_refused_without_quoting_it() {
        const MARK: &str = "S3CR3T\u{2603}";
        for seed in 0..ROUNDS {
            let mut r = Rng(seed);
            let file = if r.next(3) == 0 {
                format!(
                    "name,value\n{}{MARK}{}",
                    r.text(&PIECES, 10),
                    r.text(&PIECES, 20)
                )
            } else {
                format!("{}{MARK}{}", r.text(&PIECES, 10), r.text(&PIECES, 20))
            };
            let mut bytes = file.into_bytes();
            if r.next(4) == 0 {
                bytes.truncate(r.next(bytes.len() + 1));
            }
            for format in [Format::Env, Format::Csv] {
                let said = match parse(&bytes, format, NOW, crate::owner::Rules::OFF) {
                    Err(e) => e,
                    Ok(rows) => rows
                        .iter()
                        .map(|r| format!("{r:?} {}", r.problem.as_deref().unwrap_or_default()))
                        .collect(),
                };
                assert!(!said.contains(MARK), "seed {seed} {format:?}: {said}");
            }
        }
    }
}
