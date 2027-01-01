//! Streaming RFC 4180 CSV writer with formula-injection protection.

/// What starts a formula in a spreadsheet, or a DDE call. Some read the
/// full-width forms the same way.
const FORMULA_STARTS: [char; 9] = [
    '=', '+', '-', '@', '|', '\u{ff1d}', '\u{ff0b}', '\u{ff0d}', '\u{ff20}',
];

fn needs_formula_guard(v: &str) -> bool {
    v.starts_with(['\t', '\r', '\n'])
        || v.trim_start_matches(|c: char| c.is_whitespace() || crate::reason::is_unsafe(c))
            .starts_with(FORMULA_STARTS)
}

/// Where a field has a formula after a semicolon or a line break. A spreadsheet
/// set to a language that writes 1,5 splits a row at the one, and not at the
/// commas. Quotes in the middle of a cell then don't hold the field together,
/// so a line break in it starts a row.
fn starts_cell_after(rest: &str) -> bool {
    rest.trim_start_matches(|c: char| c.is_whitespace() || c == '"' || crate::reason::is_unsafe(c))
        .starts_with(FORMULA_STARTS)
}

/// Append one escaped CSV field directly to `out` with zero intermediate allocations.
pub(crate) fn push_csv_field(out: &mut String, v: &str) {
    let guard = needs_formula_guard(v);
    let quote = v.contains([',', '"', '\n', '\r']);
    if quote {
        out.push('"');
    }
    if guard {
        out.push('\'');
    }
    if v.contains(['"', ';', '\n', '\r']) {
        for (at, ch) in v.char_indices() {
            if ch == '"' {
                out.push('"');
            }
            out.push(ch);
            let rest = &v[at + ch.len_utf8()..];
            let new_cell = matches!(ch, ';' | '\n') || (ch == '\r' && !rest.starts_with('\n'));
            if new_cell && starts_cell_after(rest) {
                out.push('\'');
            }
        }
    } else {
        out.push_str(v);
    }
    if quote {
        out.push('"');
    }
}

/// Streaming RFC 4180 CSV writer with formula-injection protection.
pub(crate) struct CsvWriter {
    out: String,
    col: usize,
    /// How many cells the heading has, and so every row: the text it was made
    /// with or, without one, the first row.
    cols: usize,
}

impl CsvWriter {
    pub(crate) fn with_header(header: &str, capacity: usize) -> Self {
        let mut out = String::with_capacity(header.len() + capacity);
        out.push_str(header);
        // What is written so far may be more than the heading.
        let cols = match header.lines().next() {
            None | Some("") => 0,
            Some(h) => h.split(',').count(),
        };
        Self { out, col: 0, cols }
    }

    pub(crate) fn field(&mut self, v: &str) {
        if self.col > 0 {
            self.out.push(',');
        }
        push_csv_field(&mut self.out, v);
        self.col += 1;
    }

    pub(crate) fn raw(&mut self, v: &str) {
        if self.col > 0 {
            self.out.push(',');
        }
        self.out.push_str(v);
        self.col += 1;
    }

    pub(crate) fn end_row(&mut self) {
        // A cell short, and every one after it is under the wrong heading.
        // Tests run with this on; a person still gets their file.
        if self.cols == 0 {
            self.cols = self.col;
        }
        debug_assert!(
            self.col == self.cols,
            "a row of {} cells under a heading of {}",
            self.col,
            self.cols
        );
        self.out.push_str("\r\n");
        self.col = 0;
    }

    pub(crate) fn row(&mut self, cols: &[&str]) {
        for &c in cols {
            self.field(c);
        }
        self.end_row();
    }

    /// Append a status/note row (`what, status, reason` padded to `total_cols`).
    pub(crate) fn status_row(&mut self, what: &str, status: &str, reason: &str, total_cols: usize) {
        self.field(what);
        self.raw(status);
        self.field(reason);
        for _ in 3..total_cols {
            self.raw("");
        }
        self.end_row();
    }

    /// Append a `NOT READ` row (`vault, NOT READ, reason` padded to `total_cols`).
    pub(crate) fn not_read(&mut self, vault: &str, reason: &str, total_cols: usize) {
        self.status_row(vault, "NOT READ", reason, total_cols);
    }

    pub(crate) fn into_string(self) -> String {
        self.out
    }
}

/// Format a single `NOT READ` CSV row with `total_cols` columns.
#[cfg(test)]
pub(crate) fn not_read_csv_row(vault: &str, reason: &str, total_cols: usize) -> String {
    let mut w = CsvWriter::with_header("", vault.len() + reason.len() + total_cols + 16);
    w.not_read(vault, reason, total_cols);
    w.into_string()
}

/// Format one CSV field (for tests and standalone field formatting).
#[cfg(test)]
pub(crate) fn csv_field(v: &str) -> String {
    let mut out = String::with_capacity(v.len() + 3);
    push_csv_field(&mut out, v);
    out
}

#[cfg(test)]
mod tests {
    use super::{CsvWriter, csv_field};

    #[test]
    #[should_panic(expected = "a row of 1 cells under a heading of 2")]
    fn a_row_is_as_wide_as_the_heading() {
        let mut w = CsvWriter::with_header("Name,Value\r\n", 0);
        w.row(&["a", "b"]);
        w.field("alone");
        w.end_row();
    }

    #[test]
    fn anything_a_spreadsheet_could_run_is_guarded() {
        for start in [
            "=", "+", "-", "@", "|", "\u{ff1d}", "\u{ff0b}", "\u{ff0d}", "\u{ff20}",
        ] {
            for before in ["", " ", "\t", "\u{a0}"] {
                let v = format!("{before}{start}1");
                assert_eq!(csv_field(&v), format!("'{v}"), "{v:?}");
            }
        }
        assert_eq!(csv_field("\n=1"), "\"'\n'=1\"", "guarded inside the quotes");
        // Some spreadsheets drop these and read on, whatever comes next.
        assert_eq!(csv_field("\tplain"), "'\tplain");
        for start in ["\r", "\n"] {
            assert_eq!(csv_field(&format!("{start}a")), format!("\"'{start}a\""));
        }
        for plain in [
            "db-password",
            "a=b",
            "2026-11-09",
            "x@example.com",
            "a\t",
            "",
        ] {
            assert_eq!(csv_field(plain), plain);
        }
        assert_eq!(csv_field("a,\"b\""), "\"a,\"\"b\"\"\"");
    }

    /// Excel in German or French, say, splits a row at its semicolons, inside
    /// quotes that don't start the cell too. A list in a field starts a new
    /// cell at each.
    #[test]
    fn a_formula_after_a_semicolon_is_guarded() {
        for (v, written) in [
            ("env=prod; =1+1", "env=prod;' =1+1"),
            ("x;=1+1;y", "x;'=1+1;y"),
            ("x;;@a", "x;;'@a"),
            ("a, b;\"-1\"", "\"a, b;'\"\"-1\"\"\""),
            ("=a;=b", "'=a;'=b"),
            ("\u{e9};\u{ff1d}1", "\u{e9};'\u{ff1d}1"),
            ("note\n=1+1;", "\"note\n'=1+1;\""),
            ("two\r\nlines", "\"two\r\nlines\""),
            ("two\r\n=1", "\"two\r\n'=1\""),
            ("two\r=1", "\"two\r'=1\""),
            ("env=prod; team=pay", "env=prod; team=pay"),
            ("a;", "a;"),
        ] {
            assert_eq!(csv_field(v), written, "{v}");
        }
    }
}
