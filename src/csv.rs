//! Streaming RFC 4180 CSV writer with formula-injection protection.

fn needs_formula_guard(v: &str) -> bool {
    v.starts_with(['=', '+', '-', '@', '\t', '\r', '\n', '|'])
        || v.trim_start().starts_with(['=', '+', '-', '@', '|'])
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
    if quote && v.contains('"') {
        for ch in v.chars() {
            if ch == '"' {
                out.push('"');
            }
            out.push(ch);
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
}

impl CsvWriter {
    pub(crate) fn with_header(header: &str, capacity: usize) -> Self {
        let mut out = String::with_capacity(header.len() + capacity);
        out.push_str(header);
        Self { out, col: 0 }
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
