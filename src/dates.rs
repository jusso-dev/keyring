//! Just enough date handling for Key Vault's Unix timestamps: show them as
//! dates and read dates typed into forms. All in UTC.

/// Days since 1970-01-01 to (year, month, day). Howard Hinnant's algorithm.
pub(crate) fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z.saturating_add(719_468);
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

/// (year, month, day) to days since 1970-01-01.
fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let m = i64::from(m);
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + i64::from(d) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

const MONTHS: [&str; 12] = [
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
];

/// `9 Nov 2026`.
pub fn format_date(ts: i64) -> String {
    let (y, m, d) = civil_from_days(ts.div_euclid(86_400));
    format!("{d} {} {y}", MONTHS[(m - 1) as usize])
}

/// `9 Nov 2026, 14:05 UTC`.
pub fn format_datetime(ts: i64) -> String {
    let secs = ts.rem_euclid(86_400);
    format!(
        "{}, {:02}:{:02} UTC",
        format_date(ts),
        secs / 3600,
        (secs % 3600) / 60
    )
}

/// `2026-11-09`, the format of `<input type="date">`.
pub fn iso_date(ts: i64) -> String {
    let (y, m, d) = civil_from_days(ts.div_euclid(86_400));
    format!("{y:04}-{m:02}-{d:02}")
}

/// `2026-11-09T14:05:00Z`.
pub fn rfc3339(ts: i64) -> String {
    let secs = ts.rem_euclid(86_400);
    format!(
        "{}T{:02}:{:02}:{:02}Z",
        iso_date(ts),
        secs / 3600,
        (secs % 3600) / 60,
        secs % 60
    )
}

/// The seconds in an ISO 8601 duration, as PIM writes them: `P180D`, `PT8H`,
/// `P1DT12H30M`. Days are counted as [`crate::azure::keys::iso_days`] does.
pub fn iso_seconds(s: &str) -> Option<i64> {
    let (days, mut time) = s.trim().split_once('T').unwrap_or((s.trim(), ""));
    let days = match (days, time) {
        ("P", "") => return None,
        ("P", _) => 0,
        _ => i64::from(crate::azure::keys::iso_days(days)?),
    };
    let mut total = days * 86_400;
    while !time.is_empty() {
        let at = time.find(|c: char| !c.is_ascii_digit())?;
        let unit = match time.as_bytes()[at] {
            b'H' => 3600,
            b'M' => 60,
            b'S' => 1,
            _ => return None,
        };
        let n = i64::from(time[..at].parse::<u32>().ok()?);
        total += n * unit;
        time = &time[at + 1..];
    }
    Some(total)
}

/// Parse `YYYY-MM-DD` to midnight UTC. `None` if it isn't a real date.
pub fn parse_iso_date(s: &str) -> Option<i64> {
    let s = s.trim();
    let b = s.as_bytes();
    if b.len() != 10
        || b[4] != b'-'
        || b[7] != b'-'
        || !b[0..4].iter().all(u8::is_ascii_digit)
        || !b[5..7].iter().all(u8::is_ascii_digit)
        || !b[8..10].iter().all(u8::is_ascii_digit)
    {
        return None;
    }
    let y: i64 = s[0..4].parse().ok()?;
    let m: u32 = s[5..7].parse().ok()?;
    let d: u32 = s[8..10].parse().ok()?;
    if !(1970..=9999).contains(&y) || !(1..=12).contains(&m) || d == 0 {
        return None;
    }
    let days = days_from_civil(y, m, d);
    // Reject 31 Feb and the like by round-tripping.
    (civil_from_days(days) == (y, m, d)).then_some(days * 86_400)
}

/// A time from a log, for a table cell: `iso` for `<time datetime>`, and
/// `short` to show, in UTC. `iso` is `None` when the text isn't a UTC time
/// Keyring can read; the cell then shows the text as it is, with no
/// `<time>`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct LogTime {
    /// `2026-11-18T05:22:09.123Z`, milliseconds kept when the log has them.
    pub iso: Option<String>,
    /// `18 Nov 2026, 05:22`, or the text as given when it couldn't be read.
    pub short: String,
}

/// Read a Log Analytics time such as `2026-11-18T05:22:09.1234567Z`: the
/// whole text must be `YYYY-MM-DDTHH:MM:SS`, an optional fraction, then
/// `Z`. Anything else (an offset, trailing text, a leap second, an empty
/// value) isn't guessed at: it comes back as text, with no ISO time.
pub fn log_time(raw: &str) -> LogTime {
    parse_log_time(raw).unwrap_or_else(|| LogTime {
        iso: None,
        short: raw.to_owned(),
    })
}

/// `raw` in a form that sorts by time as text: without its `Z`. Log
/// Analytics leaves trailing zeros off the fraction and `Z` sorts after
/// `.`, so with it `09Z` would count as later than `09.5Z`.
pub(crate) fn log_time_key(raw: &str) -> &str {
    raw.strip_suffix('Z').unwrap_or(raw)
}

fn parse_log_time(raw: &str) -> Option<LogTime> {
    let body = raw.strip_suffix('Z')?;
    let (date, clock) = body.split_once('T')?;
    if date.len() != 10 || date.trim() != date {
        return None;
    }
    let day = parse_iso_date(date)?;
    let (hms, fraction) = match clock.split_once('.') {
        Some((hms, f)) => (hms, Some(f)),
        None => (clock, None),
    };
    let digits = |t: &str| t.len() == 2 && t.bytes().all(|b| b.is_ascii_digit());
    let mut parts = hms.split(':');
    let (h, m, sec) = (parts.next()?, parts.next()?, parts.next()?);
    if parts.next().is_some() || !digits(h) || !digits(m) || !digits(sec) {
        return None;
    }
    let (h, m, sec): (u32, u32, u32) = (h.parse().ok()?, m.parse().ok()?, sec.parse().ok()?);
    // No leap seconds: `<time>` can't hold one.
    if h > 23 || m > 59 || sec > 59 {
        return None;
    }
    let millis = match fraction {
        None => String::new(),
        Some(f) if !f.is_empty() && f.len() <= 9 && f.bytes().all(|b| b.is_ascii_digit()) => {
            format!(".{:0<3}", &f[..f.len().min(3)])
        }
        Some(_) => return None,
    };
    Some(LogTime {
        iso: Some(format!("{date}T{h:02}:{m:02}:{sec:02}{millis}Z")),
        short: format!("{}, {h:02}:{m:02}", format_date(day)),
    })
}

/// Days on the calendar, in UTC, from `now` to `ts`: 0 on the same date,
/// whatever the hours. Everything here shows dates in UTC, so what is called
/// "today" has today's date beside it.
pub fn whole_days(ts: i64, now: i64) -> i64 {
    ts.div_euclid(86_400) - now.div_euclid(86_400)
}

/// Is `ts` no more than `days` days off? Counted as [`relative_days`] says
/// it, so what a page calls "in 30 days" is within 30 days on that page.
pub fn within_days(ts: i64, now: i64, days: i64) -> bool {
    whole_days(ts, now) <= days
}

/// "in 3 days", "today", "5 days ago", by the calendar ([`whole_days`]).
pub fn relative_days(ts: i64, now: i64) -> String {
    let days = whole_days(ts, now);
    match days {
        0 => "today".into(),
        1 => "in 1 day".into(),
        -1 => "1 day ago".into(),
        d if d > 0 => format!("in {d} days"),
        d => format!("{} days ago", d.unsigned_abs()),
    }
}

/// `DD-MM-YYYY`, as the note on a share's role assignment has its last day.
pub fn format_dmy(ts: i64) -> String {
    let (y, m, d) = civil_from_days(ts.div_euclid(86_400));
    format!("{d:02}-{m:02}-{y:04}")
}

/// Parse an RFC 3339 date-time (such as `2026-11-02T03:00:00Z` or
/// `2026-11-02T13:00:00+10:00`) into Unix seconds. When `allow_bare_utc` is
/// true, an omitted trailing timezone is treated as UTC (some Azure ARM
/// fields omit `Z`).
pub fn parse_rfc3339(s: &str, allow_bare_utc: bool) -> Option<i64> {
    if s.len() > 64 || !s.is_ascii() {
        return None;
    }
    let (date, rest) = (s.get(..10)?, s.get(10..)?);
    let day = parse_iso_date(date)?;
    let rest = rest.strip_prefix(['T', 't'])?;
    let two = |p: &str| {
        (p.len() == 2 && p.bytes().all(|b| b.is_ascii_digit()))
            .then(|| p.parse::<i64>().ok())
            .flatten()
    };
    let (h, m, sec) = (
        two(rest.get(0..2)?)?,
        two(rest.get(3..5)?)?,
        two(rest.get(6..8)?)?,
    );
    if rest.get(2..3)? != ":" || rest.get(5..6)? != ":" || h > 23 || m > 59 || sec > 60 {
        return None;
    }
    let mut zone = rest.get(8..)?;
    if let Some(frac) = zone.strip_prefix('.') {
        let digits = frac.bytes().take_while(u8::is_ascii_digit).count();
        if digits == 0 {
            return None;
        }
        zone = &frac[digits..];
    }
    let offset = match zone {
        "Z" | "z" => 0,
        "" if allow_bare_utc => 0,
        _ => {
            let sign = match zone.get(0..1)? {
                "+" => 1,
                "-" => -1,
                _ => return None,
            };
            if zone.len() != 6 || zone.get(3..4)? != ":" {
                return None;
            }
            let (oh, om) = (two(zone.get(1..3)?)?, two(zone.get(4..6)?)?);
            if oh > 23 || om > 59 {
                return None;
            }
            sign * (oh * 3600 + om * 60)
        }
    };
    Some(day + h * 3600 + m * 60 + sec.min(59) - offset)
}

/// Parse an RFC 7231 IMF-fixdate (`Tue, 17 Nov 2026 09:30:05 GMT`) into Unix
/// seconds. Rejects dates that do not round-trip or whose weekday disagrees.
pub fn parse_imf_fixdate(s: &str) -> Option<u64> {
    const DAYS: [&str; 7] = ["Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"];
    let b = s.as_bytes();
    if b.len() != 29
        || !s.is_ascii()
        || &b[3..5] != b", "
        || b[7] != b' '
        || b[11] != b' '
        || b[16] != b' '
        || b[19] != b':'
        || b[22] != b':'
        || &b[25..29] != b" GMT"
    {
        return None;
    }
    let digits = |part: &str| {
        part.bytes()
            .all(|c| c.is_ascii_digit())
            .then(|| part.parse::<u32>().ok())
            .flatten()
    };
    let d = digits(&s[5..7])?;
    let m = u32::try_from(MONTHS.iter().position(|&name| name == &s[8..11])?).ok()? + 1;
    let y = i64::from(digits(&s[12..16])?);
    let h = i64::from(digits(&s[17..19])?);
    let min = i64::from(digits(&s[20..22])?);
    let sec = i64::from(digits(&s[23..25])?);
    if !(1970..=9999).contains(&y) || d == 0 || h > 23 || min > 59 || sec > 59 {
        return None;
    }
    let days = days_from_civil(y, m, d);
    if civil_from_days(days) != (y, m, d) || DAYS[days.rem_euclid(7) as usize] != &s[0..3] {
        return None;
    }
    u64::try_from(days * 86_400 + h * 3600 + min * 60 + sec).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn durations_with_a_time_part_are_read() {
        for (text, seconds) in [
            ("P1D", 86_400),
            ("P180D", 180 * 86_400),
            ("P1Y", 365 * 86_400),
            ("PT8H", 8 * 3600),
            ("PT8H30M", 8 * 3600 + 1800),
            ("P1DT12H0M5S", 86_400 + 12 * 3600 + 5),
        ] {
            assert_eq!(iso_seconds(text), Some(seconds), "{text}");
        }
        for bad in [
            "",
            "P",
            "T1H",
            "8H",
            "PT8",
            "PTH",
            "P1",
            "PT1D",
            "PT8H\u{e9}",
        ] {
            assert_eq!(iso_seconds(bad), None, "{bad}");
        }
    }

    #[test]
    fn log_times_are_read_whole_or_not_at_all() {
        let t = log_time("2026-11-18T05:22:09.1234567Z");
        assert_eq!(t.iso.as_deref(), Some("2026-11-18T05:22:09.123Z"));
        assert_eq!(t.short, "18 Nov 2026, 05:22");
        let t = log_time("2026-11-18T05:22:09.4Z");
        assert_eq!(t.iso.as_deref(), Some("2026-11-18T05:22:09.400Z"));
        assert_eq!(
            log_time("2026-11-18T05:22:09Z").iso.as_deref(),
            Some("2026-11-18T05:22:09Z")
        );
        for bad in [
            "",
            "2026-11-18T05:22:09",
            "2026-11-18T05:22:09garbage",
            "2026-11-18T05:22:09+02:00",
            "2026-11-18T05:22:09.Z",
            "2026-11-18T05:22:09.12aZ",
            "2026-11-18T05:22:60Z",
            "2026-11-18T24:00:00Z",
            "2026-02-31T05:22:09Z",
            "2026-11-18 05:22:09Z",
            "2026-11-18T5:22:09Z",
        ] {
            let t = log_time(bad);
            assert_eq!(t.iso, None, "{bad}");
            assert_eq!(t.short, bad);
        }
    }

    #[test]
    fn log_times_sort_in_order_whatever_the_length_of_the_fraction() {
        let in_order = [
            "2026-11-18T05:22:08.9999999Z",
            "2026-11-18T05:22:09Z",
            "2026-11-18T05:22:09.05Z",
            "2026-11-18T05:22:09.5Z",
            "2026-11-18T05:22:09.51Z",
            "2026-11-18T05:22:09.512Z",
            "2026-11-18T05:22:10Z",
        ];
        assert!(in_order.is_sorted_by(|a, b| log_time_key(a) < log_time_key(b)));
    }

    #[test]
    fn round_trips_known_dates() {
        assert_eq!(format_date(0), "1 Jan 1970");
        assert_eq!(format_date(951_782_400), "29 Feb 2000");
        assert_eq!(format_datetime(1_794_233_100), "9 Nov 2026, 14:05 UTC");
        assert_eq!(iso_date(1_794_225_900), "2026-11-09");
        assert_eq!(parse_iso_date("2026-11-09"), Some(1_794_182_400));
        assert_eq!(parse_iso_date("2000-02-29"), Some(951_782_400));
    }

    #[test]
    fn rejects_bad_dates() {
        for bad in [
            // Rust reads "+5" as a number, so each part must be digits.
            "+026-05-01",
            "2026-+5-01",
            "2026-05-+1",
            "",
            "2026-02-30",
            "2026-13-01",
            "2026-00-10",
            "1969-12-31",
            "abc",
            "2026-1",
        ] {
            assert_eq!(parse_iso_date(bad), None, "{bad}");
        }
    }

    #[test]
    fn relative() {
        let now = 1_000_000;
        assert_eq!(relative_days(now + 3 * 86_400, now), "in 3 days");
        assert_eq!(relative_days(now + 3600, now), "today");
        // 1970-01-12, at 13:46. An expiry is the last second of its day.
        let midnight = 11 * 86_400;
        for (ts, now, says) in [
            (midnight - 1, midnight, "1 day ago"),
            (midnight - 1, midnight + 86_399, "1 day ago"),
            (midnight + 86_399, midnight, "today"),
            (midnight + 86_400, midnight + 86_399, "in 1 day"),
            (midnight - 1, midnight - 86_400, "today"),
        ] {
            assert_eq!(relative_days(ts, now), says, "{ts} at {now}");
        }
        assert_eq!(relative_days(now - 86_400, now), "1 day ago");
        assert_eq!(relative_days(now - 5 * 86_400, now), "5 days ago");
    }

    #[test]
    fn imf_fixdate_parses_and_rejects_bad_dates() {
        for (text, expected) in [
            ("Thu, 01 Jan 1970 00:00:00 GMT", 0),
            ("Tue, 29 Feb 2000 12:34:56 GMT", 951_827_696),
            ("Tue, 17 Nov 2026 09:30:05 GMT", 1_794_907_805),
        ] {
            assert_eq!(parse_imf_fixdate(text), Some(expected), "{text}");
            let formatted = crate::notify::sender::imf_fixdate(
                std::time::UNIX_EPOCH + std::time::Duration::from_secs(expected),
            );
            assert_eq!(formatted, text);
        }
        for bad in [
            "",
            // Wrong weekday for 17 Nov 2026.
            "Mon, 17 Nov 2026 09:30:05 GMT",
            // Non-existent calendar date.
            "Tue, 30 Feb 2026 09:30:05 GMT",
            // Non-GMT timezone.
            "Tue, 17 Nov 2026 09:30:05 UTC",
            // Leap second or out-of-range hour.
            "Tue, 17 Nov 2026 09:30:60 GMT",
            "Tue, 17 Nov 2026 24:00:00 GMT",
            // Pre-epoch year.
            "Wed, 31 Dec 1969 23:59:59 GMT",
            // Wrong month / case / length / sign.
            "Tue, 17 nov 2026 09:30:05 GMT",
            "Tue, 7 Nov 2026 09:30:05 GMT",
            "Tue, +7 Nov 2026 09:30:05 GMT",
        ] {
            assert_eq!(parse_imf_fixdate(bad), None, "{bad}");
        }
    }
}
