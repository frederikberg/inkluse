//! Times on the command line: a date (`2026-12-01`, midnight UTC), a date
//! and time with an explicit zone (`2026-12-01T18:30Z`,
//! `2026-12-01T18:30:00+01:00`), or milliseconds since the epoch.

use crate::fail::{Fail, Result};

/// Days from 1970-01-01 to a proleptic Gregorian date.
fn days(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn num(s: &str, what: &str) -> Result<i64> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(Fail::usage(format!("{what}: `{s}` is not a number")));
    }
    s.parse()
        .map_err(|_| Fail::usage(format!("{what}: `{s}` is out of range")))
}

/// A UTC offset `Z`, `+HH:MM` or `-HH:MM`, in minutes.
pub fn offset(s: &str) -> Result<i32> {
    if s == "Z" {
        return Ok(0);
    }
    let sign = match s.as_bytes().first() {
        Some(b'+') => 1,
        Some(b'-') => -1,
        _ => return Err(Fail::usage(format!("`{s}` is not Z, +HH:MM or -HH:MM"))),
    };
    let (h, m) = s[1..]
        .split_once(':')
        .ok_or_else(|| Fail::usage(format!("`{s}` is not +HH:MM or -HH:MM")))?;
    let (h, m) = (num(h, "offset hours")?, num(m, "offset minutes")?);
    if h > 23 || m > 59 {
        return Err(Fail::usage(format!("`{s}` is not an offset")));
    }
    Ok(sign * (h * 60 + m) as i32)
}

/// Milliseconds since the epoch for a time as the module doc describes.
pub fn parse(s: &str) -> Result<i64> {
    if !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()) {
        return num(s, "time");
    }
    let (date, rest) = s.split_once('T').unwrap_or((s, ""));
    let parts: Vec<&str> = date.split('-').collect();
    let [y, m, d] = parts[..] else {
        return Err(Fail::usage(format!(
            "`{s}` is not a time: use 2026-12-01, 2026-12-01T18:30Z, 2026-12-01T18:30+01:00 or milliseconds"
        )));
    };
    let (y, m, d) = (num(y, "year")?, num(m, "month")?, num(d, "day")?);
    if !(1..=12).contains(&m) || !(1..=31).contains(&d) {
        return Err(Fail::usage(format!("`{s}` is not a date")));
    }
    let mut ms = days(y, m, d) * 86_400_000;
    if !rest.is_empty() {
        let at = rest.find(['Z', '+', '-']).ok_or_else(|| {
            Fail::usage(format!("`{s}`: a time of day needs a zone (Z or +HH:MM)"))
        })?;
        let (clock, zone) = rest.split_at(at);
        let hms: Vec<&str> = clock.split(':').collect();
        let (h, mi, sec) = match hms[..] {
            [h, mi] => (num(h, "hour")?, num(mi, "minute")?, 0),
            [h, mi, sec] => (num(h, "hour")?, num(mi, "minute")?, num(sec, "second")?),
            _ => return Err(Fail::usage(format!("`{s}` is not a time of day"))),
        };
        if h > 23 || mi > 59 || sec > 59 {
            return Err(Fail::usage(format!("`{s}` is not a time of day")));
        }
        ms += ((h * 60 + mi) * 60 + sec) * 1000 - i64::from(offset(zone)?) * 60_000;
    }
    Ok(ms)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dates_times_and_zones() {
        assert_eq!(parse("1970-01-01").unwrap(), 0);
        assert_eq!(parse("2026-12-01").unwrap(), 1_796_083_200_000);
        assert_eq!(parse("2026-12-01T01:00+01:00").unwrap(), 1_796_083_200_000);
        assert_eq!(parse("2024-02-29T23:59:59Z").unwrap(), 1_709_251_199_000);
        assert!(
            parse("2026-12-01T10:00").is_err(),
            "a time of day needs a zone"
        );
        assert!(parse("yesterday").is_err());
        assert_eq!(offset("-02:30").unwrap(), -150);
    }
}
