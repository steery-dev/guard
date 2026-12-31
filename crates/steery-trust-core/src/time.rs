//! Verbatim RFC 3339 [`Timestamp`] and parser shared across trust envelopes and clients.

use std::fmt;

use jiff::{Timestamp as JiffTimestamp, civil, tz::Offset};

/// Parse an RFC 3339 instant (`YYYY-MM-DD[T|t| ]HH:MM:SS[.frac](Z|z|±HH:MM)`), refusing leap
/// seconds (`:60`) and clamping late-December-9999 instants monotonically to `jiff::Timestamp::MAX`
/// while callers keep signed verbatim bytes in [`Timestamp`].
pub fn parse_rfc3339(text: &str) -> Result<JiffTimestamp, jiff::Error> {
    let bad = || jiff::Error::from_args(format_args!("{text:?} is not an RFC 3339 time"));
    let bytes = text.as_bytes();
    if bytes.len() < 19
        || bytes[4] != b'-'
        || bytes[7] != b'-'
        || !matches!(bytes[10], b'T' | b't' | b' ')
        || bytes[13] != b':'
        || bytes[16] != b':'
    {
        return Err(bad());
    }
    let number = |at: usize, len: usize| {
        bytes[at..at + len].iter().try_fold(0i16, |n, &digit| {
            digit
                .is_ascii_digit()
                .then(|| n * 10 + i16::from(digit - b'0'))
        })
    };
    let field = |at: usize| number(at, 2).and_then(|n| i8::try_from(n).ok());
    let (Some(year), Some(month), Some(day), Some(hour), Some(minute), Some(second)) = (
        number(0, 4),
        field(5),
        field(8),
        field(11),
        field(14),
        field(17),
    ) else {
        return Err(bad());
    };
    let mut rest = &text[19..];
    let mut nanos = 0;
    if let Some(fraction) = rest.strip_prefix('.') {
        let digits = fraction.bytes().take_while(u8::is_ascii_digit).count();
        if digits == 0 {
            return Err(bad());
        }
        let kept = &fraction[..digits.min(9)];
        nanos = kept.parse::<i32>().map_err(|_| bad())? * 10i32.pow(9 - kept.len() as u32);
        rest = &fraction[digits..];
    }
    let seconds = match rest {
        "Z" | "z" => 0,
        _ => {
            let (sign, clock) = if let Some(clock) = rest.strip_prefix('+') {
                (1, clock)
            } else if let Some(clock) = rest.strip_prefix('-').or(rest.strip_prefix('\u{2212}')) {
                (-1, clock)
            } else {
                return Err(bad());
            };
            let clock = clock.as_bytes();
            let digit = |at: usize| {
                clock
                    .get(at)
                    .filter(|digit| digit.is_ascii_digit())
                    .map(|digit| i32::from(digit - b'0'))
            };
            let (Some(h1), Some(h2), Some(b':'), Some(m1 @ 0..=5), Some(m2), None) = (
                digit(0),
                digit(1),
                clock.get(2).copied(),
                digit(3),
                digit(4),
                clock.get(5),
            ) else {
                return Err(bad());
            };
            let (hours, minutes) = (h1 * 10 + h2, m1 * 10 + m2);
            if hours > 23 {
                return Err(bad());
            }
            sign * (hours * 3600 + minutes * 60)
        }
    };
    let at =
        civil::DateTime::new(year, month, day, hour, minute, second, nanos).map_err(|_| bad())?;
    let offset = Offset::from_seconds(seconds)?;
    match offset.to_timestamp(at) {
        Ok(ts) => Ok(ts),
        Err(_) if year == 9999 && month == 12 && day >= 29 => Ok(JiffTimestamp::MAX),
        Err(err) => Err(err),
    }
}

/// An RFC 3339 instant kept exactly as its author wrote it.
///
/// `Response.at` and `Envelope.at` sit inside signed bytes, so re-rendering from a parsed instant
/// (`Z` for `+00:00`, three fractional digits for `.1`) would invalidate signatures. Bytes stay
/// verbatim; [`Timestamp::parse`] exists for freshness checks and display, never re-serialization.
#[derive(Debug, Clone, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
#[serde(transparent)]
pub struct Timestamp(String);

impl Timestamp {
    /// Wrap bytes that already are an RFC 3339 instant. Unparseable input is refused here rather
    /// than at signature time.
    pub fn new(value: impl Into<String>) -> Result<Self, jiff::Error> {
        let value = value.into();
        parse_rfc3339(&value)?;
        Ok(Self(value))
    }

    /// Now, to millisecond precision in UTC.
    pub fn now() -> Self {
        Self::from(JiffTimestamp::now())
    }

    /// The bytes, for the signature message and for storage.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The instant, for freshness windows and display.
    pub fn parse<T: From<JiffTimestamp>>(&self) -> Result<T, jiff::Error> {
        parse_rfc3339(&self.0).map(T::from)
    }
}

impl fmt::Display for Timestamp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl From<JiffTimestamp> for Timestamp {
    fn from(at: JiffTimestamp) -> Self {
        Self(format!("{at:.3}"))
    }
}

#[cfg(feature = "schema")]
impl schemars::JsonSchema for Timestamp {
    fn schema_name() -> std::borrow::Cow<'static, str> {
        "Timestamp".into()
    }

    fn json_schema(_: &mut schemars::SchemaGenerator) -> schemars::Schema {
        schemars::json_schema!({
            "type": "string",
            "format": "date-time",
            "description": "An RFC 3339 instant, kept byte-for-byte as its author wrote it because a signature covers it.",
        })
    }
}
