// src/timezone.rs

use time::{
    format_description::well_known::Rfc3339,
    macros::{format_description, offset},
    OffsetDateTime, UtcOffset,
};
use tracing_subscriber::fmt::time::OffsetTime;

/// Fixed Indochina Time offset for Hanoi & Ho Chi Minh City (`Asia/Ho_Chi_Minh`, UTC+07:00, no DST).
pub const ICT_OFFSET: UtcOffset = offset!(+07:00);
pub const ICT_IANA_ZONE: &str = "Asia/Ho_Chi_Minh (UTC+07:00)";

/// Builds a lock-free `tracing-subscriber` RFC 3339 timer pinned to `UTC+07:00`.
pub fn ict_tracing_timer() -> OffsetTime<Rfc3339> {
    OffsetTime::new(ICT_OFFSET, Rfc3339)
}

/// Current timestamp in Hanoi / Ho Chi Minh City (`UTC+07:00`).
pub fn now_ict() -> OffsetDateTime {
    OffsetDateTime::now_utc().to_offset(ICT_OFFSET)
}

/// Formats `now_ict()` as `2026-12-02T20:36:45+07:00` for JSON APIs (`/api/whoami`).
pub fn now_ict_rfc3339_secs() -> String {
    let fmt = format_description!("[year]-[month]-[day]T[hour]:[minute]:[second]+07:00");
    now_ict()
        .format(&fmt)
        .unwrap_or_else(|_| "1970-01-01T07:00:00+07:00".to_string())
}

/// Formats an `OffsetDateTime` for Vietnamese or English Typst executive PDF headers.
pub fn format_ict_report_stamp(dt: OffsetDateTime, is_vi: bool) -> String {
    let ict = dt.to_offset(ICT_OFFSET);
    if is_vi {
        let fmt = format_description!(
            "[day]/[month]/[year] [hour]:[minute]:[second] ICT (UTC+07:00 · Hà Nội / TP.HCM)"
        );
        ict.format(&fmt).unwrap_or_default()
    } else {
        let fmt = format_description!(
            "[year]-[month]-[day] [hour]:[minute]:[second] ICT (UTC+07:00 · Hanoi / HCMC)"
        );
        ict.format(&fmt).unwrap_or_default()
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    #[test]
    fn ict_formatter_rolls_over_midnight_hanoi_time_correctly() {
        // 2026-12-02T17:30:00Z == 2026-12-03 00:30:00+07:00 in Hanoi/HCMC
        let utc = OffsetDateTime::from_unix_timestamp(1_796_232_600).unwrap();
        assert_eq!(
            format_ict_report_stamp(utc, true),
            "03/12/2026 00:30:00 ICT (UTC+07:00 · Hà Nội / TP.HCM)"
        );
        assert_eq!(
            format_ict_report_stamp(utc, false),
            "2026-12-03 00:30:00 ICT (UTC+07:00 · Hanoi / HCMC)"
        );
    }

    proptest! {
        #[test]
        fn ict_stamp_never_panics_across_valid_unix_epochs(ts in 0i64..4_102_444_800i64) {
            let dt = OffsetDateTime::from_unix_timestamp(ts).unwrap();
            let vi = format_ict_report_stamp(dt, true);
            let en = format_ict_report_stamp(dt, false);
            prop_assert!(vi.contains("UTC+07:00"));
            prop_assert!(en.contains("UTC+07:00"));
        }
    }
}
