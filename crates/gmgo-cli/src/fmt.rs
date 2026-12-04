//! Formatting helpers for terminal output.

use gmgo_core::now;

pub(crate) fn fmt_time(ts: u64) -> String {
    let ago = now().saturating_sub(ts);
    match ago {
        0..=59 => format!("{ago}s ago"),
        60..=3599 => format!("{}m ago", ago / 60),
        3600..=86399 => format!("{}h ago", ago / 3600),
        _ => format!("{}d ago", ago / 86400),
    }
}
