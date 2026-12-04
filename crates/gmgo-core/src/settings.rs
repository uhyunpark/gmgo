//! The app's settings. They are kept inside the sealed vault, so another
//! program can't change them by editing a file, and each is one of a few
//! fixed choices, so no stored value can stretch the Touch ID window or the
//! clipboard past what the app offers.

use serde::{Deserialize, Serialize};

use crate::{Error, Result};

/// How long Copy and Reveal in the app skip Touch ID after one.
pub const TOUCH_ID_CHOICES: [u64; 4] = [5 * 60, 10 * 60, 30 * 60, 60 * 60];
/// How long a copied value stays on the clipboard.
pub const CLIPBOARD_CHOICES: [u64; 4] = [15, 30, 60, 120];
const MAX_SHORTCUT_LEN: usize = 64;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    /// After a Touch ID in the app, Copy and Reveal don't ask again for this
    /// long; each use restarts it.
    pub touch_id_secs: u64,
    pub clear_clipboard_secs: u64,
    /// When the screen locks or the Mac sleeps, also end agents' work
    /// sessions, as Lock does. The Touch ID window closes either way.
    pub end_sessions_on_screen_lock: bool,
    /// The search shortcut as the app's accelerator (`CmdOrCtrl+Alt+G`);
    /// `None` is the app's default.
    pub shortcut: Option<String>,
    /// The app has turned Open at login on by itself once (its first
    /// launch), so turning it off stays off.
    pub login_item_offered: bool,
    /// The window has been closed once and the menu bar said where gmgo
    /// went ("Still running here").
    pub menu_bar_hint_shown: bool,
    /// Look for a newer gmgo once a day. On by default.
    pub check_updates: bool,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            touch_id_secs: 10 * 60,
            clear_clipboard_secs: 30,
            end_sessions_on_screen_lock: false,
            shortcut: None,
            login_item_offered: false,
            menu_bar_hint_shown: false,
            check_updates: true,
        }
    }
}

impl Settings {
    /// What the vault holds, with anything outside the choices replaced by
    /// the default. A bad value never stops the vault from opening.
    pub fn normalized(self) -> Self {
        let d = Self::default();
        Self {
            touch_id_secs: Some(self.touch_id_secs)
                .filter(|v| TOUCH_ID_CHOICES.contains(v))
                .unwrap_or(d.touch_id_secs),
            clear_clipboard_secs: Some(self.clear_clipboard_secs)
                .filter(|v| CLIPBOARD_CHOICES.contains(v))
                .unwrap_or(d.clear_clipboard_secs),
            end_sessions_on_screen_lock: self.end_sessions_on_screen_lock,
            shortcut: self.shortcut.filter(|s| shortcut_ok(s)),
            login_item_offered: self.login_item_offered,
            menu_bar_hint_shown: self.menu_bar_hint_shown,
            check_updates: self.check_updates,
        }
    }

    /// A change from the app: every value must be one of the choices.
    pub fn validate(&self) -> Result<()> {
        let bad = |what: &str, v: &dyn std::fmt::Debug| {
            Err(Error::InvalidSetting(format!("{what} can't be {v:?}")))
        };
        if !TOUCH_ID_CHOICES.contains(&self.touch_id_secs) {
            return bad("the Touch ID time", &self.touch_id_secs);
        }
        if !CLIPBOARD_CHOICES.contains(&self.clear_clipboard_secs) {
            return bad("the clipboard time", &self.clear_clipboard_secs);
        }
        match &self.shortcut {
            Some(s) if !shortcut_ok(s) => bad("the shortcut", s),
            _ => Ok(()),
        }
    }
}

/// The app parses the shortcut; this only keeps the stored text plain.
fn shortcut_ok(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= MAX_SHORTCUT_LEN
        && s.chars().all(|c| c.is_ascii_alphanumeric() || c == '+')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_or_bad_values_fall_back_to_the_defaults() {
        let s: Settings = serde_json::from_str("{}").unwrap();
        assert_eq!(s, Settings::default());

        let stored: Settings = serde_json::from_str(
            r#"{"touch_id_secs": 86400, "clear_clipboard_secs": 1, "shortcut": "Cmd+G; rm"}"#,
        )
        .unwrap();
        assert_eq!(stored.normalized(), Settings::default());

        let fine = Settings {
            touch_id_secs: 3600,
            clear_clipboard_secs: 120,
            end_sessions_on_screen_lock: true,
            shortcut: Some("CmdOrCtrl+Shift+Space".into()),
            login_item_offered: true,
            menu_bar_hint_shown: true,
            check_updates: false,
        };
        assert_eq!(fine.clone().normalized(), fine);
    }

    #[test]
    fn changes_outside_the_choices_are_refused() {
        let ok = Settings::default();
        assert!(ok.validate().is_ok());
        for bad in [
            Settings {
                touch_id_secs: 7200,
                ..ok.clone()
            },
            Settings {
                clear_clipboard_secs: 0,
                ..ok.clone()
            },
            Settings {
                shortcut: Some(String::new()),
                ..ok.clone()
            },
        ] {
            assert!(bad.validate().is_err(), "{bad:?}");
        }
    }
}
