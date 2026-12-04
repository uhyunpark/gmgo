//! This polls instead of observing notifications: a missed notification
//! would leave a locked screen unhandled, and a poll catches up on the next
//! tick.

use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

use gmgo_daemon::Daemon;
use tauri::AppHandle;

const TICK: Duration = Duration::from_secs(2);
/// The wall clock got this much ahead of the monotonic one: the Mac slept.
/// macOS stops the monotonic clock in sleep, while App Nap or a busy
/// machine delays both clocks alike, so a late tick is not mistaken for
/// sleep.
const SLEPT: Duration = Duration::from_secs(30);

pub fn watch(app: AppHandle, daemon: Arc<Daemon>) {
    tauri::async_runtime::spawn(async move {
        let mut last = (Instant::now(), SystemTime::now());
        let mut was_locked = false;
        loop {
            tokio::time::sleep(TICK).await;
            let now = (Instant::now(), SystemTime::now());
            let ran = now.0 - last.0;
            let slept = now
                .1
                .duration_since(last.1)
                .is_ok_and(|wall| wall > ran + SLEPT);
            last = now;
            let locked = screen_locked();
            // Waking usually shows the lock screen too: handle that once.
            if (slept || locked) && !was_locked {
                let why = if slept {
                    "the Mac slept"
                } else {
                    "the screen locked"
                };
                crate::app_lock(&app, &daemon, Some(why));
            }
            was_locked = locked;
        }
    });
}

#[cfg(target_os = "macos")]
fn screen_locked() -> bool {
    use core_foundation::base::{CFType, TCFType};
    use core_foundation::boolean::CFBoolean;
    use core_foundation::dictionary::{CFDictionary, CFDictionaryRef};
    use core_foundation::number::CFNumber;
    use core_foundation::string::CFString;

    #[link(name = "CoreGraphics", kind = "framework")]
    extern "C" {
        fn CGSessionCopyCurrentDictionary() -> CFDictionaryRef;
    }
    // SAFETY: no arguments; returns a dictionary the caller owns, or null
    // outside a login session.
    let raw = unsafe { CGSessionCopyCurrentDictionary() };
    if raw.is_null() {
        return false;
    }
    // SAFETY: `raw` is non-null and owned by us (the Copy rule), so the
    // wrapper releases it once.
    let dict: CFDictionary<CFString, CFType> = unsafe { TCFType::wrap_under_create_rule(raw) };
    // The key is absent while unlocked. Its value is a boolean, but a
    // number is accepted too: misreading it would leave a locked screen
    // unhandled.
    let Some(v) = dict.find(CFString::from_static_string("CGSSessionScreenIsLocked")) else {
        return false;
    };
    if let Some(b) = v.downcast::<CFBoolean>() {
        return b.into();
    }
    v.downcast::<CFNumber>()
        .and_then(|n| n.to_i64())
        .is_some_and(|n| n != 0)
}

#[cfg(not(target_os = "macos"))]
fn screen_locked() -> bool {
    false
}
