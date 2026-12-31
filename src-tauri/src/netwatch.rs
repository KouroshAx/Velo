use crate::tun::{detect_physical_interface_with_pref, PhysicalInterfaceInfo};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

pub fn run_network_watcher_loop<F, P>(
    is_tun_active: F,
    get_preferred_if: P,
    on_heal: impl Fn(&PhysicalInterfaceInfo, &str) + Send + 'static,
    shutdown: Arc<AtomicBool>,
) where
    F: Fn() -> bool + Send + 'static,
    P: Fn() -> Option<String> + Send + 'static,
{
    std::thread::spawn(move || {
        let mut last_phys: Option<PhysicalInterfaceInfo> = None;
        let mut pending_phys: Option<(PhysicalInterfaceInfo, u8)> = None;
        let mut last_tick = Instant::now();

        while !shutdown.load(Ordering::Acquire) {
            std::thread::sleep(Duration::from_secs(2));
            if shutdown.load(Ordering::Acquire) {
                break;
            }

            let elapsed = last_tick.elapsed();
            last_tick = Instant::now();
            let woke_from_sleep = elapsed > Duration::from_secs(12);

            if !is_tun_active() {
                last_phys = None;
                pending_phys = None;
                continue;
            }

            if woke_from_sleep {
                // Allow DHCP / Wi-Fi to settle after wake before touching routes
                std::thread::sleep(Duration::from_millis(1500));
                if shutdown.load(Ordering::Acquire) || !is_tun_active() {
                    continue;
                }
            }

            let pref = get_preferred_if();
            let Some(current) = detect_physical_interface_with_pref(pref.as_deref()) else {
                continue;
            };

            if woke_from_sleep {
                on_heal(&current, "System wake detected");
                last_phys = Some(current);
                pending_phys = None;
                continue;
            }

            match &last_phys {
                None => {
                    last_phys = Some(current);
                    pending_phys = None;
                }
                Some(prev) if prev == &current => {
                    pending_phys = None;
                }
                Some(_) => {
                    // Debounce: require 2 consecutive polls (~4s) reporting the exact same new
                    // physical interface before migrating Zeltun routes. Prevents transient route
                    // flickers from NDIS/WinDivert apps from dropping the host's internet.
                    let count = match &pending_phys {
                        Some((cand, c)) if cand == &current => c.saturating_add(1),
                        _ => 1,
                    };
                    if count >= 2 {
                        on_heal(&current, "Physical adapter/gateway change confirmed");
                        last_phys = Some(current);
                        pending_phys = None;
                    } else {
                        pending_phys = Some((current, count));
                    }
                }
            }
        }
    });
}
