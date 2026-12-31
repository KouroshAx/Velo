use std::sync::mpsc;

#[derive(Debug, Clone)]
enum HotkeyCmd {
    Update { enabled: bool, combo: String },
    Shutdown,
}

pub struct HotkeyController {
    tx: mpsc::Sender<HotkeyCmd>,
    #[cfg(windows)]
    thread_id: u32,
}

impl HotkeyController {
    pub fn start(enabled: bool, combo: String, on_trigger: impl Fn() + Send + 'static) -> Self {
        let (tx, rx) = mpsc::channel::<HotkeyCmd>();
        let (tid_tx, tid_rx) = mpsc::channel::<u32>();

        std::thread::spawn(move || {
            #[cfg(windows)]
            run_windows_hotkey_loop(enabled, combo, rx, tid_tx, on_trigger);
            #[cfg(not(windows))]
            {
                let _ = (enabled, combo, rx, on_trigger);
                let _ = tid_tx.send(0);
            }
        });

        let thread_id = tid_rx.recv().unwrap_or(0);
        Self {
            tx,
            #[cfg(windows)]
            thread_id,
        }
    }

    pub fn update(&self, enabled: bool, combo: String) {
        let _ = self.tx.send(HotkeyCmd::Update { enabled, combo });
        self.wake_thread();
    }

    pub fn shutdown(&self) {
        let _ = self.tx.send(HotkeyCmd::Shutdown);
        self.wake_thread();
    }

    #[cfg(windows)]
    fn wake_thread(&self) {
        use windows::Win32::Foundation::{LPARAM, WPARAM};
        use windows::Win32::UI::WindowsAndMessaging::{PostThreadMessageW, WM_APP};
        if self.thread_id != 0 {
            unsafe {
                let _ = PostThreadMessageW(self.thread_id, WM_APP + 1, WPARAM(0), LPARAM(0));
            }
        }
    }

    #[cfg(not(windows))]
    fn wake_thread(&self) {}
}

#[cfg(windows)]
fn run_windows_hotkey_loop(
    initial_enabled: bool,
    initial_combo: String,
    rx: mpsc::Receiver<HotkeyCmd>,
    tid_tx: mpsc::Sender<u32>,
    on_trigger: impl Fn() + Send + 'static,
) {
    use windows::Win32::System::Threading::GetCurrentThreadId;
    use windows::Win32::UI::Input::KeyboardAndMouse::{
        RegisterHotKey, UnregisterHotKey, HOT_KEY_MODIFIERS, MOD_ALT, MOD_CONTROL, MOD_NOREPEAT,
        MOD_SHIFT, MOD_WIN,
    };
    use windows::Win32::UI::WindowsAndMessaging::{
        GetMessageW, PeekMessageW, MSG, PM_NOREMOVE, WM_APP, WM_HOTKEY,
    };

    const HOTKEY_ID: i32 = 1;

    unsafe {
        let mut init_msg = MSG::default();
        let _ = PeekMessageW(&mut init_msg, None, 0, 0, PM_NOREMOVE);
        let _ = tid_tx.send(GetCurrentThreadId());

        let apply = |enabled: bool, combo: &str| {
            let _ = UnregisterHotKey(None, HOTKEY_ID);
            if enabled {
                if let Some((mods, vk)) = parse_hotkey_combo(combo) {
                    let mut flags = HOT_KEY_MODIFIERS(MOD_NOREPEAT.0);
                    if mods.0 {
                        flags |= MOD_CONTROL;
                    }
                    if mods.1 {
                        flags |= MOD_ALT;
                    }
                    if mods.2 {
                        flags |= MOD_SHIFT;
                    }
                    if mods.3 {
                        flags |= MOD_WIN;
                    }
                    let _ = RegisterHotKey(None, HOTKEY_ID, flags, vk);
                }
            }
        };

        apply(initial_enabled, &initial_combo);

        let mut msg = MSG::default();
        while GetMessageW(&mut msg, None, 0, 0).as_bool() {
            if msg.message == WM_HOTKEY && msg.wParam.0 as i32 == HOTKEY_ID {
                on_trigger();
            } else if msg.message == WM_APP + 1 {
                while let Ok(cmd) = rx.try_recv() {
                    match cmd {
                        HotkeyCmd::Update { enabled, combo } => apply(enabled, &combo),
                        HotkeyCmd::Shutdown => {
                            let _ = UnregisterHotKey(None, HOTKEY_ID);
                            return;
                        }
                    }
                }
            }
        }
        let _ = UnregisterHotKey(None, HOTKEY_ID);
    }
}

pub fn parse_hotkey_combo(combo: &str) -> Option<((bool, bool, bool, bool), u32)> {
    let mut ctrl = false;
    let mut alt = false;
    let mut shift = false;
    let mut win = false;
    let mut vk: Option<u32> = None;

    for raw in combo.split('+') {
        let part = raw.trim().to_uppercase();
        match part.as_str() {
            "CTRL" | "CONTROL" => ctrl = true,
            "ALT" => alt = true,
            "SHIFT" => shift = true,
            "WIN" | "SUPER" => win = true,
            s if s.len() == 1 => {
                let b = s.as_bytes()[0];
                if b.is_ascii_alphanumeric() {
                    vk = Some(b as u32);
                }
            }
            s if s.starts_with('F') && s.len() <= 3 => {
                if let Ok(n) = s[1..].parse::<u32>() {
                    if (1..=12).contains(&n) {
                        vk = Some(0x70 + (n - 1));
                    }
                }
            }
            "SPACE" => vk = Some(0x20),
            _ => {}
        }
    }

    let key = vk?;
    if !ctrl && !alt && !shift && !win {
        return None;
    }
    Some(((ctrl, alt, shift, win), key))
}
