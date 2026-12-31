use anyhow::{anyhow, Result};

const ELEVATED_TASK_NAME: &str = "VeloElevatedHelper";

#[cfg(windows)]
pub fn is_elevated() -> bool {
    use std::mem::size_of;
    use windows::Win32::Foundation::{CloseHandle, HANDLE};
    use windows::Win32::Security::{
        GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY,
    };
    use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    unsafe {
        let mut token = HANDLE::default();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token).is_err() {
            return false;
        }
        let mut elevation = TOKEN_ELEVATION::default();
        let mut ret_len = 0u32;
        let ok = GetTokenInformation(
            token,
            TokenElevation,
            Some(&mut elevation as *mut _ as *mut _),
            size_of::<TOKEN_ELEVATION>() as u32,
            &mut ret_len,
        )
        .is_ok();
        let _ = CloseHandle(token);
        ok && elevation.TokenIsElevated != 0
    }
}

#[cfg(not(windows))]
pub fn is_elevated() -> bool {
    false
}

#[cfg(windows)]
pub fn is_helper_service_installed() -> bool {
    hidden_cmd("schtasks")
        .args(["/Query", "/TN", ELEVATED_TASK_NAME])
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

#[cfg(not(windows))]
pub fn is_helper_service_installed() -> bool {
    false
}

#[cfg(windows)]
pub fn install_helper_service() -> Result<()> {
    if !is_elevated() {
        return Err(anyhow!(
            "Administrator privileges are required once to install the Zero-UAC helper. Click 'Elevate' in General settings first."
        ));
    }
    let exe = std::env::current_exe()?;
    let tr = format!("\"{}\"", exe.to_string_lossy());
    let out = hidden_cmd("schtasks")
        .args([
            "/Create",
            "/TN",
            ELEVATED_TASK_NAME,
            "/TR",
            &tr,
            "/SC",
            "ONLOGON",
            "/RL",
            "HIGHEST",
            "/F",
        ])
        .output()?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr);
        return Err(anyhow!("Failed to install helper task: {}", err.trim()));
    }
    Ok(())
}

#[cfg(not(windows))]
pub fn install_helper_service() -> Result<()> {
    Err(anyhow!("Windows only"))
}

#[cfg(windows)]
pub fn uninstall_helper_service() -> Result<()> {
    if !is_elevated() {
        return Err(anyhow!(
            "Administrator privileges are required to remove the Zero-UAC helper."
        ));
    }
    let out = hidden_cmd("schtasks")
        .args(["/Delete", "/TN", ELEVATED_TASK_NAME, "/F"])
        .output()?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr);
        return Err(anyhow!("Failed to remove helper task: {}", err.trim()));
    }
    Ok(())
}

#[cfg(not(windows))]
pub fn uninstall_helper_service() -> Result<()> {
    Ok(())
}

#[cfg(windows)]
pub fn relaunch_as_admin() -> Result<()> {
    if is_helper_service_installed() {
        if let Ok(o) = hidden_cmd("schtasks")
            .args(["/Run", "/TN", ELEVATED_TASK_NAME])
            .output()
        {
            if o.status.success() {
                return Ok(());
            }
        }
    }

    use std::os::windows::ffi::OsStrExt;
    use windows::core::PCWSTR;
    use windows::Win32::UI::Shell::ShellExecuteW;
    use windows::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

    let exe = std::env::current_exe()?;
    let verb: Vec<u16> = "runas\0".encode_utf16().collect();
    let file: Vec<u16> = exe.as_os_str().encode_wide().chain(Some(0)).collect();

    let h = unsafe {
        ShellExecuteW(
            None,
            PCWSTR(verb.as_ptr()),
            PCWSTR(file.as_ptr()),
            PCWSTR::null(),
            PCWSTR::null(),
            SW_SHOWNORMAL,
        )
    };
    if (h.0 as isize) <= 32 {
        return Err(anyhow!("UAC elevation cancelled or failed."));
    }
    Ok(())
}

#[cfg(not(windows))]
pub fn relaunch_as_admin() -> Result<()> {
    Err(anyhow!("Elevation is only supported on Windows"))
}

#[cfg(windows)]
fn hidden_cmd(program: &str) -> std::process::Command {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let mut c = std::process::Command::new(program);
    c.creation_flags(CREATE_NO_WINDOW);
    c
}
