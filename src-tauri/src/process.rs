use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RunningProcess {
    pub pid: u32,
    pub exe_name: String,
    pub display_name: String,
    pub path: Option<String>,
}

/// Returns real working set RAM in MiB for `velo.exe` + optional `xray.exe` PID.
#[cfg(windows)]
pub fn read_total_ram_mb(xray_pid: Option<u32>) -> u32 {
    use windows::Win32::Foundation::CloseHandle;
    use windows::Win32::System::ProcessStatus::{GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS};
    use windows::Win32::System::Threading::{
        GetCurrentProcess, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
    };

    let mut total_bytes = 0usize;
    unsafe {
        let mut pmc = PROCESS_MEMORY_COUNTERS::default();
        pmc.cb = std::mem::size_of::<PROCESS_MEMORY_COUNTERS>() as u32;
        if GetProcessMemoryInfo(GetCurrentProcess(), &mut pmc, pmc.cb).is_ok() {
            total_bytes += pmc.WorkingSetSize;
        }
        if let Some(pid) = xray_pid {
            if let Ok(h) = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) {
                let mut xpmc = PROCESS_MEMORY_COUNTERS::default();
                xpmc.cb = std::mem::size_of::<PROCESS_MEMORY_COUNTERS>() as u32;
                if GetProcessMemoryInfo(h, &mut xpmc, xpmc.cb).is_ok() {
                    total_bytes += xpmc.WorkingSetSize;
                }
                let _ = CloseHandle(h);
            }
        }
    }
    ((total_bytes as f64) / (1024.0 * 1024.0)).round().max(1.0) as u32
}

#[cfg(not(windows))]
pub fn read_total_ram_mb(_xray_pid: Option<u32>) -> u32 {
    18
}

const IGNORED_EXES: &[&str] = &[
    "system",
    "registry",
    "smss.exe",
    "csrss.exe",
    "wininit.exe",
    "services.exe",
    "lsass.exe",
    "svchost.exe",
    "fontdrvhost.exe",
    "winlogon.exe",
    "dwm.exe",
    "conhost.exe",
    "sihost.exe",
    "taskhostw.exe",
    "ctfmon.exe",
    "runtimebroker.exe",
    "searchindexer.exe",
    "memory compression",
    "idle",
    "audiodg.exe",
    "spoolsv.exe",
    "wudfhost.exe",
    "dllhost.exe",
    "backgroundtaskhost.exe",
    "velo.exe",
    "xray.exe",
];

fn prettify_name(exe: &str) -> String {
    let stem = exe
        .strip_suffix(".exe")
        .or_else(|| exe.strip_suffix(".EXE"))
        .unwrap_or(exe);
    let mut chars = stem.chars();
    match chars.next() {
        Some(first) => first.to_uppercase().collect::<String>() + chars.as_str(),
        None => exe.to_string(),
    }
}

#[cfg(windows)]
pub fn list_running_processes() -> Vec<RunningProcess> {
    use std::mem::size_of;
    use windows::core::PWSTR;
    use windows::Win32::Foundation::CloseHandle;
    use windows::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
        TH32CS_SNAPPROCESS,
    };
    use windows::Win32::System::Threading::{
        OpenProcess, QueryFullProcessImageNameW, PROCESS_NAME_WIN32,
        PROCESS_QUERY_LIMITED_INFORMATION,
    };

    let mut dedup: BTreeMap<String, RunningProcess> = BTreeMap::new();

    unsafe {
        let Ok(snap) = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) else {
            return Vec::new();
        };

        let mut entry = PROCESSENTRY32W {
            dwSize: size_of::<PROCESSENTRY32W>() as u32,
            ..Default::default()
        };

        if Process32FirstW(snap, &mut entry).is_ok() {
            loop {
                let nul_pos = entry
                    .szExeFile
                    .iter()
                    .position(|&c| c == 0)
                    .unwrap_or(entry.szExeFile.len());
                let exe_name = String::from_utf16_lossy(&entry.szExeFile[..nul_pos]);
                let lower = exe_name.to_ascii_lowercase();

                if !exe_name.is_empty()
                    && !IGNORED_EXES.contains(&lower.as_str())
                    && !dedup.contains_key(&lower)
                {
                    let mut full_path = None;
                    if let Ok(proc_h) =
                        OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, entry.th32ProcessID)
                    {
                        let mut buf = vec![0u16; 512];
                        let mut len = buf.len() as u32;
                        if QueryFullProcessImageNameW(
                            proc_h,
                            PROCESS_NAME_WIN32,
                            PWSTR(buf.as_mut_ptr()),
                            &mut len,
                        )
                        .is_ok()
                        {
                            full_path =
                                Some(String::from_utf16_lossy(&buf[..len as usize]));
                        }
                        let _ = CloseHandle(proc_h);
                    }

                    dedup.insert(
                        lower,
                        RunningProcess {
                            pid: entry.th32ProcessID,
                            display_name: prettify_name(&exe_name),
                            exe_name,
                            path: full_path,
                        },
                    );
                }

                if Process32NextW(snap, &mut entry).is_err() {
                    break;
                }
            }
        }
        let _ = CloseHandle(snap);
    }

    dedup.into_values().collect()
}

#[cfg(not(windows))]
pub fn list_running_processes() -> Vec<RunningProcess> {
    Vec::new()
}
