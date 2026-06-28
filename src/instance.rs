use std::path::PathBuf;
use std::sync::Mutex;

static INSTANCE_LOCK: Mutex<Option<PathBuf>> = Mutex::new(None);

pub fn try_acquire() -> bool {
    let signal = crate::config::data_dir().join("instance.lock");
    let _ = std::fs::create_dir_all(crate::config::data_dir());

    if signal.exists() {
        if let Ok(content) = std::fs::read_to_string(&signal) {
            if let Ok(pid) = content.trim().parse::<u32>() {
                if process_alive(pid) {
                    return false;
                }
            }
        }
    }

    let pid = std::process::id();
    let _ = std::fs::write(&signal, pid.to_string());
    if let Ok(mut lock) = INSTANCE_LOCK.lock() {
        *lock = Some(signal);
    }
    true
}

pub fn release() {
    if let Ok(lock) = INSTANCE_LOCK.lock() {
        if let Some(ref path) = *lock {
            let _ = std::fs::remove_file(path);
        }
    }
}

pub fn request_show() {
    let path = crate::config::data_dir().join("show.signal");
    let _ = std::fs::write(path, "1");
}

pub fn poll_show_request() -> bool {
    let path = crate::config::data_dir().join("show.signal");
    if path.exists() {
        let _ = std::fs::remove_file(path);
        return true;
    }
    false
}

#[cfg(windows)]
fn process_alive(pid: u32) -> bool {
    use std::process::Command;
    Command::new("tasklist")
        .args(["/FI", &format!("PID eq {}", pid), "/NH"])
        .output()
        .map(|o| {
            String::from_utf8_lossy(&o.stdout)
                .contains(&pid.to_string())
        })
        .unwrap_or(false)
}

#[cfg(not(windows))]
fn process_alive(_pid: u32) -> bool {
    false
}

pub fn set_run_at_startup(enable: bool) -> Result<(), String> {
    #[cfg(windows)]
    {
        use winreg::enums::*;
        use winreg::RegKey;

        let hkcu = RegKey::predef(HKEY_CURRENT_USER);
        let run = hkcu
            .open_subkey_with_flags(
                r"Software\Microsoft\Windows\CurrentVersion\Run",
                KEY_SET_VALUE | KEY_QUERY_VALUE,
            )
            .map_err(|e| e.to_string())?;

        if enable {
            let exe = std::env::current_exe().map_err(|e| e.to_string())?;
            let value = format!("\"{}\" --background", exe.display());
            run.set_value("Heretic", &value)
                .map_err(|e| e.to_string())?;
        } else {
            let _ = run.delete_value("Heretic");
        }
        Ok(())
    }
    #[cfg(not(windows))]
    {
        let _ = enable;
        Err("startup registration is Windows-only".into())
    }
}

pub fn is_run_at_startup() -> bool {
    #[cfg(windows)]
    {
        use winreg::enums::*;
        use winreg::RegKey;

        let hkcu = RegKey::predef(HKEY_CURRENT_USER);
        if let Ok(run) = hkcu.open_subkey(r"Software\Microsoft\Windows\CurrentVersion\Run") {
            return run.get_value::<String, _>("Heretic").is_ok();
        }
        false
    }
    #[cfg(not(windows))]
    {
        false
    }
}
