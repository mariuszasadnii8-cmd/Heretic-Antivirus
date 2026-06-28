use serde::{Deserialize, Serialize};
use std::path::PathBuf;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct StartupEntry {
    pub name: String,
    pub path: String,
    pub source: String,
    pub severity: String,
    pub reason: String,
}

pub fn scan_startup() -> Vec<StartupEntry> {
    let mut entries = Vec::new();
    entries.extend(scan_registry_run());
    entries.extend(scan_startup_folders());
    entries.sort_by(|a, b| a.name.cmp(&b.name));
    entries
}

fn scan_registry_run() -> Vec<StartupEntry> {
    #[cfg(windows)]
    {
        use winreg::enums::*;
        use winreg::RegKey;

        let mut entries = Vec::new();
        let hkcu = RegKey::predef(HKEY_CURRENT_USER);
        let paths = [
            (
                r"Software\Microsoft\Windows\CurrentVersion\Run",
                "HKCU\\Run",
            ),
            (
                r"Software\Microsoft\Windows\CurrentVersion\RunOnce",
                "HKCU\\RunOnce",
            ),
        ];

        for (subkey, source) in paths {
            if let Ok(run) = hkcu.open_subkey(subkey) {
                for item in run.enum_values().filter_map(|v| v.ok()) {
                    let name = item.0;
                    let value = item.1.to_string(); // Прямое преобразование без Result
                    let path = extract_path(&value);
                    let (severity, reason) = assess_startup(&name, &path);
                    entries.push(StartupEntry {
                        name,
                        path,
                        source: source.into(),
                        severity,
                        reason,
                    });
                }
            }
        }

        let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
        if let Ok(run) = hklm.open_subkey(r"Software\Microsoft\Windows\CurrentVersion\Run") {
            for item in run.enum_values().filter_map(|v| v.ok()) {
                let name = item.0;
                let value = item.1.to_string(); // Прямое преобразование без Result
                let path = extract_path(&value);
                let (severity, reason) = assess_startup(&name, &path);
                entries.push(StartupEntry {
                    name,
                    path,
                    source: "HKLM\\Run".into(),
                    severity,
                    reason,
                });
            }
        }

        entries
    }
    #[cfg(not(windows))]
    {
        Vec::new()
    }
}

fn scan_startup_folders() -> Vec<StartupEntry> {
    let mut entries = Vec::new();

    if let Some(data) = dirs::data_dir() {
        let startup = data.join(r"Microsoft\Windows\Start Menu\Programs\Startup");
        collect_folder(&startup, "Startup Folder", &mut entries);
    }

    if let Some(home) = dirs::home_dir() {
        let all_users = PathBuf::from(
            r"C:\ProgramData\Microsoft\Windows\Start Menu\Programs\Startup",
        );
        if all_users.exists() {
            collect_folder(&all_users, "All Users Startup", &mut entries);
        }
        let _ = home;
    }

    entries
}

fn collect_folder(dir: &std::path::Path, source: &str, entries: &mut Vec<StartupEntry>) {
    if !dir.exists() {
        return;
    }
    if let Ok(read) = std::fs::read_dir(dir) {
        for entry in read.filter_map(|e| e.ok()) {
            let path = entry.path();
            let name = entry.file_name().to_string_lossy().into_owned();
            let path_str = path.display().to_string();
            let (severity, reason) = assess_startup(&name, &path_str);
            entries.push(StartupEntry {
                name,
                path: path_str,
                source: source.into(),
                severity,
                reason,
            });
        }
    }
}

fn extract_path(value: &str) -> String {
    let trimmed = value.trim().trim_matches('"');
    if trimmed.contains(' ') && !trimmed.starts_with('\\') {
        trimmed.to_string()
    } else {
        trimmed.to_string()
    }
}

fn assess_startup(name: &str, path: &str) -> (String, String) {
    let lower = path.to_lowercase();
    let name_lower = name.to_lowercase();

    if name_lower == "heretic" {
        return ("safe".into(), "Heretic self-entry".into());
    }

    if lower.contains("\\temp\\") || lower.contains("\\downloads\\") {
        return (
            "high".into(),
            "Startup entry points to temporary or download location".into(),
        );
    }

    if lower.ends_with(".vbs") || lower.ends_with(".js") || lower.ends_with(".bat") {
        return (
            "medium".into(),
            "Script-based startup entry".into(),
        );
    }

    if lower.ends_with(".exe") && !std::path::Path::new(&lower).exists() {
        return (
            "medium".into(),
            "Target executable not found".into(),
        );
    }

    ("low".into(), "Standard startup entry".into())
}