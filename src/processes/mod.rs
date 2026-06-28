use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SuspiciousProcess {
    pub pid: u32,
    pub name: String,
    pub path: String,
    pub reason: String,
    pub severity: String,
}

const SUSPICIOUS_NAMES: &[(&str, &str, &str)] = &[
    ("mimikatz", "Credential dumping tool", "high"),
    ("meterpreter", "Metasploit payload", "high"),
    ("nc.exe", "Netcat — remote access", "medium"),
    ("ncat.exe", "Netcat variant", "medium"),
    ("procdump", "Memory dumping utility", "medium"),
    ("psexec", "Remote execution tool", "medium"),
    ("cryptor", "Possible ransomware", "high"),
    ("keylogger", "Keylogging software", "high"),
    ("bitcoinminer", "Unauthorized miner", "medium"),
    ("xmrig", "Crypto miner", "medium"),
    ("powershell", "Hidden PowerShell", "low"),
];

const SUSPICIOUS_PATHS: &[(&str, &str)] = &[
    ("\\temp\\", "Running from Temp folder"),
    ("\\tmp\\", "Running from Temp folder"),
    ("\\appdata\\local\\temp\\", "Running from AppData Temp"),
    ("\\downloads\\", "Running from Downloads"),
    ("\\programdata\\", "Running from ProgramData"),
];

pub fn scan_processes() -> Vec<SuspiciousProcess> {
    use sysinfo::{ProcessRefreshKind, ProcessesToUpdate, System};

    let mut sys = System::new();
    sys.refresh_processes_specifics(
        ProcessesToUpdate::All,
        true,
        ProcessRefreshKind::everything(),
    );

    let mut results = Vec::new();

    for (pid, process) in sys.processes() {
        let name = process.name().to_string_lossy().to_lowercase();
        let exe = process
            .exe()
            .map(|p| p.display().to_string())
            .unwrap_or_default();
        let path_lower = exe.to_lowercase();

        for (pattern, reason, severity) in SUSPICIOUS_NAMES {
            if name.contains(pattern) {
                results.push(SuspiciousProcess {
                    pid: pid.as_u32(),
                    name: process.name().to_string_lossy().into_owned(),
                    path: exe.clone(),
                    reason: reason.to_string(),
                    severity: severity.to_string(),
                });
                break;
            }
        }

        if results.iter().any(|r| r.pid == pid.as_u32()) {
            continue;
        }

        for (pattern, reason) in SUSPICIOUS_PATHS {
            if path_lower.contains(pattern) && name.ends_with(".exe") {
                if path_lower.contains("\\windows\\") || path_lower.contains("\\microsoft\\") {
                    continue;
                }
                results.push(SuspiciousProcess {
                    pid: pid.as_u32(),
                    name: process.name().to_string_lossy().into_owned(),
                    path: exe,
                    reason: reason.to_string(),
                    severity: "low".into(),
                });
                break;
            }
        }
    }

    results.sort_by(|a, b| a.name.cmp(&b.name));
    results
}

pub fn kill_process(pid: u32) -> Result<(), String> {
    use sysinfo::{Pid, ProcessesToUpdate, System};

    let mut sys = System::new();
    sys.refresh_processes(ProcessesToUpdate::All, true);

    let pid = Pid::from_u32(pid);
    if let Some(process) = sys.process(pid) {
        if process.kill() {
            Ok(())
        } else {
            Err("Failed to terminate process".into())
        }
    } else {
        Err("Process not found".into())
    }
}
