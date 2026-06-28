use crate::config::HeuristicLevel;
use std::path::Path;

#[derive(Clone, Debug)]
pub struct HeuristicResult {
    pub rule: String,
    pub score: u32,
    pub description: String,
}

pub fn analyze(path: &Path, data: &[u8], level: HeuristicLevel) -> Vec<HeuristicResult> {
    if level == HeuristicLevel::Off {
        return Vec::new();
    }

    let mut results = Vec::new();
    let path_str = path.to_string_lossy().to_lowercase();

    if has_double_extension(path) {
        results.push(HeuristicResult {
            rule: "double_extension".into(),
            score: 40,
            description: "File uses double extension disguise".into(),
        });
    }

    if path_str.contains("\\temp\\") || path_str.contains("\\tmp\\") {
        if is_executable(path) {
            results.push(HeuristicResult {
                rule: "exe_in_temp".into(),
                score: 35,
                description: "Executable in temporary directory".into(),
            });
        }
    }

    if path_str.contains("\\appdata\\") && path_str.ends_with(".exe") {
        if path_str.contains("\\roaming\\") && !path_str.contains("\\microsoft\\") {
            results.push(HeuristicResult {
                rule: "exe_appdata".into(),
                score: 30,
                description: "Executable in AppData outside known vendor paths".into(),
            });
        }
    }

    if path_str.contains("\\downloads\\") && is_executable(path) {
        results.push(HeuristicResult {
            rule: "exe_downloads".into(),
            score: 25,
            description: "Executable in downloads folder".into(),
        });
    }

    if is_pe(data) {
        if has_suspicious_pe_sections(data) {
            results.push(HeuristicResult {
                rule: "pe_anomaly".into(),
                score: 25,
                description: "PE file with unusual section layout".into(),
            });
        }

        if has_no_digital_signature(data) {
            results.push(HeuristicResult {
                rule: "unsigned_pe".into(),
                score: 15,
                description: "PE file lacks digital signature".into(),
            });
        }

        if is_packed(data) {
            results.push(HeuristicResult {
                rule: "packed_pe".into(),
                score: 35,
                description: "PE file appears packed or obfuscated".into(),
            });
        }
    }

    if level >= HeuristicLevel::Medium {
        let entropy = shannon_entropy(data);
        if entropy > 7.5 && data.len() > 4096 {
            results.push(HeuristicResult {
                rule: "high_entropy".into(),
                score: 20,
                description: format!("High entropy ({:.2}) — possible packing/encryption", entropy),
            });
        }

        if has_suspicious_imports(data) {
            results.push(HeuristicResult {
                rule: "suspicious_imports".into(),
                score: 30,
                description: "Imports suspicious API functions".into(),
            });
        }
    }

    if level >= HeuristicLevel::High {
        if contains_script_obfuscation(data) {
            results.push(HeuristicResult {
                rule: "script_obfuscation".into(),
                score: 45,
                description: "Obfuscated script patterns detected".into(),
            });
        }

        if contains_suspicious_strings(data) {
            results.push(HeuristicResult {
                rule: "suspicious_strings".into(),
                score: 30,
                description: "Contains suspicious API/command strings".into(),
            });
        }

        if contains_ransomware_patterns(data) {
            results.push(HeuristicResult {
                rule: "ransomware_patterns".into(),
                score: 50,
                description: "Contains ransomware-related patterns".into(),
            });
        }

        if contains_c2_patterns(data) {
            results.push(HeuristicResult {
                rule: "c2_patterns".into(),
                score: 40,
                description: "Contains command & control indicators".into(),
            });
        }
    }

    let threshold = match level {
        HeuristicLevel::Off => u32::MAX,
        HeuristicLevel::Low => 40,
        HeuristicLevel::Medium => 30,
        HeuristicLevel::High => 20,
    };

    results.retain(|r| r.score >= threshold);
    results
}

fn has_double_extension(path: &Path) -> bool {
    let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
    let parts: Vec<&str> = name.split('.').collect();
    if parts.len() < 3 {
        return false;
    }
    let fake_exts = ["pdf", "doc", "txt", "jpg", "png", "mp4", "zip"];
    fake_exts.contains(&parts[parts.len() - 2].to_lowercase().as_str())
        && is_executable(path)
}

fn is_executable(path: &Path) -> bool {
    matches!(
        path.extension().and_then(|e| e.to_str()).map(|e| e.to_lowercase()),
        Some(ref e) if e == "exe" || e == "dll" || e == "scr" || e == "com" || e == "pif"
    )
}

fn is_pe(data: &[u8]) -> bool {
    data.len() >= 64 && data.starts_with(b"MZ")
}

fn has_suspicious_pe_sections(data: &[u8]) -> bool {
    if data.len() < 128 {
        return false;
    }
    let pe_offset = u32::from_le_bytes([data[0x3C], data[0x3D], data[0x3E], data[0x3F]]) as usize;
    if pe_offset + 6 >= data.len() {
        return false;
    }
    &data[pe_offset..pe_offset + 4] != b"PE\0\0"
}

fn shannon_entropy(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let mut freq = [0u64; 256];
    for &b in data {
        freq[b as usize] += 1;
    }
    let len = data.len() as f64;
    freq.iter()
        .filter(|&&c| c > 0)
        .map(|&c| {
            let p = c as f64 / len;
            -p * p.log2()
        })
        .sum()
}

fn contains_script_obfuscation(data: &[u8]) -> bool {
    let text = String::from_utf8_lossy(data).to_lowercase();
    let markers = [
        "frombase64string",
        "invoke-expression",
        "iex(",
        "downloadstring",
        "bypass",
        "hidden",
        "encodedcommand",
        "wscript.shell",
        "createobject",
    ];
    markers.iter().filter(|m| text.contains(*m)).count() >= 2
}

fn contains_suspicious_strings(data: &[u8]) -> bool {
    let text = String::from_utf8_lossy(data).to_lowercase();
    [
        "virtualalloc",
        "writeprocessmemory",
        "createremotethread",
        "ntcreatethreadex",
        "shellcode",
        "mimikatz",
        "lsass",
        "reg add",
        "schtasks /create",
        "vssadmin delete shadows",
    ]
    .iter()
    .any(|s| text.contains(s))
}

fn has_no_digital_signature(data: &[u8]) -> bool {
    if data.len() < 128 {
        return false;
    }
    let pe_offset = u32::from_le_bytes([data[0x3C], data[0x3D], data[0x3E], data[0x3F]]) as usize;
    if pe_offset + 4 + 20 >= data.len() {
        return false;
    }
    let security_dir_offset = pe_offset + 4 + 128;
    if security_dir_offset + 8 >= data.len() {
        return true;
    }
    let va = u32::from_le_bytes([
        data[security_dir_offset],
        data[security_dir_offset + 1],
        data[security_dir_offset + 2],
        data[security_dir_offset + 3],
    ]);
    let size = u32::from_le_bytes([
        data[security_dir_offset + 4],
        data[security_dir_offset + 5],
        data[security_dir_offset + 6],
        data[security_dir_offset + 7],
    ]);
    va == 0 || size == 0
}

fn is_packed(data: &[u8]) -> bool {
    if data.len() < 512 {
        return false;
    }
    let text = String::from_utf8_lossy(&data[..512.min(data.len())]).to_lowercase();
    let packers = [
        "upx", "mpress", "pecompact", "aspack", "petite", "nspack", "themida",
        "vmprotect", "enigma", "obsidium", "kkrunchy", "dllcompressor",
    ];
    packers.iter().any(|p| text.contains(p))
}

fn has_suspicious_imports(data: &[u8]) -> bool {
    let text = String::from_utf8_lossy(data).to_lowercase();
    let suspicious = [
        "internetopen", "internetconnect", "internetreadfile",
        "urlmon", "wininet", "winhttp",
        "createprocess", "createremotethread", "writeprocessmemory",
        "setwindows hookex", "getasynckeystate", "getforegroundwindow",
        "cryptdecrypt", "cryptencrypt", "cryptderivekey",
    ];
    suspicious.iter().filter(|s| text.contains(*s)).count() >= 2
}

fn contains_ransomware_patterns(data: &[u8]) -> bool {
    let text = String::from_utf8_lossy(data).to_lowercase();
    let patterns = [
        "encrypt", "decrypt", "bitcoin", "monero", "pay",
        "ransom", "restore files", "your files are encrypted",
        "personal id", "contact email", "payment",
    ];
    patterns.iter().filter(|p| text.contains(*p)).count() >= 2
}

fn contains_c2_patterns(data: &[u8]) -> bool {
    let text = String::from_utf8_lossy(data).to_lowercase();
    let patterns = [
        "http://", "https://", "ftp://",
        "127.0.0.1", "localhost",
        "connect", "socket", "bind",
        "send", "recv", "listen",
    ];
    let ip_pattern = regex::Regex::new(r"\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}").unwrap_or_else(|_| regex::Regex::new(r"").unwrap());
    patterns.iter().any(|p| text.contains(*p)) || ip_pattern.is_match(&text)
}
