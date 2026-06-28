use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AppConfig {
    pub exclusions: Vec<String>,
    pub scan_archives: bool,
    pub heuristic_level: HeuristicLevel,
    pub realtime_enabled: bool,
    pub auto_quarantine: bool,
    pub max_file_size_mb: u64,
    #[serde(default = "default_true")]
    pub minimize_to_tray: bool,
    #[serde(default)]
    pub run_at_startup: bool,
    #[serde(default = "default_threads")]
    pub scan_threads: usize,
    #[serde(default = "default_true")]
    pub skip_media_files: bool,
    #[serde(default)]
    pub start_minimized: bool,
}

fn default_true() -> bool {
    true
}

fn default_threads() -> usize {
    num_cpus::get().clamp(2, 16)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum HeuristicLevel {
    Off,
    Low,
    Medium,
    High,
}

impl Default for AppConfig {
    fn default() -> Self {
        Self {
            exclusions: vec![
                quarantine_dir().to_string_lossy().into_owned(),
                data_dir().to_string_lossy().into_owned(),
            ],
            scan_archives: false,
            heuristic_level: HeuristicLevel::Medium,
            realtime_enabled: false,
            auto_quarantine: true,
            max_file_size_mb: 100,
            minimize_to_tray: true,
            run_at_startup: false,
            scan_threads: default_threads(),
            skip_media_files: true,
            start_minimized: false,
        }
    }
}

pub fn data_dir() -> PathBuf {
    dirs::data_local_dir()
        .unwrap_or_else(|| PathBuf::from("."))
        .join("Heretic")
}

pub fn quarantine_dir() -> PathBuf {
    data_dir().join("quarantine")
}

pub fn config_path() -> PathBuf {
    data_dir().join("config.json")
}

pub fn log_path() -> PathBuf {
    data_dir().join("scan.log")
}

pub fn signatures_path() -> PathBuf {
    data_dir().join("signatures.json")
}

pub fn bundled_signatures_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("signatures")
        .join("default.json")
}

pub fn load_config() -> AppConfig {
    let path = config_path();
    if path.exists() {
        match std::fs::read_to_string(&path) {
            Ok(content) => {
                match serde_json::from_str::<AppConfig>(&content) {
                    Ok(mut config) => {
                        config.scan_threads = config.scan_threads.clamp(1, 32);
                        config.max_file_size_mb = config.max_file_size_mb.clamp(1, 1024);
                        config
                    }
                    Err(e) => {
                        eprintln!("Config parse error: {}, using defaults", e);
                        AppConfig::default()
                    }
                }
            }
            Err(e) => {
                eprintln!("Config read error: {}, using defaults", e);
                AppConfig::default()
            }
        }
    } else {
        AppConfig::default()
    }
}

pub fn save_config(config: &AppConfig) {
    let dir = data_dir();
    if let Err(e) = std::fs::create_dir_all(&dir) {
        eprintln!("Failed to create config dir: {}", e);
        return;
    }
    
    match serde_json::to_string_pretty(config) {
        Ok(json) => {
            if let Err(e) = std::fs::write(config_path(), json) {
                eprintln!("Failed to write config: {}", e);
            }
        }
        Err(e) => eprintln!("Failed to serialize config: {}", e),
    }
}

pub fn ensure_dirs() {
    let data = data_dir();
    let quar = quarantine_dir();
    
    if let Err(e) = std::fs::create_dir_all(&data) {
        eprintln!("Failed to create data dir: {}", e);
    }
    if let Err(e) = std::fs::create_dir_all(&quar) {
        eprintln!("Failed to create quarantine dir: {}", e);
    }

    let sig = signatures_path();
    if !sig.exists() {
        let bundled = bundled_signatures_path();
        if bundled.exists() {
            if let Err(e) = std::fs::copy(&bundled, &sig) {
                eprintln!("Failed to copy signatures: {}", e);
            }
        }
    }
}

pub fn is_excluded(path: &Path, exclusions: &[String]) -> bool {
    let normalized = path.to_string_lossy().to_lowercase();
    exclusions.iter().any(|ex| {
        let ex_lower = ex.to_lowercase();
        normalized.starts_with(&ex_lower) || normalized.contains(&ex_lower)
    })
}

const SKIP_EXTENSIONS: &[&str] = &[
    ".jpg", ".jpeg", ".png", ".gif", ".bmp", ".webp", ".ico", ".svg", ".mp3", ".mp4", ".avi",
    ".mkv", ".mov", ".wmv", ".wav", ".flac", ".ogg", ".wma", ".ttf", ".otf", ".woff", ".woff2",
    ".map", ".lock",
];

const SCAN_EXTENSIONS: &[&str] = &[
    ".exe", ".dll", ".scr", ".com", ".pif", ".bat", ".cmd", ".ps1", ".vbs", ".js", ".jse", ".hta",
    ".wsf", ".msi", ".jar", ".sys", ".drv", ".lnk",
];

pub fn should_skip_file(path: &Path, skip_media: bool) -> bool {
    if !skip_media {
        return false;
    }

    let path_str = path.to_string_lossy().to_lowercase();
    let risky = path_str.contains("\\temp\\")
        || path_str.contains("\\tmp\\")
        || path_str.contains("\\downloads\\")
        || path_str.contains("\\desktop\\");

    if risky {
        return false;
    }

    if let Some(ext) = path.extension().and_then(|e| e.to_str()) {
        let ext = format!(".{}", ext.to_lowercase());
        if SCAN_EXTENSIONS.iter().any(|s| *s == ext) {
            return false;
        }
        if SKIP_EXTENSIONS.iter().any(|s| *s == ext) {
            return true;
        }
    }

    false
}

pub fn quick_scan_paths() -> Vec<PathBuf> {
    let mut paths = Vec::new();
    if let Some(home) = dirs::home_dir() {
        for sub in ["Downloads", "Desktop", "Documents"] {
            let p = home.join(sub);
            if p.exists() {
                paths.push(p);
            }
        }
    }
    paths.push(std::env::temp_dir());
    if let Some(local) = dirs::data_local_dir() {
        paths.push(local);
    }
    paths
}

pub fn full_scan_roots() -> Vec<PathBuf> {
    if let Some(home) = dirs::home_dir() {
        return vec![home];
    }
    vec![PathBuf::from("C:\\")]
}
