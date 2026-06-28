use crate::config::{is_excluded, should_skip_file, AppConfig};
use crate::scanner::heuristics;
use crate::scanner::signatures::SignatureDatabase;
use rayon::prelude::*;
use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use walkdir::WalkDir;

const HEAD_READ: u64 = 512 * 1024;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ThreatKind {
    Signature,
    Pattern,
    Heuristic,
    Extension,
    Process,
    Startup,
}

#[derive(Clone, Debug)]
pub struct Threat {
    pub path: PathBuf,
    pub name: String,
    pub kind: ThreatKind,
    pub severity: String,
    pub detail: String,
}

#[derive(Clone, Debug)]
pub struct ScanProgress {
    pub files_scanned: u64,
    pub files_total: u64,
    pub threats_found: u64,
    pub current_path: String,
    pub finished: bool,
    pub cancelled: bool,
    pub files_per_sec: f64,
}

pub struct ScanEngine {
    pub signatures: SignatureDatabase,
    pub config: AppConfig,
}

impl ScanEngine {
    pub fn new(signatures: SignatureDatabase, config: AppConfig) -> Self {
        Self {
            signatures,
            config,
        }
    }

    pub fn scan_paths(
        &self,
        roots: Vec<PathBuf>,
        cancel: Arc<AtomicBool>,
        progress: Arc<ScanProgressShared>,
    ) -> Vec<Threat> {
        let max_bytes = self.config.max_file_size_mb * 1024 * 1024;
        let skip_media = self.config.skip_media_files;
        let exclusions = self.config.exclusions.clone();

        let mut paths = Vec::new();
        for root in roots {
            if cancel.load(Ordering::Relaxed) {
                break;
            }
            if !root.exists() {
                continue;
            }
            
            let walk_result = WalkDir::new(&root)
                .follow_links(false)
                .max_depth(64)
                .into_iter()
                .filter_map(|e| e.ok());
            
            for entry in walk_result {
                let path = entry.path();
                if !path.is_file() {
                    continue;
                }
                if is_excluded(path, &exclusions) {
                    continue;
                }
                if should_skip_file(path, skip_media) {
                    continue;
                }
                if let Ok(meta) = path.metadata() {
                    if meta.len() > max_bytes || meta.len() == 0 {
                        continue;
                    }
                }
                
                if paths.len() < 1_000_000 {
                    paths.push(path.to_path_buf());
                }
            }
        }

        progress.set_total(paths.len() as u64);
        progress.start_timer();

        let signatures = self.signatures.clone();
        let config = self.config.clone();
        let threats: Mutex<Vec<Threat>> = Mutex::new(Vec::new());

        let pool = rayon::ThreadPoolBuilder::new()
            .num_threads(config.scan_threads.max(1).min(32))
            .thread_name(|index| format!("heretic-scan-{}", index))
            .build();

        let scan_fn = |path: &Path| {
            if cancel.load(Ordering::Relaxed) {
                return;
            }

            let n = progress.inc_files();
            if n % 64 == 0 {
                progress.set_current(path.display().to_string());
            }

            let engine = ScanEngine {
                signatures: signatures.clone(),
                config: config.clone(),
            };

            if let Some(threat) = engine.scan_file(path) {
                progress.inc_threats();
                if let Ok(mut t) = threats.lock() {
                    t.push(threat);
                }
            }
        };

        if let Ok(pool) = pool {
            pool.install(|| paths.par_iter().for_each(|p| scan_fn(p)));
        } else {
            paths.iter().for_each(|p| scan_fn(p));
        }

        if cancel.load(Ordering::Relaxed) {
            progress.set_cancelled(true);
        }
        progress.set_finished(true);

        threats.into_inner().unwrap_or_default()
    }

    pub fn scan_file(&self, path: &Path) -> Option<Threat> {
        let max_bytes = self.config.max_file_size_mb * 1024 * 1024;
        let meta = path.metadata().ok()?;
        let size = meta.len();
        if size == 0 || size > max_bytes {
            return None;
        }

        let head_len = HEAD_READ.min(size) as usize;
        let head = read_bytes(path, 0, head_len).ok()?;

        for pat in self.signatures.match_patterns(&head) {
            return Some(Threat {
                path: path.to_path_buf(),
                name: pat.name.clone(),
                kind: ThreatKind::Pattern,
                severity: pat.severity.clone(),
                detail: "Byte pattern match".into(),
            });
        }

        if size <= HEAD_READ {
            let hash = sha256_hex(&head);
            if let Some(sig) = self.signatures.match_hash(&hash) {
                return Some(Threat {
                    path: path.to_path_buf(),
                    name: sig.name.clone(),
                    kind: ThreatKind::Signature,
                    severity: sig.severity.clone(),
                    detail: format!("SHA256: {}", hash),
                });
            }
        } else if size <= 10 * 1024 * 1024 {
            if let Ok(full) = read_bytes(path, 0, size as usize) {
                let hash = sha256_hex(&full);
                if let Some(sig) = self.signatures.match_hash(&hash) {
                    return Some(Threat {
                        path: path.to_path_buf(),
                        name: sig.name.clone(),
                        kind: ThreatKind::Signature,
                        severity: sig.severity.clone(),
                        detail: format!("SHA256: {}", hash),
                    });
                }
            }
        }

        if self.signatures.suspicious_extension(path) && is_likely_binary(&head) {
            let path_str = path.to_string_lossy().to_lowercase();
            let risky_location = path_str.contains("\\temp\\")
                || path_str.contains("\\tmp\\")
                || path_str.contains("\\downloads\\")
                || path_str.contains("\\desktop\\");

            if risky_location {
                let ext = path
                    .extension()
                    .and_then(|e| e.to_str())
                    .unwrap_or("unknown");
                return Some(Threat {
                    path: path.to_path_buf(),
                    name: format!("SuspiciousExtension:{}", ext),
                    kind: ThreatKind::Extension,
                    severity: "low".into(),
                    detail: format!("Risky file type in sensitive location: .{}", ext),
                });
            }
        }

        let heuristics = heuristics::analyze(path, &head, self.config.heuristic_level);
        if !heuristics.is_empty() {
            let total: u32 = heuristics.iter().map(|h| h.score).sum();
            let top = &heuristics[0];
            let severity = if total >= 60 {
                "high"
            } else if total >= 35 {
                "medium"
            } else {
                "low"
            };
            return Some(Threat {
                path: path.to_path_buf(),
                name: format!("Heuristic:{}", top.rule),
                kind: ThreatKind::Heuristic,
                severity: severity.into(),
                detail: heuristics
                    .iter()
                    .map(|h| h.description.clone())
                    .collect::<Vec<_>>()
                    .join("; "),
            });
        }

        None
    }
}

pub struct ScanProgressShared {
    files: AtomicU64,
    total: AtomicU64,
    threats: AtomicU64,
    current: Mutex<String>,
    finished: AtomicBool,
    cancelled: AtomicBool,
    started: Mutex<Option<std::time::Instant>>,
}

impl ScanProgressShared {
    pub fn new() -> Self {
        Self {
            files: AtomicU64::new(0),
            total: AtomicU64::new(0),
            threats: AtomicU64::new(0),
            current: Mutex::new(String::new()),
            finished: AtomicBool::new(false),
            cancelled: AtomicBool::new(false),
            started: Mutex::new(None),
        }
    }

    pub fn start_timer(&self) {
        if let Ok(mut s) = self.started.lock() {
            *s = Some(std::time::Instant::now());
        }
    }

    pub fn snapshot(&self) -> ScanProgress {
        let files = self.files.load(Ordering::Relaxed);
        let fps = if let Ok(s) = self.started.lock() {
            if let Some(start) = *s {
                let elapsed = start.elapsed().as_secs_f64();
                if elapsed > 0.0 {
                    files as f64 / elapsed
                } else {
                    0.0
                }
            } else {
                0.0
            }
        } else {
            0.0
        };

        ScanProgress {
            files_scanned: files,
            files_total: self.total.load(Ordering::Relaxed),
            threats_found: self.threats.load(Ordering::Relaxed),
            current_path: self.current.lock().unwrap().clone(),
            finished: self.finished.load(Ordering::Relaxed),
            cancelled: self.cancelled.load(Ordering::Relaxed),
            files_per_sec: fps,
        }
    }

    pub fn set_total(&self, n: u64) {
        self.total.store(n, Ordering::Relaxed);
    }

    pub fn inc_files(&self) -> u64 {
        self.files.fetch_add(1, Ordering::Relaxed) + 1
    }

    pub fn inc_threats(&self) {
        self.threats.fetch_add(1, Ordering::Relaxed);
    }

    pub fn set_current(&self, path: String) {
        if let Ok(mut c) = self.current.lock() {
            *c = path;
        }
    }

    pub fn set_finished(&self, v: bool) {
        self.finished.store(v, Ordering::Relaxed);
    }

    pub fn set_cancelled(&self, v: bool) {
        self.cancelled.store(v, Ordering::Relaxed);
    }
}

fn sha256_hex(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    format!("{:x}", hasher.finalize())
}

fn read_bytes(path: &Path, offset: u64, len: usize) -> std::io::Result<Vec<u8>> {
    let mut file = File::open(path)?;
    file.seek(SeekFrom::Start(offset))?;
    let mut buf = vec![0u8; len];
    file.read_exact(&mut buf)?;
    Ok(buf)
}

fn is_likely_binary(data: &[u8]) -> bool {
    data.len() > 2 && (data.starts_with(b"MZ") || data.starts_with(b"#!") || data.len() > 64)
}
