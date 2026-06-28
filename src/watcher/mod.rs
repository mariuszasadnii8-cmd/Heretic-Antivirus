use crate::config::AppConfig;
use crate::scanner::engine::ScanEngine;
use crate::scanner::Threat;
use notify::{Config, EventKind, RecommendedWatcher, RecursiveMode, Watcher};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

pub struct RealtimeGuard {
    stop: Arc<AtomicBool>,
    handle: Option<std::thread::JoinHandle<()>>,
}

impl RealtimeGuard {
    pub fn start(
        engine: ScanEngine,
        config: AppConfig,
        on_threat: Arc<Mutex<Vec<Threat>>>,
    ) -> Result<Self, String> {
        let stop = Arc::new(AtomicBool::new(false));
        let stop_clone = Arc::clone(&stop);

        let watch_paths = watch_roots();
        let exclusions = config.exclusions.clone();
        let auto_quarantine = config.auto_quarantine;

        if watch_paths.is_empty() {
            return Err("No valid watch paths".to_string());
        }

        let handle = std::thread::spawn(move || {
            let (tx, rx) = crossbeam_channel::unbounded();

            let watcher = RecommendedWatcher::new(
                move |res| {
                    let _ = tx.send(res);
                },
                Config::default().with_poll_interval(Duration::from_secs(2)),
            )
            .map_err(|e| format!("Failed to create watcher: {}", e));

            let mut watcher = match watcher {
                Ok(w) => w,
                Err(e) => {
                    eprintln!("Watcher error: {}", e);
                    return;
                }
            };

            let mut watched_count = 0;
            for path in &watch_paths {
                if path.exists() {
                    if let Err(e) = watcher.watch(path, RecursiveMode::Recursive) {
                        eprintln!("Failed to watch {}: {}", path.display(), e);
                    } else {
                        watched_count += 1;
                    }
                }
            }

            if watched_count == 0 {
                eprintln!("No paths were successfully watched");
                return;
            }

            while !stop_clone.load(Ordering::Relaxed) {
                match rx.recv_timeout(Duration::from_millis(500)) {
                    Ok(Ok(event)) => {
                        if matches!(
                            event.kind,
                            EventKind::Create(_) | EventKind::Modify(_)
                        ) {
                            for path in event.paths {
                                if !path.is_file() {
                                    continue;
                                }
                                
                                if crate::config::is_excluded(&path, &exclusions) {
                                    continue;
                                }

                                let file_size = match path.metadata() {
                                    Ok(meta) => meta.len(),
                                    Err(_) => continue,
                                };

                                if file_size == 0 || file_size > 1024 * 1024 * 1024 {
                                    continue;
                                }

                                if let Some(threat) = engine.scan_file(&path) {
                                    if auto_quarantine {
                                        let mut q = crate::quarantine::QuarantineManager::new(
                                            crate::config::quarantine_dir(),
                                        );
                                        let _ = q.quarantine(&path, &threat.name);
                                    } else if let Ok(mut t) = on_threat.lock() {
                                        if t.len() < 1000 {
                                            t.push(threat);
                                        }
                                    }
                                }
                            }
                        }
                    }
                    Ok(Err(_)) | Err(_) => {}
                }
            }
        });

        Ok(Self {
            stop,
            handle: Some(handle),
        })
    }

    pub fn stop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

impl Drop for RealtimeGuard {
    fn drop(&mut self) {
        self.stop();
    }
}

fn watch_roots() -> Vec<PathBuf> {
    let mut paths = crate::config::quick_scan_paths();
    if let Some(home) = dirs::home_dir() {
        paths.push(home.join("AppData\\Roaming"));
    }
    paths
}
