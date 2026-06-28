use crate::config::{
    full_scan_roots, log_path, quick_scan_paths, save_config, AppConfig, HeuristicLevel,
};
use crate::instance::{is_run_at_startup, set_run_at_startup};
use crate::processes::{kill_process, scan_processes, SuspiciousProcess};
use crate::quarantine::QuarantineManager;
use crate::scanner::{ScanEngine, ScanProgressShared, SignatureDatabase, Threat};
use crate::startup::{scan_startup, StartupEntry};
use crate::tray::TrayManager;
use crate::watcher::RealtimeGuard;
use chrono::Local;
use eframe::egui;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Tab {
    Dashboard,
    Scan,
    Threats,
    Processes,
    Startup,
    Quarantine,
    Log,
    Settings,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ScanMode {
    Quick,
    Full,
    Custom,
}

pub struct HereticApp {
    tab: Tab,
    config: AppConfig,
    signatures: SignatureDatabase,
    quarantine: QuarantineManager,

    scan_mode: ScanMode,
    custom_path: String,
    scanning: bool,
    scan_cancel: Option<Arc<AtomicBool>>,
    scan_progress: Option<Arc<ScanProgressShared>>,
    threats: Vec<Threat>,
    selected_threat: Option<usize>,

    processes: Vec<SuspiciousProcess>,
    selected_process: Option<usize>,
    startup_entries: Vec<StartupEntry>,
    selected_startup: Option<usize>,

    log_lines: Vec<String>,
    realtime: Option<RealtimeGuard>,
    status_message: String,
    exclusion_input: String,
    pending_results: Option<Arc<Mutex<Vec<Threat>>>>,

    tray: Option<TrayManager>,
    show_window: Arc<AtomicBool>,
    tray_quick_scan: Arc<AtomicBool>,
    tray_quit: Arc<AtomicBool>,
}

impl HereticApp {
    pub fn new(
        cc: &eframe::CreationContext<'_>,
        config: AppConfig,
        signatures: SignatureDatabase,
    ) -> Self {
        setup_theme(&cc.egui_ctx);

        let log_lines = load_log();
        let quarantine = QuarantineManager::new(crate::config::quarantine_dir());

        let show_window = Arc::new(AtomicBool::new(false));
        let tray_quick_scan = Arc::new(AtomicBool::new(false));
        let tray_quit = Arc::new(AtomicBool::new(false));

        let tray = TrayManager::new().ok();

        let mut app = Self {
            tab: Tab::Dashboard,
            config,
            signatures,
            quarantine,
            scan_mode: ScanMode::Quick,
            custom_path: String::new(),
            scanning: false,
            scan_cancel: None,
            scan_progress: None,
            threats: Vec::new(),
            selected_threat: None,
            processes: Vec::new(),
            selected_process: None,
            startup_entries: Vec::new(),
            selected_startup: None,
            log_lines,
            realtime: None,
            status_message: String::from("Ready"),
            exclusion_input: String::new(),
            pending_results: None,
            tray,
            show_window,
            tray_quick_scan,
            tray_quit,
        };

        if app.config.realtime_enabled {
            app.start_realtime();
        }

        app.update_tray_tooltip();
        app
    }

    fn engine(&self) -> ScanEngine {
        ScanEngine::new(self.signatures.clone(), self.config.clone())
    }

    fn append_log(&mut self, line: &str) {
        let entry = format!("[{}] {}", Local::now().format("%Y-%m-%d %H:%M:%S%.3f"), line);
        self.log_lines.push(entry);
        if self.log_lines.len() > 5000 {
            self.log_lines.drain(0..1000);
        }
        save_log(&self.log_lines);
    }

    fn update_tray_tooltip(&self) {
        if let Some(tray) = &self.tray {
            let status = if self.realtime.is_some() {
                "Heretic — Protection ON"
            } else {
                "Heretic — Protection OFF"
            };
            tray.set_tooltip(status);
        }
    }

    fn start_scan(&mut self, roots: Vec<PathBuf>, label: &str) {
        if self.scanning {
            return;
        }

        self.scanning = true;
        self.threats.clear();
        self.selected_threat = None;
        self.status_message = format!("Scanning: {}", label);
        self.append_log(&format!("Scan started: {}", label));

        let cancel = Arc::new(AtomicBool::new(false));
        let progress = Arc::new(ScanProgressShared::new());
        self.scan_cancel = Some(Arc::clone(&cancel));
        self.scan_progress = Some(Arc::clone(&progress));

        let engine = self.engine();
        let auto_q = self.config.auto_quarantine;
        let q_dir = crate::config::quarantine_dir();
        let results = Arc::new(Mutex::new(Vec::<Threat>::new()));
        let results_clone = Arc::clone(&results);

        thread::spawn(move || {
            let found = engine.scan_paths(roots, cancel, Arc::clone(&progress));
            let mut final_threats = found;
            if auto_q {
                let mut qm = QuarantineManager::new(q_dir);
                final_threats.retain(|threat| qm.quarantine(&threat.path, &threat.name).is_err());
            }
            if let Ok(mut r) = results_clone.lock() {
                *r = final_threats;
            }
        });

        self.pending_results = Some(results);
    }

    fn cancel_scan(&mut self) {
        if let Some(c) = &self.scan_cancel {
            c.store(true, Ordering::Relaxed);
            self.status_message = String::from("Cancelling scan...");
        }
    }

    fn poll_scan(&mut self) {
        if let Some(progress) = &self.scan_progress {
            let snap = progress.snapshot();
            if snap.finished || snap.cancelled {
                self.scanning = false;
                self.scan_cancel = None;

                if snap.cancelled {
                    self.status_message = String::from("Scan cancelled");
                    self.append_log("Scan cancelled by user");
                } else {
                    if let Some(results) = self.pending_results.take() {
                        if let Ok(r) = results.lock() {
                            self.threats = r.clone();
                        }
                    }
                    self.status_message = format!(
                        "Scan complete — {} files, {} threats, {:.0} f/s",
                        snap.files_scanned, snap.threats_found, snap.files_per_sec
                    );
                    self.append_log(&format!(
                        "Scan finished: {} files, {} threats, {:.0} files/sec",
                        snap.files_scanned, snap.threats_found, snap.files_per_sec
                    ));
                }

                self.scan_progress = None;
                self.pending_results = None;
            } else {
                self.status_message = format!(
                    "Scanning... {}/{} | {:.0} f/s | {}",
                    snap.files_scanned,
                    snap.files_total,
                    snap.files_per_sec,
                    truncate_path(&snap.current_path, 40)
                );
            }
        }
    }

    fn poll_tray(&mut self, ctx: &egui::Context) {
        if let Some(tray) = &self.tray {
            tray.poll_events(
                &self.show_window,
                &self.tray_quick_scan,
                &self.tray_quit,
            );
        }

        if crate::instance::poll_show_request() || self.show_window.swap(false, Ordering::Relaxed) {
            ctx.send_viewport_cmd(egui::ViewportCommand::Visible(true));
            ctx.send_viewport_cmd(egui::ViewportCommand::Focus);
        }

        if self.tray_quick_scan.swap(false, Ordering::Relaxed) && !self.scanning {
            self.tab = Tab::Scan;
            self.scan_mode = ScanMode::Quick;
            self.start_scan(quick_scan_paths(), "Quick Scan");
        }

        if self.tray_quit.load(Ordering::Relaxed) {
            self.stop_realtime();
            crate::instance::release();
            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
        }
    }

    fn handle_close(&mut self, ctx: &egui::Context) {
        if ctx.input(|i| i.viewport().close_requested()) {
            if self.config.minimize_to_tray && !self.tray_quit.load(Ordering::Relaxed) {
                ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
                ctx.send_viewport_cmd(egui::ViewportCommand::Visible(false));
                self.append_log("Minimized to tray");
            } else {
                self.stop_realtime();
                crate::instance::release();
            }
        }
    }

    fn start_realtime(&mut self) {
        if self.realtime.is_some() {
            return;
        }
        let engine = self.engine();
        let config = self.config.clone();
        let threats = Arc::new(Mutex::new(Vec::new()));
        match RealtimeGuard::start(engine, config, Arc::clone(&threats)) {
            Ok(guard) => {
                self.realtime = Some(guard);
                self.append_log("Real-time protection enabled");
                self.update_tray_tooltip();
            }
            Err(e) => {
                self.config.realtime_enabled = false;
                self.append_log(&format!("Real-time protection failed: {}", e));
            }
        }
    }

    fn stop_realtime(&mut self) {
        if let Some(mut g) = self.realtime.take() {
            g.stop();
            self.append_log("Real-time protection disabled");
            self.update_tray_tooltip();
        }
    }

    fn quarantine_threat(&mut self, idx: usize) {
        if idx >= self.threats.len() {
            self.append_log("Invalid threat index");
            return;
        }
        
        if let Some(threat) = self.threats.get(idx) {
            let path = threat.path.clone();
            let name = threat.name.clone();
            
            if !path.exists() {
                self.append_log(&format!("File not found: {}", path.display()));
                self.threats.remove(idx);
                self.selected_threat = None;
                return;
            }
            
            match self.quarantine.quarantine(&path, &name) {
                Ok(_) => {
                    self.append_log(&format!("Quarantined: {}", path.display()));
                    self.threats.remove(idx);
                    self.selected_threat = None;
                }
                Err(e) => self.append_log(&format!("Quarantine failed: {}", e)),
            }
        }
    }

    fn delete_threat(&mut self, idx: usize) {
        if idx >= self.threats.len() {
            self.append_log("Invalid threat index");
            return;
        }
        
        if let Some(threat) = self.threats.get(idx) {
            let path = threat.path.clone();
            
            if !path.exists() {
                self.append_log(&format!("File not found: {}", path.display()));
                self.threats.remove(idx);
                self.selected_threat = None;
                return;
            }
            
            match std::fs::remove_file(&path) {
                Ok(_) => {
                    self.append_log(&format!("Deleted: {}", path.display()));
                    self.threats.remove(idx);
                    self.selected_threat = None;
                }
                Err(e) => self.append_log(&format!("Delete failed: {}", e)),
            }
        }
    }

    fn ignore_threat(&mut self, idx: usize) {
        if idx >= self.threats.len() {
            self.append_log("Invalid threat index");
            return;
        }
        
        if let Some(threat) = self.threats.get(idx) {
            let path = threat.path.to_string_lossy().into_owned();
            if !self.config.exclusions.contains(&path) {
                self.config.exclusions.push(path.clone());
                save_config(&self.config);
            }
            self.threats.remove(idx);
            self.selected_threat = None;
            self.append_log(&format!("Added to exclusions: {}", path));
        }
    }
}

impl eframe::App for HereticApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.poll_scan();
        self.poll_tray(ctx);
        self.handle_close(ctx);

        egui::TopBottomPanel::top("header").show(ctx, |ui| {
            ui.horizontal(|ui| {
                ui.heading("HERETIC");
                ui.separator();
                ui.label(&self.status_message);
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui.button("—").on_hover_text("Minimize to tray").clicked() {
                        ctx.send_viewport_cmd(egui::ViewportCommand::Visible(false));
                    }
                    let rt = if self.realtime.is_some() {
                        "PROTECTION ON"
                    } else {
                        "PROTECTION OFF"
                    };
                    ui.monospace(rt);
                });
            });
        });

        egui::SidePanel::left("nav")
            .exact_width(140.0)
            .show(ctx, |ui| {
                ui.add_space(8.0);
                nav_button(ui, &mut self.tab, Tab::Dashboard, "Dashboard");
                nav_button(ui, &mut self.tab, Tab::Scan, "Scan");
                nav_button(ui, &mut self.tab, Tab::Threats, "Threats");
                nav_button(ui, &mut self.tab, Tab::Processes, "Processes");
                nav_button(ui, &mut self.tab, Tab::Startup, "Startup");
                nav_button(ui, &mut self.tab, Tab::Quarantine, "Quarantine");
                nav_button(ui, &mut self.tab, Tab::Log, "Log");
                nav_button(ui, &mut self.tab, Tab::Settings, "Settings");
            });

        egui::CentralPanel::default().show(ctx, |ui| {
            match self.tab {
                Tab::Dashboard => self.ui_dashboard(ui),
                Tab::Scan => self.ui_scan(ui),
                Tab::Threats => self.ui_threats(ui),
                Tab::Processes => self.ui_processes(ui),
                Tab::Startup => self.ui_startup(ui),
                Tab::Quarantine => self.ui_quarantine(ui),
                Tab::Log => self.ui_log(ui),
                Tab::Settings => self.ui_settings(ui),
            }
        });

        ctx.request_repaint_after(std::time::Duration::from_millis(500));
    }
}

impl HereticApp {
    fn ui_dashboard(&mut self, ui: &mut egui::Ui) {
        ui.add_space(12.0);
        ui.label("SYSTEM STATUS");
        ui.separator();

        let sig_count = self.signatures.hashes.len() + self.signatures.patterns.len();

        ui.horizontal(|ui| {
            stat_block(ui, "SIGNATURES", &sig_count.to_string());
            stat_block(ui, "THREATS", &self.threats.len().to_string());
            stat_block(ui, "QUARANTINE", &self.quarantine.entries().len().to_string());
            stat_block(ui, "THREADS", &self.config.scan_threads.to_string());
            stat_block(
                ui,
                "HEURISTICS",
                match self.config.heuristic_level {
                    HeuristicLevel::Off => "OFF",
                    HeuristicLevel::Low => "LOW",
                    HeuristicLevel::Medium => "MED",
                    HeuristicLevel::High => "HIGH",
                },
            );
        });

        ui.add_space(24.0);
        ui.label("ACTIONS");
        ui.separator();

        ui.horizontal(|ui| {
            if ui.add_enabled(!self.scanning, egui::Button::new("Quick Scan")).clicked() {
                self.tab = Tab::Scan;
                self.scan_mode = ScanMode::Quick;
                self.start_scan(quick_scan_paths(), "Quick Scan");
            }
            if ui.add_enabled(!self.scanning, egui::Button::new("Full Scan")).clicked() {
                self.tab = Tab::Scan;
                self.scan_mode = ScanMode::Full;
                self.start_scan(full_scan_roots(), "Full Scan");
            }
            if ui.button("Scan Processes").clicked() {
                self.processes = scan_processes();
                self.tab = Tab::Processes;
                self.append_log(&format!(
                    "Process scan: {} suspicious",
                    self.processes.len()
                ));
            }
            if ui.button("Scan Startup").clicked() {
                self.startup_entries = scan_startup();
                self.tab = Tab::Startup;
                self.append_log(&format!(
                    "Startup scan: {} entries",
                    self.startup_entries.len()
                ));
            }
        });

        ui.add_space(8.0);
        ui.horizontal(|ui| {
            if ui.button("Scan File...").clicked() {
                if let Some(path) = rfd::FileDialog::new().pick_file() {
                    if !path.exists() {
                        self.append_log(&format!("File not found: {}", path.display()));
                        self.status_message = "File not found".to_string();
                        return;
                    }
                    
                    let engine = self.engine();
                    if let Some(threat) = engine.scan_file(&path) {
                        self.threats.push(threat);
                        self.tab = Tab::Threats;
                        self.append_log(&format!("Manual scan threat: {}", path.display()));
                    } else {
                        self.append_log(&format!("Manual scan clean: {}", path.display()));
                        self.status_message = format!("Clean: {}", truncate_path(&path.display().to_string(), 50));
                    }
                }
            }
        });

        ui.add_space(16.0);
        ui.label("REAL-TIME PROTECTION");
        ui.separator();
        ui.horizontal(|ui| {
            let mut enabled = self.realtime.is_some();
            if ui.checkbox(&mut enabled, "Monitor file system").changed() {
                self.config.realtime_enabled = enabled;
                save_config(&self.config);
                if enabled {
                    self.start_realtime();
                } else {
                    self.stop_realtime();
                }
            }
        });

        if self.tray.is_some() {
            ui.add_space(8.0);
            ui.label("Running in system tray — close button hides to tray");
        }
    }

    fn ui_scan(&mut self, ui: &mut egui::Ui) {
        ui.add_space(12.0);
        ui.label("SCAN");
        ui.separator();

        ui.horizontal(|ui| {
            ui.selectable_value(&mut self.scan_mode, ScanMode::Quick, "Quick");
            ui.selectable_value(&mut self.scan_mode, ScanMode::Full, "Full");
            ui.selectable_value(&mut self.scan_mode, ScanMode::Custom, "Custom");
        });

        if self.scan_mode == ScanMode::Custom {
            ui.horizontal(|ui| {
                ui.label("Path:");
                ui.text_edit_singleline(&mut self.custom_path);
                if ui.button("Browse").clicked() {
                    if let Some(p) = rfd::FileDialog::new().pick_folder() {
                        self.custom_path = p.display().to_string();
                    }
                }
            });
        }

        ui.add_space(8.0);
        ui.horizontal(|ui| {
            if self.scanning {
                if ui.button("Cancel").clicked() {
                    self.cancel_scan();
                }
                ui.spinner();
            } else if ui.button("Start").clicked() {
                let (roots, label) = match self.scan_mode {
                    ScanMode::Quick => (quick_scan_paths(), "Quick Scan"),
                    ScanMode::Full => (full_scan_roots(), "Full Scan"),
                    ScanMode::Custom => {
                        if self.custom_path.is_empty() {
                            self.status_message = String::from("Enter a path");
                            return;
                        }
                        let path = PathBuf::from(&self.custom_path);
                        if !path.exists() {
                            self.status_message = String::from("Path does not exist");
                            self.append_log(&format!("Path not found: {}", self.custom_path));
                            return;
                        }
                        (vec![path], "Custom Scan")
                    }
                };
                self.start_scan(roots, label);
            }
        });

        if let Some(progress) = &self.scan_progress {
            let snap = progress.snapshot();
            ui.add_space(12.0);
            ui.separator();
            ui.monospace(format!(
                "Progress: {} / {} files",
                snap.files_scanned, snap.files_total
            ));
            ui.monospace(format!("Speed: {:.0} files/sec", snap.files_per_sec));
            ui.monospace(format!("Threats found: {}", snap.threats_found));
            if !snap.current_path.is_empty() {
                ui.label(truncate_path(&snap.current_path, 80));
            }
            let pct = if snap.files_total > 0 {
                snap.files_scanned as f32 / snap.files_total as f32
            } else {
                0.0
            };
            ui.add(egui::ProgressBar::new(pct).text(format!(
                "{:.0}%",
                pct * 100.0
            )));
        }
    }

    fn ui_threats(&mut self, ui: &mut egui::Ui) {
        ui.add_space(12.0);
        ui.horizontal(|ui| {
            ui.label(format!("THREATS ({})", self.threats.len()));
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui.button("Clear List").clicked() {
                    self.threats.clear();
                    self.selected_threat = None;
                }
            });
        });
        ui.separator();

        if self.threats.is_empty() {
            ui.label("No threats detected.");
            return;
        }

        egui::ScrollArea::vertical().show(ui, |ui| {
            for (i, threat) in self.threats.iter().enumerate() {
                let selected = self.selected_threat == Some(i);
                let label = format!(
                    "[{}] {} — {}",
                    threat.severity.to_uppercase(),
                    threat.name,
                    truncate_path(&threat.path.display().to_string(), 50)
                );
                if ui.selectable_label(selected, label).clicked() {
                    self.selected_threat = Some(i);
                }
            }
        });

        if let Some(idx) = self.selected_threat {
            if let Some(threat) = self.threats.get(idx).cloned() {
                ui.add_space(8.0);
                ui.separator();
                ui.monospace(format!("Path:   {}", threat.path.display()));
                ui.monospace(format!("Type:   {:?}", threat.kind));
                ui.monospace(format!("Detail: {}", threat.detail));
                let parent = threat.path.parent().map(|p| p.to_path_buf());
                ui.horizontal(|ui| {
                    if ui.button("Quarantine").clicked() {
                        self.quarantine_threat(idx);
                    }
                    if ui.button("Delete").clicked() {
                        self.delete_threat(idx);
                    }
                    if ui.button("Exclude").clicked() {
                        self.ignore_threat(idx);
                    }
                    if ui.button("Open Folder").clicked() {
                        if let Some(parent) = parent {
                            let _ = open::that(parent);
                        }
                    }
                });
            }
        }
    }

    fn ui_processes(&mut self, ui: &mut egui::Ui) {
        ui.add_space(12.0);
        ui.horizontal(|ui| {
            ui.label(format!("PROCESSES ({})", self.processes.len()));
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui.button("Rescan").clicked() {
                    self.processes = scan_processes();
                    self.append_log(&format!(
                        "Process rescan: {} suspicious",
                        self.processes.len()
                    ));
                }
            });
        });
        ui.separator();

        if self.processes.is_empty() {
            ui.label("No suspicious processes. Click Rescan to check.");
            return;
        }

        egui::ScrollArea::vertical().show(ui, |ui| {
            for (i, proc) in self.processes.iter().enumerate() {
                let label = format!(
                    "[{}] {} (PID {}) — {}",
                    proc.severity.to_uppercase(),
                    proc.name,
                    proc.pid,
                    proc.reason
                );
                if ui
                    .selectable_label(self.selected_process == Some(i), label)
                    .clicked()
                {
                    self.selected_process = Some(i);
                }
            }
        });

        if let Some(idx) = self.selected_process {
            if let Some(proc) = self.processes.get(idx).cloned() {
                ui.separator();
                ui.monospace(format!("Path: {}", proc.path));
                ui.horizontal(|ui| {
                    if ui.button("Kill Process").clicked() {
                        match kill_process(proc.pid) {
                            Ok(()) => {
                                self.append_log(&format!("Killed PID {}", proc.pid));
                                self.processes.remove(idx);
                                self.selected_process = None;
                            }
                            Err(e) => self.append_log(&format!("Kill failed: {}", e)),
                        }
                    }
                    if !proc.path.is_empty() {
                        if ui.button("Scan File").clicked() {
                            let path = PathBuf::from(&proc.path);
                            if path.exists() {
                                let engine = self.engine();
                                if let Some(threat) = engine.scan_file(&path) {
                                    self.threats.push(threat);
                                    self.tab = Tab::Threats;
                                }
                            }
                        }
                    }
                });
            }
        }
    }

    fn ui_startup(&mut self, ui: &mut egui::Ui) {
        ui.add_space(12.0);
        ui.horizontal(|ui| {
            ui.label(format!("STARTUP ({})", self.startup_entries.len()));
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui.button("Rescan").clicked() {
                    self.startup_entries = scan_startup();
                }
            });
        });
        ui.separator();

        if self.startup_entries.is_empty() {
            ui.label("No startup entries found. Click Rescan.");
            return;
        }

        egui::ScrollArea::vertical().show(ui, |ui| {
            for (i, entry) in self.startup_entries.iter().enumerate() {
                let label = format!(
                    "[{}] {} — {}",
                    entry.severity.to_uppercase(),
                    entry.name,
                    entry.source
                );
                if ui
                    .selectable_label(self.selected_startup == Some(i), label)
                    .clicked()
                {
                    self.selected_startup = Some(i);
                }
            }
        });

        if let Some(idx) = self.selected_startup {
            if let Some(entry) = self.startup_entries.get(idx).cloned() {
                ui.separator();
                ui.monospace(format!("Path:   {}", entry.path));
                ui.monospace(format!("Source: {}", entry.source));
                ui.monospace(format!("Reason: {}", entry.reason));
                if ui.button("Scan Target").clicked() {
                    let path = PathBuf::from(&entry.path);
                    if path.exists() {
                        let engine = self.engine();
                        if let Some(threat) = engine.scan_file(&path) {
                            self.threats.push(threat);
                            self.tab = Tab::Threats;
                        }
                    }
                }
            }
        }
    }

    fn ui_quarantine(&mut self, ui: &mut egui::Ui) {
        ui.add_space(12.0);
        ui.label(format!("QUARANTINE ({})", self.quarantine.entries().len()));
        ui.separator();

        let entries: Vec<_> = self.quarantine.entries().to_vec();
        if entries.is_empty() {
            ui.label("Quarantine is empty.");
            return;
        }

        egui::ScrollArea::vertical().show(ui, |ui| {
            for entry in &entries {
                ui.horizontal(|ui| {
                    ui.vertical(|ui| {
                        ui.monospace(&entry.threat_name);
                        ui.label(truncate_path(&entry.original_path, 60));
                        ui.label(entry.quarantined_at.format("%Y-%m-%d %H:%M").to_string());
                    });
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui.button("Delete").clicked() {
                            let id = entry.id.clone();
                            let _ = self.quarantine.delete(&id);
                        }
                        if ui.button("Restore").clicked() {
                            let id = entry.id.clone();
                            match self.quarantine.restore(&id) {
                                Ok(p) => self.append_log(&format!("Restored: {}", p.display())),
                                Err(e) => self.append_log(&format!("Restore failed: {}", e)),
                            }
                        }
                    });
                });
                ui.separator();
            }
        });
    }

    fn ui_log(&mut self, ui: &mut egui::Ui) {
        ui.add_space(12.0);
        ui.horizontal(|ui| {
            ui.label("LOG");
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui.button("Clear").clicked() {
                    self.log_lines.clear();
                    save_log(&self.log_lines);
                }
                if ui.button("Export").clicked() {
                    if let Some(path) = rfd::FileDialog::new()
                        .set_file_name("heretic-log.txt")
                        .save_file()
                    {
                        let _ = std::fs::write(path, self.log_lines.join("\n"));
                    }
                }
            });
        });
        ui.separator();

        egui::ScrollArea::vertical()
            .stick_to_bottom(true)
            .show(ui, |ui| {
                for line in &self.log_lines {
                    ui.monospace(line);
                }
            });
    }

    fn ui_settings(&mut self, ui: &mut egui::Ui) {
        ui.add_space(12.0);
        ui.label("SETTINGS");
        ui.separator();

        ui.horizontal(|ui| {
            ui.label("Heuristic level:");
            ui.selectable_value(&mut self.config.heuristic_level, HeuristicLevel::Off, "Off");
            ui.selectable_value(&mut self.config.heuristic_level, HeuristicLevel::Low, "Low");
            ui.selectable_value(
                &mut self.config.heuristic_level,
                HeuristicLevel::Medium,
                "Medium",
            );
            ui.selectable_value(&mut self.config.heuristic_level, HeuristicLevel::High, "High");
        });

        ui.horizontal(|ui| {
            ui.label("Scan threads:");
            ui.add(
                egui::DragValue::new(&mut self.config.scan_threads)
                    .range(1..=32)
                    .speed(1.0),
            );
            ui.label("Max file MB:");
            ui.add(
                egui::DragValue::new(&mut self.config.max_file_size_mb)
                    .range(1..=512)
                    .speed(1.0),
            );
        });

        ui.checkbox(&mut self.config.auto_quarantine, "Auto-quarantine on detection");
        ui.checkbox(&mut self.config.skip_media_files, "Skip media files (faster scans)");
        ui.checkbox(&mut self.config.minimize_to_tray, "Minimize to tray on close");

        let mut startup = is_run_at_startup();
        if ui
            .checkbox(&mut startup, "Run at Windows startup")
            .changed()
        {
            self.config.run_at_startup = startup;
            match set_run_at_startup(startup) {
                Ok(()) => self.append_log(if startup {
                    "Added to startup"
                } else {
                    "Removed from startup"
                }),
                Err(e) => self.append_log(&format!("Startup registry error: {}", e)),
            }
        }

        ui.add_space(12.0);
        ui.label("EXCLUSIONS");
        ui.separator();

        ui.horizontal(|ui| {
            ui.text_edit_singleline(&mut self.exclusion_input);
            if ui.button("Add").clicked() && !self.exclusion_input.is_empty() {
                let path = PathBuf::from(&self.exclusion_input);
                if path.exists() {
                    let normalized = self.exclusion_input.trim().to_string();
                    if !self.config.exclusions.contains(&normalized) {
                        self.config.exclusions.push(normalized.clone());
                        self.exclusion_input.clear();
                        self.append_log(&format!("Added exclusion: {}", normalized));
                    } else {
                        self.status_message = "Path already in exclusions".to_string();
                    }
                } else {
                    self.status_message = "Path does not exist".to_string();
                    self.append_log(&format!("Invalid exclusion path: {}", self.exclusion_input));
                }
            }
        });

        egui::ScrollArea::vertical().max_height(100.0).show(ui, |ui| {
            let mut remove_idx = None;
            for (i, ex) in self.config.exclusions.iter().enumerate() {
                ui.horizontal(|ui| {
                    ui.monospace(ex);
                    if ui.button("X").clicked() {
                        remove_idx = Some(i);
                    }
                });
            }
            if let Some(i) = remove_idx {
                self.config.exclusions.remove(i);
            }
        });

        ui.add_space(12.0);
        ui.label("SIGNATURES");
        ui.separator();
        ui.monospace(format!(
            "v{} — {} hashes, {} patterns",
            self.signatures.version,
            self.signatures.hashes.len(),
            self.signatures.patterns.len()
        ));

        ui.horizontal(|ui| {
            if ui.button("Reload").clicked() {
                match SignatureDatabase::load(&crate::config::signatures_path()) {
                    Ok(signatures) => {
                        self.signatures = signatures;
                        self.append_log("Signatures reloaded");
                        self.status_message = "Signatures reloaded".to_string();
                    }
                    Err(e) => {
                        self.append_log(&format!("Failed to reload signatures: {}", e));
                        self.status_message = "Reload failed".to_string();
                    }
                }
            }
            if ui.button("Import...").clicked() {
                if let Some(path) = rfd::FileDialog::new()
                    .add_filter("JSON", &["json"])
                    .pick_file()
                {
                    if !path.exists() {
                        self.status_message = "File not found".to_string();
                        self.append_log("Import failed: file not found");
                        return;
                    }
                    
                    match SignatureDatabase::load(&path) {
                        Ok(signatures) => {
                            self.signatures = signatures;
                            if let Err(e) = self.signatures.save(&crate::config::signatures_path()) {
                                self.append_log(&format!("Failed to save signatures: {}", e));
                                self.status_message = "Failed to save signatures".to_string();
                            } else {
                                self.append_log(&format!("Signatures imported from {}", path.display()));
                                self.status_message = "Signatures imported".to_string();
                            }
                        }
                        Err(e) => {
                            self.append_log(&format!("Failed to load signatures: {}", e));
                            self.status_message = "Invalid signature file".to_string();
                        }
                    }
                }
            }
        });

        ui.add_space(16.0);
        if ui.button("Save Settings").clicked() {
            save_config(&self.config);
            self.status_message = String::from("Settings saved");
        }
    }
}

fn setup_theme(ctx: &egui::Context) {
    let mut style = (*ctx.style()).clone();
    style.visuals = egui::Visuals::dark();
    style.visuals.override_text_color = Some(egui::Color32::from_gray(210));
    style.visuals.widgets.noninteractive.bg_fill = egui::Color32::from_gray(18);
    style.visuals.widgets.inactive.bg_fill = egui::Color32::from_gray(28);
    style.visuals.widgets.hovered.bg_fill = egui::Color32::from_gray(40);
    style.visuals.widgets.active.bg_fill = egui::Color32::from_gray(55);
    style.visuals.selection.bg_fill = egui::Color32::from_gray(70);
    style.visuals.window_fill = egui::Color32::from_gray(14);
    style.visuals.panel_fill = egui::Color32::from_gray(16);
    style.visuals.extreme_bg_color = egui::Color32::from_gray(8);
    style.visuals.faint_bg_color = egui::Color32::from_gray(22);
    style.visuals.window_stroke = egui::Stroke::new(1.0, egui::Color32::from_gray(45));
    style.spacing.item_spacing = egui::vec2(8.0, 6.0);
    style.spacing.button_padding = egui::vec2(10.0, 4.0);
    ctx.set_style(style);
}

fn nav_button(ui: &mut egui::Ui, current: &mut Tab, tab: Tab, label: &str) {
    let selected = *current == tab;
    if ui
        .add_sized(
            [120.0, 28.0],
            egui::Button::new(label).fill(if selected {
                egui::Color32::from_gray(50)
            } else {
                egui::Color32::TRANSPARENT
            }),
        )
        .clicked()
    {
        *current = tab;
    }
}

fn stat_block(ui: &mut egui::Ui, label: &str, value: &str) {
    ui.vertical(|ui| {
        ui.label(label);
        ui.heading(value);
    });
    ui.separator();
}

fn truncate_path(s: &str, max: usize) -> String {
    if s.len() <= max {
        s.to_string()
    } else {
        format!("...{}", &s[s.len() - max + 3..])
    }
}

fn load_log() -> Vec<String> {
    std::fs::read_to_string(log_path())
        .ok()
        .map(|s| s.lines().map(String::from).collect())
        .unwrap_or_default()
}

fn save_log(lines: &[String]) {
    let _ = std::fs::create_dir_all(crate::config::data_dir());
    let _ = std::fs::write(log_path(), lines.join("\n"));
}
