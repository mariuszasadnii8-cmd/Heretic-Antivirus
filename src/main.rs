mod app;
mod config;
mod instance;
mod processes;
mod quarantine;
mod scanner;
mod startup;
mod tray;
mod watcher;

use app::HereticApp;
use config::{ensure_dirs, load_config, signatures_path};
use std::env;

fn main() -> eframe::Result<()> {
    ensure_dirs();

    let args: Vec<String> = env::args().collect();
    let background = args.iter().any(|a| a == "--background" || a == "-b");
    let show_flag = args.iter().any(|a| a == "--show");

    if !instance::try_acquire() {
        if show_flag {
            instance::request_show();
        } else {
            instance::request_show();
        }
        return Ok(());
    }

    let mut config = load_config();
    if background {
        config.start_minimized = true;
    }

    let signatures = match scanner::SignatureDatabase::load(&signatures_path()) {
        Ok(sigs) => sigs,
        Err(e) => {
            eprintln!("Failed to load signatures: {}, using defaults", e);
            scanner::SignatureDatabase::default()
        }
    };

    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([960.0, 640.0])
            .with_min_inner_size([720.0, 480.0])
            .with_title("Heretic")
            .with_visible(!config.start_minimized),
        ..Default::default()
    };

    let run_result = eframe::run_native(
        "Heretic",
        options,
        Box::new(move |cc| Ok(Box::new(HereticApp::new(cc, config, signatures)))),
    );

    instance::release();
    run_result
}
