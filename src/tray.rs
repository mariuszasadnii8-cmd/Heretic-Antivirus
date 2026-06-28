use muda::{Menu, MenuEvent, MenuItem, PredefinedMenuItem};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use tray_icon::{Icon, TrayIcon, TrayIconBuilder, TrayIconEvent};

pub struct TrayManager {
    _tray: TrayIcon,
    open_id: muda::MenuId,
    quick_scan_id: muda::MenuId,
    quit_id: muda::MenuId,
}

impl TrayManager {
    pub fn new() -> Result<Self, String> {
        let icon = build_icon()?;

        let open = MenuItem::new("Open Heretic", true, None);
        let quick = MenuItem::new("Quick Scan", true, None);
        let quit = MenuItem::new("Exit", true, None);

        let open_id = open.id().clone();
        let quick_scan_id = quick.id().clone();
        let quit_id = quit.id().clone();

        let menu = Menu::new();
        menu.append(&open).map_err(|e| e.to_string())?;
        menu.append(&quick).map_err(|e| e.to_string())?;
        menu.append(&PredefinedMenuItem::separator())
            .map_err(|e| e.to_string())?;
        menu.append(&quit).map_err(|e| e.to_string())?;

        let tray = TrayIconBuilder::new()
            .with_menu(Box::new(menu))
            .with_tooltip("Heretic")
            .with_icon(icon)
            .build()
            .map_err(|e| e.to_string())?;

        Ok(Self {
            _tray: tray,
            open_id,
            quick_scan_id,
            quit_id,
        })
    }

    pub fn set_tooltip(&self, text: &str) {
        let _ = self._tray.set_tooltip(Some(text));
    }

    pub fn poll_events(
        &self,
        show_window: &Arc<AtomicBool>,
        quick_scan: &Arc<AtomicBool>,
        quit: &Arc<AtomicBool>,
    ) {
        if let Ok(event) = TrayIconEvent::receiver().try_recv() {
            if matches!(
                event,
                TrayIconEvent::Click { .. } | TrayIconEvent::DoubleClick { .. }
            ) {
                show_window.store(true, Ordering::Relaxed);
            }
        }

        if let Ok(event) = MenuEvent::receiver().try_recv() {
            if event.id == self.open_id {
                show_window.store(true, Ordering::Relaxed);
            } else if event.id == self.quick_scan_id {
                quick_scan.store(true, Ordering::Relaxed);
                show_window.store(true, Ordering::Relaxed);
            } else if event.id == self.quit_id {
                quit.store(true, Ordering::Relaxed);
            }
        }
    }
}

pub fn build_icon() -> Result<Icon, String> {
    let size = 64u32;
    let mut rgba = vec![0u8; (size * size * 4) as usize];
    let scale = size as f32 / 32.0;

    for y in 0..size {
        for x in 0..size {
            let idx = ((y * size + x) * 4) as usize;
            let cx = (x as f32 / scale) - 15.5;
            let cy = (y as f32 / scale) - 14.0;

            let shield = cy > -12.0 && cy < 10.0 && (cx.abs() / (14.0 - cy * 0.35)) < 1.0;
            let letter_h = (cx >= 11.0 && cx <= 13.0 && cy >= 8.0 && cy <= 22.0)
                || (cx >= 19.0 && cx <= 21.0 && cy >= 8.0 && cy <= 22.0)
                || (cx >= 13.0 && cx <= 19.0 && cy >= 14.0 && cy <= 16.0);

            if shield || letter_h {
                rgba[idx] = 220;
                rgba[idx + 1] = 220;
                rgba[idx + 2] = 220;
                rgba[idx + 3] = 255;
            }
        }
    }

    Icon::from_rgba(rgba, size, size).map_err(|e| e.to_string())
}
