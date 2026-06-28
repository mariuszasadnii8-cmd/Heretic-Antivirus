# Heretic

Minimalist antivirus for Windows. Monochrome UI, system tray, parallel scanning.

## Features

- Parallel multi-threaded scanning (rayon)
- Smart skip of media files for speed
- SHA256 signatures + byte patterns + heuristics
- Quick / Full / Custom scan modes
- Process scanner — suspicious running processes
- Startup scanner — registry Run keys + startup folders
- Quarantine with restore/delete
- Real-time filesystem protection
- System tray — runs in background like Avast
- Single instance — second launch shows existing window
- Run at Windows startup option
- Minimize to tray on close

## Build

```powershell
cargo build --release
```

Binary: `target\release\heretic.exe`

## Run

```powershell
# Normal
.\target\release\heretic.exe

# Start hidden in tray
.\target\release\heretic.exe --background
```

Close button hides to tray. Right-click tray icon for Quick Scan or Exit.

## Test

EICAR test string in a file should be detected on scan.

## Data

`%LOCALAPPDATA%\Heretic\`

## Installer

See `installer/README.md` — WiX/NSIS planned for next step.
