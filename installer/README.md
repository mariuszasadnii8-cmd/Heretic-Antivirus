# Heretic Installer (planned)

Future installer will use WiX or NSIS. Current build output:

```
target\release\heretic.exe
```

## Manual install (current)

1. Build release: `cargo build --release`
2. Copy `target\release\heretic.exe` to `C:\Program Files\Heretic\`
3. Optional: enable "Run at Windows startup" in Settings
4. Launch — app stays in system tray

## Startup flags

| Flag | Description |
|------|-------------|
| `--background` / `-b` | Start hidden in tray |
| `--show` | Show window (second instance activates first) |

## Registry startup entry

```
HKCU\Software\Microsoft\Windows\CurrentVersion\Run
Heretic = "C:\Program Files\Heretic\heretic.exe" --background
```

## Single instance

Only one Heretic process runs. Second launch shows the existing window.

## Files

| Path | Purpose |
|------|---------|
| `%LOCALAPPDATA%\Heretic\config.json` | Settings |
| `%LOCALAPPDATA%\Heretic\signatures.json` | Signature DB |
| `%LOCALAPPDATA%\Heretic\quarantine\` | Quarantined files |
| `%LOCALAPPDATA%\Heretic\scan.log` | Event log |

## WiX stub (TODO)

```
installer\heretic.wxs — to be added
```

Product: Heretic 0.2.0
Icon: embedded in exe via winres
Upgrade code: TBD
