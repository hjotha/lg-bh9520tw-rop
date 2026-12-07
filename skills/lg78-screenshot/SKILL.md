---
name: lg78-screenshot
description: Capture the LG BH9520TW Blu-ray screen remotely through SSH root and a /dev/mem OSD-plane read. Use when asked for a screenshot/print of the player's UI, menus or screensaver, or to verify remote key injection without standing next to the TV.
---

# LG BH9520TW screenshot (via /dev/mem OSD plane)

Captures what the player is showing (menus, dialogs, screensaver logo) as a 1280x720
PNG, without installing anything on the device.

## Requirements

- Root SSH access to the player (the ROP shell in this repo, or any equivalent root
  shell). The player is ARM/Linux 2.6.35 with BusyBox `dd`.
- Run from the lab host: `sshpass`, Python 3.10+, `Pillow`, `numpy`.
  Install with `pip install Pillow numpy`.
- A **lab** address and credential, supplied through the environment:

```bash
export LG78_SSH='root@192.0.2.78'   # replace with your player
export LG78_SSH_PASS='...'          # omit if you use SSH keys
```

## Usage

```bash
# one capture; prints the output path and the mean brightness
python3 scripts/lg78-screenshot.py

# explicit output, alternate plane, or plane discovery
python3 scripts/lg78-screenshot.py -o /tmp/shot.png
python3 scripts/lg78-screenshot.py --plane 0x131C0000
python3 scripts/lg78-screenshot.py --find

# menu composition: OSD over the video wallpaper
python3 scripts/lg78-screenshot.py --wallpaper
python3 scripts/lg78-screenshot.py --no-wallpaper
```

Output defaults to `lg78-shots/lg78-YYYYMMDD-HHMMSS.png` next to the script.

`brilho_medio < 8` means a dark screen (standby, or the floating LG logo screensaver,
which still captures fine). A horizontally wrapped image means the plane phase moved:
retry with `--find` or another `--plane` value.

## How it works

- `/dev/fb0` is idle (all zero); the UI never goes through fbdev.
- The `bdpprog` UI engine composes into its own BGRA 1280x720 planes allocated from
  the reserved `drv_mem` pool, readable through `/dev/mem`.
- The menu OSD plane lives around `0x131C0000`; the wallpaper is a separate tiled
  NV12 plane at `0x12891000`. Both addresses can move between renders, hence the
  phase search and `--find` mode.

See `docs/10-screenshot-via-devmem.md` for the discovery method, the pixel formats
and the caveats.

## Safety

Read-only: the script only issues `dd if=/dev/mem` over SSH. It does not write to
`/dev/mem`, NAND or any device node.
