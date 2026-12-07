# Screenshots via `/dev/mem` (OSD plane read)

How `skills/lg78-screenshot` captures the player's screen without installing
anything on the device: root SSH + `dd if=/dev/mem`.

Validated on 2026-12-07 in two states:

- **Setup menu** — crisp, readable text (`TV Aspect Ratio: 16:9 Full`,
  `Resolution: Auto`, ...).
- **Screensaver** — floating LG logo on black, captured in the upper-right
  corner.

Both captures were read back with a vision model as an independent check.

## Display architecture (discovered empirically)

- `/dev/fb0` is **idle**: the framebuffer memory is all zero. The UI never goes
  through fbdev.
- `bdpprog` composes the UI in the **GO** engine into its own planes, allocated
  from the reserved `drv_mem` pool. Kernel cmdline:
  `mt85xx_reserve=367M,17M drvmem=182M,136M`.
- Those planes are physical RAM, so `/dev/mem` reads them. MMIO and `/dev/kmem`
  are blocked by strict devmem, but the RAM window works.
- The **menu OSD plane** is BGRA 1280x720x4, stride 5120, at approximately
  `0x131CC554`. It was found by diffing two 384 MB RAM dumps taken across a
  screensaver → menu transition: the region `0x131d0000-0x13550000` changed by
  3.5 MB, exactly the size of one plane.
- The exact phase was confirmed by the horizontal-wrap "seam": a sharp,
  row-constant brightness drop at the same column in every row.
- The UI renders at 1280x720 and the hardware scales to 1080p on HDMI.
- The **video/wallpaper plane** is tiled NV12 at approximately `0x128A0000`
  (two 1.32 MB double-buffered frames). It is fully volatile while animating and
  freezes when the screensaver exits. The exact tiling was not fully decoded
  (16x16 produced banding, linear produced five 256 px seams); the wallpaper
  composition in the script is good enough for menus, and `--no-wallpaper`
  captures the OSD alone.
- A **constant-alpha secondary plane** appears near `0x158F0000` during the
  screensaver; its function is unconfirmed (probably a lingering stale buffer).
- Stale buffers are **not zeroed** by the player, so a capture can pick up an
  old frame. If the image is displaced/wrapped, use `--find` or `--plane`.

## General method (to replicate or regenerate)

1. `dd if=/dev/mem bs=64k count=6144` → full 384 MB RAM dump (~40–60 s over
   the LAN).
2. Take two dumps in different screen states, diff them; blocks that changed
   completely are live planes.
3. The block size identifies the format: ~3.7 MB = ARGB 720p, ~1.32 MB = NV12
   720p.
4. Horizontal phase: compute mean brightness per column; a sharp constant drop
   is the wrap seam.

## Tool

`skills/lg78-screenshot/scripts/lg78-screenshot.py`:

```
lg78-screenshot.py                 # capture -> lg78-shots/lg78-YYYYMMDD-HHMMSS.png
lg78-screenshot.py --find          # relocalize the plane (two reads + diff)
lg78-screenshot.py --plane 0x...   # alternate physical base
lg78-screenshot.py --raw FILE      # also save the raw BGRA frame
lg78-screenshot.py --wallpaper     # compose the menu over the wallpaper
```

Dependencies: `sshpass`, `Pillow`, `numpy`. `brilho_medio < 8` means a black
screen/standby; the screensaver logo gives ~1.2 and is still captured.

## Caveats

- Addresses and phase vary between renders; the constants in the script are
  starting points, not ABI.
- The wallpaper tiling is approximate; menus look right, but do not treat the
  composed wallpaper as pixel-exact.
- Everything here is **read-only**: only `dd if=/dev/mem` over SSH. No writes to
  `/dev/mem`, NAND or device nodes.
