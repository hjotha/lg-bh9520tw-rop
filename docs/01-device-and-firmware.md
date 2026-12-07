# 01 — Device, firmware and extraction

## Target

| Item | Value |
|---|---|
| Model | LG BH9520TW (BH9520T family, 2011/2012 NetCast Blu-ray home theater) |
| Main firmware | **BD9.748.00** (2015-02-26) |
| Servo / loader | H12IM2S0390 (2013-04-13) |
| SoC | MediaTek **MT8560** — ARM11 / ARMv6KZ, 32-bit EABI5 |
| Kernel | Linux **2.6.35**, U-Boot 2009.08 |
| libc | glibc **2.12.2** (`ld-2.12.2.so`, `libc-2.12.2.so`) |
| BusyBox | **1.17.2** |
| Browser | `lb4wk`; WebKitGTK **1.1.22**; `libwebkit-1.0.so.2.16.0` (library version, not engine version) |
| Media / DLNA | LGE_DLNA_SDK/1.5.0, MediaRenderer 1.50, TCP/2870 |
| Rootfs | SquashFS 4.0 gzip; A = 139.48 MiB, B = 16.44 MiB |
| NAND | 512 MiB, UBI; rootfs normal read-only; initrd encrypted |

The exact unit used here reported `uname -a`:

```
Linux mtk8530 2.6.35 #2 PREEMPT Wed Dec 31 10:54:22 CST 2014 armv6l GNU/Linux
```

## A build vs B build

The two SquashFS images are not two versions of the same program:

- **A build** — `/mnt/rootfs_normal/usr/local/bin/bdpprog`, ~21 MB. This is the normal UI and the
  **live update application**. The update flow copies it to `/mnt/ubi_boot/dir_*` and executes it.
  Its libc base on the tested unit is **`0x408fe000`**.
- **B build** — `/usr/local/bin/bdpprog` in the smaller image, ~2.75 MB. Recovery/update UI image.
  Its loader-order model base is **`0x4048d000`**; the old `popen` chain was built for it. It is not the
  process that produced the working shell.

The A parser is the one exploited:

- `netupt_op_parse_response_be_data` around `0x86c4xx` (Thumb);
- the `IMAGE_SIZE` copy at `0x86c638` (`c_strncpy(dst = r7+0x10, src, strlen(src))`);
- the saved PC at `r7+0x34` → **payload offset 36**;
- the epilogue `0x86c78e`: `mov sp, r7 ; add sp, #0x2c ; pop {r4, r7, pc}`;
- the digits-only helper `0x86c310` is called after the copy and returns immediately for non-digit
  payloads.

The B parser uses a different frame (`0x11c240`, saved LR at `r7+0x3c`, offset 40, epilogue
`0x11c55e`). The B `popen` chain and its attempts are kept in `docs/04` as history only.

## Obtaining the firmware

The author used the official LG firmware package for the BH9520T family. The exact public file names
and hashes observed:

| Artifact | Size | SHA-256 |
|---|---:|---|
| MAIN ZIP | 165,831,336 | `fa55883184ce90f4c8d2f64ff938d1758013dd1057ffafc74a9dfc7a6d5ac2ff` |
| MAIN ROM (`LG_HB_7000M60.ROM`) | 167,541,952 | `a1cd03c2fbede4c66b66823845358b53f5a2bdd9c2e280637a72f8abc0a30d3f` |
| SERVO ZIP | — | `e046738680014f9003bb6785a162a7ae9212f1ea29e664c9d4760326ef7dda7a` |
| BusyBox `/bin/sh` | 584,608 | `d84cd07f50c84a3538fff1aeb3f64aa355b8cfaf015de230e2756a9968c42e24` |

The LG Open Source portal did not return a BH9520TW source package during the investigation; the
firmware ZIP/ROM came from LG's support/download pages. Do not redistribute LG binaries from this
repository; obtain them from LG and keep them in your own lab.

The ROM contains three PIT/BIT profiles (512 MiB / 1 GiB / 2 GiB NAND); all point to the same two
rootfs images. The tested unit is the 512 MiB profile (`/proc/mtd` showed `NAND 512MiB`). The two
SquashFS offsets in the ROM were `0x36bef0` (A) and `0x8f1f8b0` (B); extract with `unsquashfs -o` or
the `unixtract` utility. The `unixtract` CI binary and its hash are documented in
`analysis/sources.md`.

## Extracting and identifying the target

High-level commands (paths are yours):

```bash
# after obtaining the official ZIP/ROM
unzip -p firmware.zip LG_HB_7000M60.ROM > LG_HB_7000M60.ROM
unsquashfs -s -o $((0x36bef0)) LG_HB_7000M60.ROM
unsquashfs -s -o $((0x8f1f8b0)) LG_HB_7000M60.ROM
unsquashfs -o $((0x36bef0)) LG_HB_7000M60.ROM     # A
unsquashfs -o $((0x8f1f8b0)) LG_HB_7000M60.ROM     # B

file squashfs-root/usr/local/bin/bdpprog
readelf -h -d squashfs-root/usr/local/bin/bdpprog
readelf -h -d squashfs-root/lib/libc-2.12.2.so
```

The A build is the ~21 MB `bdpprog`; the B build is ~2.75 MB. The A binary is `ET_EXEC` at `0x8000`;
it is not PIE. The libc is the last `DT_NEEDED` after libpthread, librt, libmtp, libusb, libstdc++,
libdl, libcurl, libcares, libcrypto, libssl, libz and libgcc_s (the loader maps libs bottom-up from
`0x40026000` after `ld-2.12.2.so` at `0x40000000`).

## Boot and writable partitions (what is *not* flashed)

The rootfs (`/mnt/rootfs_normal`) is a read-only SquashFS on `mtdblock17`/`mtdblock20`. `/` is an
initramfs. `/etc` is RAM. The encrypted initrd (`initrd_1.bin`) is not editable without the keys.
The writable data volumes are:

- `/mnt/ubi_boot` (UBIFS; configs, `CPS_manager`, `misc_data`, `acp` etc.);
- `/mnt/sdpdata` (UBIFS; app data);
- `/mnt/appstore` (UBIFS; App Store/My Apps data).

The exploit never writes to NAND. The ROP shell lives in RAM; a power cycle restores the player.
The optional post-exploitation app/SSH work only modifies data files (`fl_contentslist.xml`, app dirs)
and is documented separately in `docs/06-shell-and-persistence.md`. It is not required for the shell.

## What is intentionally not in this repository

LG firmware, extracted rootfs, `bdpprog`, libc/libxml2 binaries, the raw PCAP, SSH host keys,
`authorized_keys`, passwords and the author's LAN addresses. The code here is the original research
code; the firmware is LG copyright. The repository uses TEST-NET addresses (`192.0.2.0/24`) and
placeholders. Replace them in your lab.
