# LG BH9520TW — root shell via firmware-update ROP

Research notes, sanitized PoCs and a reproducible description of how a **root shell** was obtained on an **LG BH9520TW** Blu-ray / NetCast home theater (2011/2012, firmware **BD9.748.00**, Linux **2.6.35**, MediaTek **MT8560 ARM11/ARMv6KZ**) through a stack overflow in the **firmware-update XML parser**, without flashing NAND and without replacing the firmware.

> **This is offensive security research on an end-of-life device owned by the author.**
> Do not use it on equipment you do not own or are not explicitly authorized to test.
> The exploit runs code as root, can freeze the UI and can crash/reboot the player.
> No warranty. No firmware, rootfs, raw packet capture, private keys or credentials are published here.

## What this repository contains

| Directory | Contents |
|---|---|
| `docs/` | Corrected, sanitized technical documentation: device, attack surface, WebKit/PCAP/base addresses, update parser + ROP, fake CDN/DNS, shell and post-exploitation. |
| `poc/` | Sanitized Python/C/HTML proof-of-concepts, ROP generators, Unicorn validation, fake CDN server, WebKit recon pages. |
| `analysis/` | Redacted PCAP analysis, base/gadget tables, sources and references. |
| `skills/` | Agent-ready skills: `lg78-screenshot` (OSD capture over `/dev/mem`) and `lg78-remote-control` (ROAP key injection), each with `SKILL.md` and a sanitized script. |
| `LICENSE` | MIT for the original code and documentation in this repository. |

**Not included on purpose:** LG firmware images, extracted rootfs, `bdpprog`/`libc`/`libxml2` binaries, the raw
boot PCAP (it contains cleartext authentication material), SSH/Dropbear host keys, `authorized_keys`, passwords
and the author's LAN addresses. The repository uses **TEST-NET** addresses (`192.0.2.0/24`) and placeholders
such as `<BLURAY_IP>` in prose. Replace them with your own lab values.

## TL;DR — the working chain

1. The player periodically checks `acdnus.lge.com` over plain HTTP for a firmware update. The body is a
   base64 XML request; the response is a base64 XML document.
2. The live update application is the **A build** (`bdpprog`, ~21 MB, copied from
   `/mnt/rootfs_normal/usr/local/bin/bdpprog`). Its BE response parser
   `netupt_op_parse_response_be_data` copies the XML field `IMAGE_SIZE` to `r7+0x10` with
   `c_strncpy(dst, src, strlen(src))` and no destination limit.
3. The saved return address is at `r7+0x34` (payload offset **36**). The epilogue is
   `0x86c78e`: `mov sp, r7 ; add sp, #0x2c ; pop {r4, r7, pc}`.
4. The XML must remain valid UTF-8 text with no `& < >` and no control bytes, because Expat parses it.
   The final payload is **416 bytes / 95 words**, every 4-byte word a valid XML-safe UTF-8 sequence,
   delivered in a single character-data callback.
5. The ROP stores `/usr/sbin/telnetd -l /bin/sh -p 2323 -F` in a writable scratch area, computes
   `system = 0x40933214` as `0x20207235 + 0x2072bfdf` (both XML-safe) using an adder in `libxml2`,
   and calls `system()`.
6. The fake CDN returns the malicious `IMAGE_SIZE` when the player checks for updates. The update app
   freezes in `system()` (the UI stays frozen) and **TCP/2323 opens with a root shell**.
7. Nothing is written to NAND/flash. The rootfs remains read-only. A power cycle restores the player.

The fake CDN is reached **without resolving `acdnus.lge.com` to a private IP**: the update app rejects
private server IPs. The working setup resolves `acdnus.lge.com` to its normal public address and uses a
transparent **port-80 redirect** on the lab host / router to send the connection to the fake CDN while the
TV still sees a public peer address. See `docs/05-fake-cdn-dns.md`.

## Target and applicability

| Item | Value |
|---|---|
| Model | LG BH9520TW (BH9520T family) |
| Main firmware | **BD9.748.00** (2015-02-26) |
| Servo / loader | H12IM2S0390 (2013-04-13) |
| SoC | MediaTek MT8560, ARM11 / ARMv6KZ |
| Kernel | Linux 2.6.35, U-Boot 2009.08 |
| libc | glibc 2.12.2 |
| BusyBox | 1.17.2 |
| Browser | WebKitGTK **1.1.22** (`libwebkit-1.0.so.2.16.0` is the shared-library version, not the engine version) |
| Live update app | A build, `bdpprog` ~21 MB, copied to `/mnt/ubi_boot/dir_*` |
| Recovery app | B build, `bdpprog` ~2.75 MB |

The addresses in this repository are for the **A build of BD9.748.00**:

- `libc` base **`0x408fe000`** (observed in `/proc/521/maps`);
- `libxml2` base **`0x4045d000`**;
- `bdpprog` is `ET_EXEC` at `0x8000`;
- overflow offset **36**, first gadget `0x4091d448`;
- scratch area `0x40a2c450`.

The B build is a different binary. Its model base is `0x4048d000` and its offset is 40; the old B
chain (`popen`, etc.) is documented only as history in `docs/04-update-parser-rop.md`. Do not mix the
two builds. Other firmware versions require new offsets, gadgets and a fresh base leak.

## Quick start (high level)

The detailed, step-by-step version is in `docs/08-troubleshooting.md`; read `docs/03` before touching
the target.

1. **Obtain the exact firmware** (LG support / GPL portal) and extract both SquashFS images. Identify
   the A build (21 MB) and its `libc-2.12.2.so` and `libxml2.so.2.7.6`.
2. **Get the real base addresses** from `/proc/<pid>/maps` on the exact boot. On this model the player
   XSS in the local media player gives `file://` JavaScript with access to `/proc`; root or a
   compatible WebKit file-read primitive is another route. Do not assume the addresses are universal.
3. **Validate the chain offline** with Unicorn using the real `bdpprog`, libc and libxml2 (`poc/flow_unicorn_test.py`).
4. **Set up the fake CDN** (`poc/fake_cdn_trigger.py`) on a lab host, serving
   `poc/rop_stack_response.xml` (or a freshly generated one).
5. **Redirect the TV's update HTTP** to the fake CDN preserving a public-looking peer: DNS resolves
   `acdnus.lge.com` normally; a transparent port-80 redirect on the lab host / router forwards the TV's
   connection to the fake CDN. Do **not** answer `acdnus.lge.com` with a private IP.
6. **Trigger the update check** (power cycle and/or the update menu). The UI freezes and
   `telnet <BLURAY_IP> 2323` (or `nc`) gives a root shell.
7. **Power cycle to restore** the player. Nothing was flashed.

## WebKit, PCAP and base addresses — the short version

The two-day investigation used two different sources and they are often confused:

- **The PCAP** (`captures/lg78-boot-*.pcap`, private) captured the boot/update traffic: DHCP, SSDP,
  the NetCast SCA7 authentication, and the `acdnus.lge.com` BE/FE firmware checks. It revealed the
  update protocol, the public CDN, the `UPDATE_CNT` gate and the cleartext SCA7 authentication. It did
  **not** provide the libc base addresses and it is **not published** because it contains
  `deviceSecret`, `sessionID`, cookies and device/LAN metadata.
- **The WebKit/player XSS** was the practical file-read primitive. `libMediaPlugin.so` builds a
  `file:///usr/share/browser/pages/player/index.html?lg_media_url=<base64>` URL; `players.js`
  decodes it and injects `AVBIMG` into `bimg.innerHTML` without escaping. A direct navigation to that
  local player URL executes JavaScript in the `file://` origin, which can XHR `/proc/<pid>/maps`.
  `file://` XHR from an `http://` page was blocked (`NETWORK_ERR: XMLHttpRequest Exception 101`), but
  the direct `file://` player navigation worked.
- The scan read the maps of **PID 521** (`bdpprog`, A build) and the browser. That gave
  `libc = 0x408fe000` for the update app and `0x42b9f000` for the browser. The B build's model base
  `0x4048d000` was computed from the loader order and later found to be the wrong target for the live
  update UI.
- The **CVE-2010-1807 / EDB-15423** NaN probe confirmed the firmware WebKit preserves the
  non-canonical NaN, but no working WebKit RCE was built. The player XSS is a file-read primitive, not
  the ROP shell.

Full details, corrections and the exact map layout: `docs/03-webkit-pcap-base-addresses.md`.

## Timeline

A detailed timeline with dates and times is in `docs/07-timeline.md`. The short version:

- **2026-12-04** — official ROM obtained, SquashFS extracted, BusyBox/glibc/QEMU shell validated,
  DLNA/UPnP recon.
- **2026-12-05** — boot PCAP, SCA7/update protocol, WebKit 1.1.22, MP3/CENC and SSDP/ROAP probes;
  early base-address hypotheses refuted.
- **2026-12-06** — update parser stack overflow, offset 36 on the live A build, XML-safe ROP,
  final 416-byte chain, fake CDN + public-peer redirect, **root shell at 20:03**, private-IP root cause
  at 20:05, optional app/SSH persistence afterwards.
- **2026-12-07** — launch-bar/AdGuard experiments and this sanitized public repository.

## Corrections to earlier internal notes

The internal reports were written live over two days and contain superseded conclusions. The public
documentation fixes them explicitly:

| Earlier statement | Corrected fact |
|---|---|
| “WebKit 2.16” | WebKitGTK **1.1.22**; `libwebkit-1.0.so.2.16.0` is the library package version. |
| “base 0x401f6000 / 0x4048d000 for the live shell” | The live update app is the **A** build; its libc is **0x408fe000**. `0x4048d000` is the B-build model. |
| “offset 40” | **Offset 36** for the A build; 40 is the B build. |
| “the PCAP gave the base addresses” | The PCAP gave the update/CDN/SCA7 flow; the bases came from `/proc` maps via the player XSS. |
| “DNS rewrite of `acdnus` to a private IP works” | It does **not**: the update app rejects private server IPs. Use normal DNS + transparent port-80 redirect. |
| “The raw PCAP can be published” | It contains cleartext authentication material and device/LAN metadata; it is excluded. |
| “A new app can be added by dropping files in `fl_contentslist.xml`” | The app manager validates registration/NCG manifest/app_id; a new 990002 app did not execute. Use a registered app slot (3392/1077) or the ROP. |
| “The launch bar is never usable for modified apps” | It was blocked by **stale DNAT rules** from the fake-CDN test: all TCP:80 from the player went to a dead lab port, so the dock's connectivity check failed. After deleting the rules, the dock launched app 1077. My Apps still works and skips that check. |
| “Vudu USB hook `/mnt/sda1/vudu/vudu.txt`” | Refuted for this firmware; the string/path does not exist. |

## Repository layout (detailed)

```
README.md
LICENSE
SECURITY.md
docs/
  01-device-and-firmware.md
  02-attack-surface.md
  03-webkit-pcap-base-addresses.md
  04-update-parser-rop.md
  05-fake-cdn-dns.md
  06-shell-and-persistence.md
  07-timeline.md
  08-troubleshooting.md
  09-legal-and-safety.md
  10-screenshot-via-devmem.md
  11-remote-control-roap.md
analysis/
  pcap-boot-2026-12-05.md
  gadgets-and-bases.md
  sources.md
poc/
  README.md
  requirements.txt
  rop_a_telnetd.py
  rop_a_poweroff.py
  flow_unicorn_test.py
  netupt_unicorn.py
  netupt_unicorn_b.py
  fake_cdn_trigger.py
  rop_stack_payload.py
  rop_stack_response.xml
  browser_filetest.html
  browser_player.html
  browser_player_direct.html
  browser_usb_redirect.html
  webkit_nan_probe.c
  app/
    start.sh.example
    fl_contentslist.example.xml
skills/
  lg78-screenshot/
    SKILL.md
    scripts/lg78-screenshot.py
  lg78-remote-control/
    SKILL.md
    scripts/lg78-rc.py
```

## Credits and references

- The LG BH9520TW GPL/update packages and the public LG support pages.
- Dropbear (MIT-style) for the optional SSH persistence; the repository does not ship the binary.
- JPEXS Free Flash Decompiler (ffdec) for the optional `exec_plex.swf` patch.
- Unicorn Engine and pyelftools for offline ROP validation.
- CVE-2010-1807 / EDB-15423 and the WebKit r64706 patch for the WebKit background.
- The public NetCast/UPnP and DLNA documentation.

## License

MIT — see `LICENSE`. The license covers the original research notes and code in this repository. LG
firmware, extracted binaries and third-party components remain under their own licenses and are not
included.
