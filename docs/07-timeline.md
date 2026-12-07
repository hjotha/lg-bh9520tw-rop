# Timeline — LG BH9520TW root-shell research

Times are from the live logs of the investigation (Europe/Paris, December 2026). The player clock is
not reliable; the dates and the ordering are. The work took roughly two days of live/offline analysis
(2026-12-04 to 2026-12-07), including unsuccessful paths. This timeline is corrected: some early
conclusions were superseded later (see the corrections table in the README).

## 2026-12-04 — firmware and first recon

| Time | Milestone |
|---|---|
| afternoon | Official LG MAIN package obtained; `LG_HB_7000M60.ROM` (167,541,952 bytes) extracted. |
| | SquashFS A (139.48 MiB) and B (16.44 MiB) extracted; BusyBox 1.17.2, glibc 2.12.2, Qt 4.7.0 and WebKitGTK 1.1.22 identified. |
| | `/bin/sh` executed under QEMU ARM; ELF32 little-endian, EABI5, ARMv6KZ; offline shell output validated. |
| | First LAN scan: TCP/2870 (DLNA MediaRenderer), UDP/1900 SSDP; 21/22/23/2323 closed. |
| | `dmr.xml`, `GetProtocolInfo`, `GetTransportInfo` collected; DLNA renderer functional. |

## 2026-12-05 — boot capture, protocol and WebKit background

| Time | Milestone |
|---|---|
| 15:07 UTC | DLNA `dmr.xml` HTTP 200; model family LG-HTS, MediaRenderer 1.50, LGE_DLNA_SDK/1.5.0. |
| | GnuTLS 2.10.5 from the firmware tested against a local TLS 1.2 + SNI server; AES128-SHA256. |
| | WebKit version validated as **WebKitGTK 1.1.22** (not “2.16”; `libwebkit-1.0.so.2.16.0` is the library name). |
| 23:23:24–23:23:32 | Boot PCAP captured (192 packets, 8.44 s, filtered by the player MAC on the bridge). |
| | PCAP sequence: DHCP; SSDP M-SEARCH/NOTIFY; three `GET /rootDesc.xml` to the router IGD; `sca7.lgtvsdp.com` authentication over HTTP (cleartext `deviceSecret`/`sessionID`, deliberately omitted); `acdnus.lge.com` BE/FE checks with `UPDATE_CNT=0`, “Current version is the latest”. |
| | SSDP/ROAP (protobuf) probes; NF/SMB/Vudu/USB paths explored; no shell. |
| | MP4/CENC `senc` and ID3 probes: DoS/non-deterministic or clamped, not RCE. |
| | Early base-address hypotheses refuted: `0x401f6000` was not the libc base; `0x4048d000` was a B-build model. |

## 2026-12-06 — from update parser to root shell

| Time | Milestone |
|---|---|
| 02:21–02:39 | EDB-15423 / CVE-2010-1807 pages served to `lb4wk`; no shell; later NaN probe confirmed the parser preserves the non-canonical NaN but did not produce RCE. |
| 03:26–03:36 | SCA7 / App Store / Premium tests; Vudu filtered by region; no usable app-store shell. |
| 14:04 | First malicious BE response; UI stuck in “checking for new update”; no download POST. |
| 14:12 | “Download is in progress”; port 23 still closed. |
| 14:22 | Strategy change: exploit the `IMAGE_SIZE` stack copy on the BE parser. |
| 14:27 | BE fetch of a 1208-byte response; no port. |
| 14:30 | Dual oracle (`telnetd` + `reboot -f`) payload, 1324 bytes; no port/reboot. |
| 14:34 | A `safe` server instance (`UPDATE_CNT=0`) answered the check; restarted in `rop_stack`. |
| 14:36 | 1324-byte response fetched; no port and no reboot → chain did not reach `telnetd`/`reboot`. |
| 14:40 | Alignment fix: use the existing `-c` string in libc, avoid unaligned store; 1191-byte response; still based on the wrong base. |
| 14:50 | ELF analysis: B `bdpprog` is `ET_EXEC` at `0x8000`; the libc is the last `DT_NEEDED`; `0x401f6000` refuted; B model `0x4048d000`. |
| 14:56 | `browser_filetest.html`: `file://` XHR from an `http://` page blocked with `NETWORK_ERR 101`. |
| 15:05 | Player XSS found: `libMediaPlugin.so` builds a local player URL; `players.js` injects `AVBIMG` into `bimg.innerHTML` unescaped. |
| 15:15–15:17 | `<object type="application/x-netcast-av">` played the MP3 but did not open the player page; no leak. |
| 15:19 | Direct player navigation worked; the XSS read `/proc/self/maps` and exfiltrated via 1×1 image requests. |
| 15:20 | Browser libc base observed: `0x42b9f000`. |
| 15:35 | B-build libc model `0x4048d000`; B `popen` chain validated in Unicorn; 756-byte XML/1008 base64. |
| 15:37 | Port-2323 monitor started; B payload ready. |
| 15:40–15:51 | Four BE fetches of the 756-byte B payload; no port; UI blank → wrong build/base or chain did not survive. |
| 15:52 | `/proc` scan via the player XSS: PID 521 (`bdpprog` A) maps obtained. |
| 15:53 | A-build libc base observed: **`0x408fe000`**. |
| 16:00 | Consolidated internal report (still “no shell”). |
| 16:40 | A build confirmed as the live update app (21 MB copied from `/mnt/rootfs_normal`); parser A offset **36**; epilogue **`0x86c78e`**; A gadgets found. |
| 17:30 | A chains validated in Unicorn: poweroff oracle (136 B) and `telnetd` chain (392 B); XML `&lt;` workaround. |
| 18:35 | Final 416-byte / 95-word XML-safe chain; Expat delivers one callback; `flow_unicorn_test.py` reaches `system()` and the poweroff `svc` with real `strncpy`/epilogue. |
| 18:40 | Persistent lab setup: fake CDN service, redirect service, DNS entries, router DNAT fallback; TV untouched. |
| 20:01:40 / 20:02:41 | Player sends the BE POSTs to the fake CDN. |
| **20:03** | **TCP/2323 opens; root shell (`Uid: 0 0 0 0`), telnetd PID 852, bdpprog 521 blocked in `system()`; no NAND writes.** |
| 20:05 | Root cause of the earlier “Retry after checking the network connection”: the update app rejects private server IPs. The DNS rewrite to a private address was removed; normal public DNS + transparent port-80 redirect was used. |
| 21:10–22:00 | Persistence/app experiments: My Apps `app_type=4` (`executeAddonApp` → `addon_mgr` as root), 3392/Banker, 1077/Constellation Story, 990002/SSH, Dropbear, daemonized `start.sh`, self-closing SWF; the 990002 new app was rejected by the app manager; the launch bar path showed store/network/auth errors (root cause found on 07/12: stale fake-CDN DNAT); My Apps remained the working path. |

## 2026-12-07 — final experiments and publication

| Time | Milestone |
|---|---|
| morning | **Screenshot mechanism** discovered: `/dev/fb0` is idle, the UI lives in BGRA/NV12 planes in `drv_mem`; `dd if=/dev/mem` + a 1280x720 decoder captures the menu and the screensaver. |
| late morning | **RC/ROAP protocol** recovered from `bdpprog` (embedded `roap.proto`): UDP 9741 auth with the factory default, key injection over `COMMAND`; HOME and DOWN verified end-to-end with screenshots. |
| ~11:40 | Root cause of the earlier launch-bar “not connected” popup: **stale fake-CDN DNAT rules** hijacked all TCP:80 from the player. Rules removed; the dock then launched app 1077 with `HOME → DOWN → RIGHT ×2 → ENTER`. My Apps remains the no-check alternative. |
| afternoon | Internal two-day documentation reviewed, corrected and sanitized; screenshot and remote-control skills written. |
| | Public repository created with the corrected docs, redacted PCAP analysis, base/gadget tables, PoCs and skills. No firmware, raw PCAP, keys or passwords. |

## What the timeline teaches

- The first two days were mostly **wrong-target elimination**: SMB, Vudu, App Store, DLNA, WebKit RCE,
  service menus, Netflix USB, `senc`, ID3 and the B build.
- The decisive observations were: (1) the live update app is the **A** build; (2) the libc base can be
  read from `/proc` through the player XSS; (3) the update app rejects private server IPs, so the fake
  CDN must keep a public-looking peer; (4) the stack copy is reachable only with `UPDATE_CNT > 0`;
  (5) XML/Expat forces XML-safe addresses and the adder trick.
- The successful shell is **RAM-only**. It survives until reboot; the player remains unflashed and the
  Blu-ray function is untouched.
