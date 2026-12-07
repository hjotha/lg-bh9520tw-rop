# 02 — Attack surface and dead ends

The two-day investigation tried many paths before the update parser produced a shell. This page is the
map of what was checked, what was proven and what was rejected, so other researchers do not repeat the
same dead ends.

## Chosen path: HTTP firmware update (BE response)

Entry point: the player checks `http://acdnus.lge.com/servlet/CdnCheckBEInfoCmd.cbec` (BE) and
`CdnCheckFEInfoCmd.cfec` (FE) on boot/update. The request/response are base64 XML over plain HTTP.
The BE response parser `netupt_op_parse_response_be_data` (A build) copies `IMAGE_SIZE` into a 40-byte
stack buffer with `c_strncpy(dst, src, strlen(src))` (no destination clamp), reaching the saved LR at
**offset 36** in the A build. `UPDATE_CNT > 0` is required to reach the fields.

This is the path documented in `docs/04-update-parser-rop.md` and `docs/05-fake-cdn-dns.md`. It gave
the root shell without flashing.

## Dead ends and why

### SMB/CIFS

The firmware contains SMB/CIFS binaries and a CIFS login screen, but the BH9520TW UI is DLNA-only: it
asks for Nero MediaHome and never lists SMB shares. A live capture filtered by the player MAC showed
**zero** SMB/NetBIOS traffic. Command-injection candidates in `mount.cifs` / `net rpc` were not
reachable from the UI. The test Samba changes were reverted.

### Vudu USB (`/mnt/sda1/vudu/vudu.txt`)

Refuted for this firmware: the string, the path and the USB call do not exist. The only `vudu.sh` is a
local `/usr/local/bin/vudu.sh`. The Vudu app is region-filtered (`NPC_bCPExistInCountry`). Do not retry
this path.

### Netflix USB script

Real code, but gated. The A-build stub `_netflix_qt_process_` at `0x8e7c28` executes
`/bin/sh /mnt/sda1/netflix_qt/netflix_qt.sh` only if the BSS byte at **`0x1576654`** selects USB
(default is BIN). The setter `_nfq_stub_cli_usb` at `0x8e7084` is reachable through an IPC command
(“Set netflix_qt.sh Path: 1.USB 0.Bin”) and does **not** persist to NVM. No accessible menu was found
to provide the `1`. The USB in the tested unit is mounted at `/mnt/sda`, not `/mnt/sda1`; a runtime
symlink is needed. This path remains a possible temporary shell if the IPC can be driven, but it was
not the path used.

### App Store / SCA7 / Premium / Vudu

A fake `sca7.lgtvsdp.com` served `authentication.xml`, `home.xml`, `packageList.xml` and
`serviceList.xml`. The SCA7 authentication was cleartext HTTP (the PCAP contains `deviceSecret` and
`sessionID`; they are not published). After a factory reset the client looped on authentication. The
Vudu content provider was filtered locally by region; the country menu offered Latin American
countries, not USA. No App Store login shell was obtained.

### DLNA/UPnP (TCP/2870)

A real MediaRenderer. A static candidate heap overflow exists in the GENA `CALLBACK` URL parser
(`gena_server_process` → `url_list_alloc`: counts hosts `M`, stores all `<>` entries `N`; if `N > M`,
pointer/struct writes go past the two mallocs). It is a heap corruption/DoS candidate; RCE was not
demonstrated. SSRF via `CALLBACK` and `SetAVTransportURI` is confirmed. Expat 2.0.1 DoS by deep
nesting was confirmed (100 levels OK; 500+ hangs AVTransport until power cycle). Path traversal was
blocked. No shell sink was found in the SOAP handler. Full details: `dlna-flow-analysis.md` in the
private archive; the public summary is in `docs/02` (this page) and `analysis/sources.md`.

### SSDP / ROAP (CVE-2012-5958)

A static stack-overflow candidate exists in the SSDP header parser (`0x5917dc`, 184-byte frame,
unbounded `strncpy`/NUL). Crafted SSDP NOTIFY/M-SEARCH and ROAP protobuf datagrams were sent; the
device did not crash, but delivery to the vulnerable callsite was **not** proven. The ROAP protobuf
service is a separate path. This remains a research lead, not a working exploit.

### WebKit / browser

- WebKitGTK **1.1.22**, UA `AppleWebKit/531.2+` / `LG Browser/4.1.4`.
- EDB-15423 / CVE-2010-1807 was served to `lb4wk`; it is hardcoded for Android and produced no shell.
- A local JavaScriptCore probe confirmed the non-canonical NaN is preserved, but no DOM/UAF RCE was
  built. The probe is not a shell.
- The useful WebKit result was a **file-read primitive** through the local media player XSS, used to
  read `/proc/<pid>/maps` and obtain the libc bases. See `docs/03`.

### Media parsers

- MP4/CENC `senc` (`MP4Atom_senc::ParseProperties` in `libmss.so`): `entry_count = 0x08000000` makes
  `entry_count*32+8` wrap to 8 bytes and then initializes 134M objects. Reproduced as a crash/DoS in a
  harness and one non-deterministic player reboot. Not a controlled RCE.
- MP3/ID3 (`liblp.so`): long titles/frames/APIC are clamped or truncated; all files played. No crash
  suitable for exploitation.
- FFmpeg 0.5.x exists in the Vudu client, which was not reachable.

### Service menus / special codes

`4562580` shows an NPV/version screen; `5177777` opens hardware diagnostics (Laser Check, PDXY Check,
SA/IOP Reset, Scan Barcode) and is **not** a shell. The `0012364` option-code toggle writes NVRAM and
was not tested. The `1234` SDP upgrade path was not tested (flash risk). The special-code table in
`libapp.so` at `0x2389d8` was mapped; the UI log-dump codes (`0123456/7/8`, `1234560/1/9`) are
low-risk but irrelevant to the shell. Do not use `SA/IOP Reset`.

### `up_ctrl` / `dmp` command injection

`up_ctrl` contains `popen`/`system` sinks and `dmp_sample_api_set_mac` builds
`/sbin/ifconfig eth0 hw ether %s ; /sbin/udhcpc` from the MAC argument. The `dd set_mac` CLI is a debug
path; no remote transport to it was demonstrated. The App Store IPC is local. Not a working remote
shell.

### Other refuted ideas

- `/mnt/addon` paths in the store SWFs are not mounted on this 2011 model.
- A new My Apps app created only with files + `fl_contentslist.xml` is not registered; the app manager
  validates manifest/NCG/app_id. A new 990002 app appeared in the launch bar but did not execute.
- The launch bar path performs a store/network check; on this offline setup it can show
  “authentication error”/“not connected”. My Apps is the reliable path.
- The raw boot PCAP contains secrets; it is not published.

## Constraints that shaped the exploit

- **Expat**: the XML parser rejects NUL and control bytes. Every 4-byte ROP word must be a valid UTF-8
  sequence with no `& < >`. This is why the chain uses an adder in `libxml2` to compute `system`
  (`0x40933214 = 0x20207235 + 0x2072bfdf`) from XML-safe values and why the final payload avoids
  entities (one character-data callback).
- **`UPDATE_CNT`**: `0` exits before `IMAGE_SIZE`; a positive count is required.
- **Private IP rejection**: the update app refuses a private server IP. The fake CDN must be reached
  through a public-looking peer (normal DNS + transparent port-80 redirect), not a DNS rewrite to a
  private address.
- **A vs B build**: the live update app is the A build (21 MB). The B build is recovery; its base and
  offset are different.

## What was actually needed

Only the update path, the A-build base leak and the fake CDN were needed. The app/SSH persistence in
`docs/06` is post-exploitation and optional.
