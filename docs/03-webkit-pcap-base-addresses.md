# 03 — WebKit, PCAP and base addresses

This page explains the two sources that are easy to confuse:

1. **The player/browser WebKit XSS** was the file-read primitive used to read `/proc/<pid>/maps` and
   obtain the **libc base addresses**.
2. **The boot PCAP** was the network capture that revealed the **firmware-update/CDN/SCA7 protocol**
   and later the private-IP rejection. It did **not** give the base addresses.

The raw PCAP is not published: it contains cleartext `deviceSecret`/`sessionID`, cookies and device/LAN
metadata. The addresses below are for the tested **A build of BD9.748.00** and are not universal.

## 1. WebKit/player file-read primitive

### 1.1 Browser and player

- Browser: `lb4wk`, WebKitGTK **1.1.22**; UA `AppleWebKit/531.2+` / `LG Browser/4.1.4`.
- The shared library is `libwebkit-1.0.so.2.16.0`; that `2.16.0` is the library package version, not
  “WebKit 2.16”.
- The local media player is a WebKit page loaded from:
  `file:///usr/share/browser/pages/player/index.html?lg_media_url=<base64>`.
  The plugin (`libMediaPlugin.so`) builds that URL from `PLUGIN_PLAYER_URL` (default
  `file:///mnt/browser/pages/player/index.html`).
- `players.js` decodes `lg_media_url`; for `AVTYPE=AUDIO` it injects `AVBIMG` into `bimg.innerHTML`
  **without escaping**. Payload shape:

  ```text
  AVBIMG="><img src=x onerror="JS">
  ```

  The JavaScript runs in the **`file://` origin** of the player.

### 1.2 What failed and what worked

- An XHR from an `http://` page to `file:///proc/self/maps` was blocked by WebKit:
  `NETWORK_ERR: XMLHttpRequest Exception 101`.
- The `<object type="application/x-netcast-av">` path played the MP3 inline but did not navigate to the
  `player/index.html` page, so `AVBIMG` did not execute there.
- **Direct navigation** to the local player URL with the crafted base64 did work;
  `browser_player_direct.html` uses `window.location` plus a clickable link. The XSS then ran in the
  `file://` origin and read `/proc/self/maps`, exfiltrating via 1×1 image requests (`/leak?t=...`).
- The player process (or the browser's DAC override) could read `/proc/<pid>/maps` of other processes.
  A scan of `/proc/1..1499` read `comm`, `cmdline` and `maps`. This is a read-only capability, not a
  shell: no write, no `/proc/self/mem` seek, no native execution.

### 1.3 The maps that mattered

Observed on the tested unit (A build BD9.748.00):

| Process | PID | libc base |
|---|---:|---:|
| `bdpprog` A (live UI/update app, 21 MB) | 521 | **`0x408fe000`** |
| browser `lb4wk` | 1015/13xx | **`0x42b9f000`** |
| B build (recovery; model, not the live shell) | — | `0x4048d000` |

A-build libs seen in the maps (bottom-up after `ld-2.12.2.so` at `0x40000000`):

```text
libpthread 0x40026000   libmtp 0x40055000   libusb 0x40095000
libusb-1.0 0x400a0000   libstdc++ 0x400b2000 libdl 0x401d6000
libz 0x401f0000         libcurl 0x4020a000   libcares 0x4024b000
libcrypto 0x40288000    libssl 0x403df000    libxml2 0x4045d000
libc 0x408fe000         anon RWX 0x40a2a000–0x40a2d000 (scratch)
```

- `bdpprog` is `ET_EXEC` at `0x8000`, .text ~20 MB, .bss at `0x2af960` (B) / corresponding A layout.
- The A build loads many extra libraries (libappmanager, libxml2, libplayready, libmss, libbdplus,
  libaacs, etc.), which is why its libc is higher than the B model.
- The browser libs are contiguous from `0x40026000`; the browser libc is `0x42b9f000`.
- The observed layout was bottom-up and consistent across checks. Whether ASLR is fully enabled on
  another boot/unit must be verified; do not hardcode the base without reading the maps.

The base leak is the critical prerequisite for the ROP. The update app has no PIE; the libc address is
what matters.

### 1.4 CVE-2010-1807 / EDB-15423 (background, not the shell)

- WebKitGTK 1.1.22 is older than 1.2.6, the range listed by CVE-2010-1807.
- The public EDB-15423 exploit is hardcoded for Android 2.0/2.1 (heap address `0x00572c60`, reverse
  shell to `10.0.2.2:2222`, `/system/bin/sh`). It was served to `lb4wk`; no shell/reverse shell.
- A local `webkit_nan_probe.c` called the firmware's JavaScriptCore through its C API (compiled for
  ARMv6KZ, run under `qemu-arm` with the firmware glibc). It confirmed the parser preserves the
  non-canonical NaN:

  ```text
  canonical bits        = 0x7ff8000000000000  string=NaN
  EDB positive bits     = 0x7ffffffe00572c60  string=NaN
  EDB negative bits     = 0xfffffffe00572c60  string=NaN
  ```

- This means the CVE path is not closed by the parser; it does **not** prove a DOM/UAF exploitation or
  code execution. The player XSS file read is a separate, much simpler primitive.
- The probe is in `poc/webkit_nan_probe.c`; no heap spray/shellcode is included.

## 2. Boot PCAP (redacted analysis)

- Capture: `lg78-boot-20261205-232232.pcap` (private), **66,203 bytes**, 192 packets, 0 dropped,
  activity `23:23:24.115028`–`23:23:32.554914` (8.44 s), filtered by the player MAC on the bridge.
- SHA-256 of the raw PCAP:
  `cf6680f7de7295b72a5adefd2b70114c5a7bfffe71ba671e76154530d768197d`.
- The raw capture is **not** published. The values below are redacted/structural.

Sequence:

1. **DHCP/LAN**: the player obtains `<BLURAY_IP>`, gateway/DNS/NTP at `<ROUTER_IP>`.
2. **SSDP/UPnP**: three `M-SEARCH *` for `ssdp:all` on UDP/1900; the player advertises
   `MediaRenderer`, `AVTransport`, `RenderingControl`, `ConnectionManager`; `LOCATION:
   http://<BLURAY_IP>:2870/dmr.xml`; banner `LGE_DLNA_SDK/1.5.0`. Textual SSDP, not protobuf.
3. **Router discovery**: three TCP connections to `<ROUTER_IP>:35373`, `GET /rootDesc.xml`; no SOAP
   `AddPortMapping` was observed.
4. **NetCast/SCA7**: `sca7.lgtvsdp.com` resolved to a public address; `GET
   /rest/sdp/v2.0/c1.1/authentication.xml` over HTTP/80. The response contained **`deviceSecret` and
   `sessionID` in cleartext**; the next `home.xml?content_store_version=...` sent the device id,
   cookie and session auth over HTTP. **Those values are intentionally omitted and the raw PCAP is
   private.**
5. **NetCast services**: `home.xml` marked `appStore`, `recommendation`, `search`, `browser`,
   `mediaLink` as `off`.
6. **Firmware/CDN check**: `acdnus.lge.com` resolved to public addresses; POSTs of base64 XML to
   `CdnCheckBEInfoCmd.cbec` (main `BD9.748.00.00.C`, kernel `2.6.35`) and
   `CdnCheckFEInfoCmd.cfec` (loader `H12IM2S0390`). Both returned HTTP 200, `RESULT_CD=900`,
   “Current version is the latest”, `UPDATE_CNT=0`.
7. **Other**: a LAN host (`<OTHER_HOST>`) answered the MediaRenderer discovery; a TCP connection from
   it to `<BLURAY_IP>:443` got RST. The PCAP does not explain that attempt.

What the PCAP established:

- the exact update endpoints, XML/base64 format, `UPDATE_CNT` gate and CDN behavior;
- the SCA7 cleartext authentication weakness (not used for the shell);
- that the boot check is a **check**, not an update offer (`UPDATE_CNT=0`);
- that the device resolves `acdnus` to public addresses and connects to it;
- the later private-IP experiment: with an AdGuard rewrite to a private lab address, the player
  resolved the name but **never opened TCP** to the private address; it displayed “Retry after checking
  the network connection”. The connectivity test (`a_net_connection_test` at `0x963fc4`) checks
  `www.lge.com` and `www.whitehouse.gov` via `connect()` on port 80; the block was the update app's
  **private server IP rejection**, not the connectivity test.

What the PCAP did **not** establish:

- the libc base addresses. Those came from `/proc/<pid>/maps` via the WebKit/player XSS
  (`docs/03` above), not from the capture.
- an update offer or any RCE. The captured check was `UPDATE_CNT=0`; no download/write occurred.
- the `165.244.60.74:6130` App Store/addon endpoint; no traffic to it appeared in the 8.44 s window
  (the capture ended early; this does not prove it never happens later).

## 3. Base-address derivation procedure for another unit

1. Use the **exact firmware**. The A build must be the ~21 MB `bdpprog`; the B build is not the live
   update app.
2. Get the A-process `maps`:
   - if you have root: `cat /proc/<pid>/maps` (the update/UI process);
   - if not: the player XSS (or an equivalent WebKit `file://` file-read primitive) to read
     `/proc/<pid>/maps`; the tested player XSS is in `poc/browser_player_direct.html` and the prose
     above. Replace the TEST-NET address with your lab host.
3. Find the `libc-2.12.2.so` mapping. The base is the first mapping address of that file (e.g.
   `0x408fe000` on the tested A build). Confirm `libxml2` (`0x4045d000` tested) and the scratch page
   (`0x40a2c230`/`0x40a2c450` tested).
4. Check the parser geometry on the exact binary: the `IMAGE_SIZE` copy to `r7+0x10`, the saved PC at
   `r7+0x34`, the epilogue `0x86c78e`. If any differs, the chain will not work.
5. Rebuild the ROP with the actual base. The final A chain is in `poc/rop_a_telnetd.py`; validate it in
   Unicorn with `poc/flow_unicorn_test.py` using the extracted binaries.
6. Only then set up the fake CDN/redirect and trigger the update.

If the maps are not readable and the firmware is the same, the tested unit's addresses may work only if
the boot layout is identical. Do not assume; verify with a non-destructive read (the shell/player leak)
or an offline Unicorn model. A wrong base crashes the update app; it does not brick the player, but it
can freeze the UI until a power cycle.

## 4. Corrections

- The raw PCAP gave the **network/update protocol**, not the base addresses.
- The base addresses came from `/proc` maps via the **player XSS**, not from EDB-15423 and not from the
  PCAP.
- WebKitGTK is **1.1.22**; `libwebkit-1.0.so.2.16.0` is the library version.
- The old `0x401f6000` and `0x4048d000` chains do not apply to the live A build. The A libc is
  `0x408fe000`; the B model `0x4048d000` is history.
- The update app **rejects private server IPs**; a DNS rewrite to a private address is not a valid
  fake CDN setup. See `docs/05`.
