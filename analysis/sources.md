# Sources and references

## Device and firmware

- LG BH9520TW support / firmware pages (MAIN BD9.748.00, SERVO H12IM2S0390). Obtain firmware from LG;
  do not redistribute it from this repository.
- LG Open Source portal (GPL requests): <https://opensource.lge.com/>
- Owner's manual (BH9520TW): <https://gscs-b2c.lge.com/open/downloadFile?fileId=KROWM000364023.pdf>
- LG firmware-update instruction:
  <https://gscs-b2c.lge.com/downloadFile?fileId=KRSWD000013637-b1-a1.pdf>
- `unixtract` (MTK BDP/SquashFS extractor):
  <https://github.com/theubusu/unixtract> — CI commit
  `10cf57d8106303fc510eb49bbbb45633f97c6671`; the CI ZIP hash and the ROM hash are in
  `docs/01-device-and-firmware.md`.

## WebKit / browser

- WebKitGTK 1.1.22 (the browser in this firmware).
- CVE-2010-1807: <https://www.cve.org/CVERecord?id=CVE-2010-1807>
- WebKit r64706 (the `NAN(payload)` parsing change):
  <https://trac.webkit.org/changeset/64706>
- EDB-15423 (Android reference exploit, not a drop-in for this LG):
  <https://www.exploit-db.com/exploits/15423>
- Related WebKit CVE-2010-1806 / ZDI-10-170:
  <https://www.cve.org/CVERecord?id=CVE-2010-1806> ·
  <https://www.zerodayinitiative.com/advisories/ZDI-10-170/>

## Tooling

- Unicorn Engine (CPU emulation for the ROP/flow validation): <https://www.unicorn-engine.org/>
- pyelftools (ELF loading): <https://github.com/eliben/pyelftools>
- JPEXS Free Flash Decompiler (ffdec) for the optional `exec_plex.swf` patch:
  <https://github.com/jindrapetrik/jpexs-decompiler>
- Dropbear SSH (optional post-exploitation; not shipped):
  <https://matt.ucc.asn.au/dropbear/dropbear.html>
- A static Dropbear ARM build was used in the lab (bitfab `dropbearmulti`, 2020.81); build or obtain
  your own and verify it on the target.

## Protocols and background

- UPnP/DLNA MediaRenderer 1.50 (the player advertises `LGE_DLNA_SDK/1.5.0`).
- NetCast SCA7 / App Store (`sca7.lgtvsdp.com`) and the LG CDN (`acdnus.lge.com`); the PCAP analysis is
  in `analysis/pcap-boot-2026-12-05.md`.
- The update XML fields: `REQ_ID`, `RESULT_CD`, `MSG`, `IMAGE_URL`, `UPDATE_CNT`, `IMAGE_SIZE`,
  `IMAGE_DIR`, `IMAGE_NAME`, `IMAGE_REV`, `IMAGE_VER`, `CDN_URL`.

## Hashes used in the investigation

```text
MAIN ZIP       fa55883184ce90f4c8d2f64ff938d1758013dd1057ffafc74a9dfc7a6d5ac2ff
MAIN ROM       a1cd03c2fbede4c66b66823845358b53f5a2bdd9c2e280637a72f8abc0a30d3f
SERVO ZIP      e046738680014f9003bb6785a162a7ae9212f1ea29e664c9d4760326ef7dda7a
BusyBox sh     d84cd07f50c84a3538fff1aeb3f64aa355b8cfaf015de230e2756a9968c42e24
Boot PCAP      cf6680f7de7295b72a5adefd2b70114c5a7bfffe71ba671e76154530d768197d
```

The raw PCAP hash is included for integrity only; the file is private because it contains cleartext
authentication material. LG firmware hashes are included for identification; the binaries are not in
this repository.

## Not published

The internal two-day reports and raw artifacts (firmware, extracted rootfs, `bdpprog`, libc, PCAP,
host keys, `authorized_keys`, passwords, LAN addresses) are not in this repository. The public docs are
the corrected/sanitized version of those notes.
