# NOTICE

This repository contains original security research, documentation and proof-of-concept code by
`hjotha` and contributors. It is not affiliated with LG Electronics.

## Not included

- LG firmware images, SquashFS rootfs, `bdpprog`, libc/libxml2 binaries or any LG proprietary code.
  Obtain firmware from LG and keep it in your own lab; do not redistribute it from this repository.
- The raw boot PCAP (`lg78-boot-*.pcap`). It contains cleartext NetCast SCA7 `deviceSecret`/`sessionID`,
  cookies and device/LAN metadata. The public analysis is redacted and the raw capture stays private.
- SSH/Dropbear host keys, `authorized_keys`, password hashes, passwords or private keys.
- The author's LAN addresses, MAC addresses, serial numbers or host names. The docs use TEST-NET
  addresses (`192.0.2.0/24`) and `<PLACEHOLDERS>`.

## Third-party components

- LG, NetCast and Blu-ray are trademarks of their respective owners. This project is not affiliated
  with or endorsed by LG Electronics.
- Dropbear is distributed under its own MIT-style license. The repository does not ship the binary.
- JPEXS Free Flash Decompiler (ffdec) is used only as a tool for the optional app/SWF experiments.
- Unicorn Engine, pyelftools, Expat, WebKit and other components retain their own licenses.
- The PoCs are for research on owned devices; see `docs/09-legal-and-safety.md`.

## License

The original code and documentation in this repository are MIT-licensed. See `LICENSE`.
