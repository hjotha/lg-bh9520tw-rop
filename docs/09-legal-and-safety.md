# 09 — Legal and safety

## Scope

This repository documents security research performed by the author on an **LG BH9520TW** that the
author owns. It is published for defensive research, preservation of an end-of-life device, and
education about embedded ARM/NetCast firmware.

**Do not use this material on a device you do not own or are not explicitly authorized to test.**
Unauthorized access to computer systems is illegal in most jurisdictions.

## No warranty

The code and documentation are provided “as is”, without warranty of any kind. The exploit executes code
as root and can freeze the UI, crash processes or reboot the player. A wrong chain normally requires a
power cycle; the research avoids NAND/flash writes, but you are responsible for your own device and
lab. The author is not liable for damage, data loss or legal consequences.

## What is not published

- LG firmware images, extracted rootfs, `bdpprog`, libc/libxml2 and other LG binaries.
- The raw boot PCAP. It contains cleartext `deviceSecret`/`sessionID`, cookies and device/LAN metadata.
  Publishing it would expose authentication material and third-party data.
- SSH/Dropbear host keys, `authorized_keys`, root password hashes, passwords, private keys.
- The author's LAN addresses, MAC addresses, serial numbers and host names. The docs use TEST-NET
  (`192.0.2.0/24`) and placeholders.

If you reproduce the research, keep your own captures, keys and credentials private. Do not upload them
to this repository or to public issue trackers.

## Responsible disclosure

The device is end-of-life (2011/2012; last main firmware 2015). The vulnerability is in an update
parser that is only reachable by controlling the update server/DNS/network path. It is not a remote
pre-auth vulnerability on the public Internet. If you find a related issue in a supported product,
follow the vendor's security disclosure process instead of publishing exploit details.

## Third-party components and trademarks

- LG, NetCast, Blu-ray and related marks are trademarks of their respective owners. This project is
  not affiliated with or endorsed by LG Electronics.
- Dropbear, ffdec, Unicorn Engine, pyelftools, Expat, WebKit and other components have their own
  licenses. The repository does not redistribute their binaries; follow their licenses if you build or
  use them.
- The PoC code and original documentation in this repository are MIT-licensed (see `LICENSE`).
  LG firmware and extracted components remain LG copyright and are not covered by that license.

## Operational safety

- Keep the fake CDN, the redirect and the telnet/SSH services on a trusted lab LAN; never expose them
  to the Internet.
- Use key-only SSH authentication or a strong password you set yourself; do not use blank/default
  credentials.
- Do not run `SA/IOP Reset`, the `1234` SDP upgrade, `upg_prog`, `upg_nand_from_usb.sh` or any NAND
  writer. The working exploit does not need them.
- A power cycle restores the RAM-only shell; keep the recovery steps in `docs/08` handy.
- If the player is your only Blu-ray/home-theater device and you are not prepared to power-cycle it,
  do not run the exploit.
