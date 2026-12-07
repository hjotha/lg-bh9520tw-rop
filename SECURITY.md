# Security policy

This repository is **security research** for an end-of-life LG Blu-ray/home-theater device. It is not a
supported product. The PoCs execute code as root and can freeze/crash the player.

## Testing

- Only test devices you own or are explicitly authorized to test.
- Keep the fake CDN, redirect, telnet and SSH services on a trusted lab LAN; never expose them to the
  Internet.
- Do not publish raw PCAPs, host keys, `authorized_keys`, password hashes, passwords, LAN addresses or
  device identifiers. The repository intentionally uses TEST-NET addresses and placeholders.

## Reporting a vulnerability

If you find a security issue in this repository's original code or documentation, open a **draft
security advisory** on GitHub (Security → Advisories) or contact the maintainer through GitHub. Do not
include third-party firmware, credentials, raw captures or personal data in a public issue.

If you find a vulnerability in a supported LG product, follow LG's security disclosure process rather
than this repository.

## Recovery

The ROP shell is RAM-only and does not write NAND. A power cycle restores the player. If a chain is
wrong, the update UI can freeze; power-cycle and repeat after fixing the base/chain. See
`docs/08-troubleshooting.md`.
