# 05 — Fake CDN, DNS and the public-peer redirect

The update app is picky about the **server IP**. This page documents the network setup that actually
worked after the failed attempts, including the private-IP rejection that cost the most time.

## 1. The update check

The player resolves `acdnus.lge.com` and connects to TCP/80. It sends a base64 XML POST to
`CdnCheckBEInfoCmd.cbec` (main) and `CdnCheckFEInfoCmd.cfec` (loader). The normal reply in the boot PCAP
was `RESULT_CD=900`, `UPDATE_CNT=0`, “Current version is the latest”.

The exploit needs a reply with `RESULT_CD=900`, `UPDATE_CNT=1` and the malicious `IMAGE_SIZE`. The
`IMAGE_URL`/`CDN_URL` fields are not needed for the ROP (the shell executes during the parser return,
before the download UI); they are set to harmless TEST-NET URLs in the public sample.

## 2. The private-IP failure

The first setup used an AdGuard/dnsmasq rewrite:

```text
acdnus.lge.com -> <PRIVATE_IP>   <-- WRONG for this app
```

The player resolved the name correctly, but it **never opened TCP to the private address**. It
displayed “Retry after checking the network connection”. A later capture showed DNS answers pointing to
the private lab address and **no SYN** to it; the only SYNs were to public `www.lge.com` /
`uy.lgtvsdp.com`. The connectivity test `a_net_connection_test` (`0x963fc4`) tests `www.lge.com` and
`www.whitehouse.gov` via `connect()` on port 80 and was passing. The block was the update app's
**private server IP validation**, not the connectivity test.

The fix was to keep the DNS answer **public** and intercept the TCP connection at the network layer:

- the TV resolves `acdnus.lge.com` to its normal public IP;
- a transparent redirect on the lab host (and a router DNAT fallback) sends the TV's port-80 connection
  to the fake CDN on the lab host while the TV still sees a public peer address;
- the fake CDN receives the POST and replies with the malicious XML.

This is why a DNS rewrite to a private IP does **not** work and why the AdGuard `www.lge.com` test did
not fix the launcher: the relevant check is the update app's private server validation.

## 3. Working network topology

```
Player <BLURAY_IP> ── DNS ──> <ROUTER_IP>  (normal public answer for acdnus.lge.com)
        │
        └── TCP :80 ──> transparent redirect ──> <LAB_HOST>:18081 (fake CDN)
                        (iptables REDIRECT on the lab host; optional router DNAT fallback)
```

The player's socket still has a public destination address; the redirect happens in the lab. The fake
CDN sees the connection from the TV (or from the router, depending on the fallback) and serves the XML.

### Lab host redirect (Linux)

```bash
# on <LAB_HOST>, for the player IP only
sudo iptables -t nat -A PREROUTING -s <BLURAY_IP> -p tcp --dport 80 \
  -j REDIRECT --to-ports 18081

# verify the rule is present only once
sudo iptables -t nat -L PREROUTING -n -v
```

The fake CDN must listen on `0.0.0.0:18081`. If the player and the fake CDN are on different L2
segments, add the router DNAT + MASQUERADE fallback for `<BLURAY_IP>:80 -> <LAB_HOST>:18081`; the
redirect makes the source address the router, which the fake CDN logs. The public peer on the TV's
socket is still public.

### Router fallback (optional)

On the router, add an idempotent DNAT + MASQUERADE in the firewall-start script, limited to the player
IP and port 80, forwarding to `<LAB_HOST>:18081`. This is only a fallback for when the L2 redirect is
not possible. Do not rewrite `acdnus.lge.com` to a private IP.

### DNS

Keep the normal resolver answer for `acdnus.lge.com` (public). Do **not** add an AdGuard/dnsmasq
`address=/acdnus.lge.com/<private-ip>` rule. If you previously added one, remove all copies:

- AdGuard `filters.rewrites` entry (or the filter rule `|acdnus.lge.com^$dnsrewrite=...`);
- dnsmasq `address=/acdnus...` lines;
- `hosts.add` entries;
- the router/dnsmasq cache; power-cycle the player to clear its DNS cache.

The public repo contains no real DNS/router config; use the placeholders.

## 4. Fake CDN

`poc/fake_cdn_trigger.py` is a small threaded HTTP server. It is intentionally minimal; the only mode
needed for the shell is `rop_stack`:

- reads `poc/rop_stack_response.xml` on each request; generate it with `poc/rop_a_telnetd.py --write`;
- returns it for the BE endpoint (and for the POST path used by the player);
- returns minimal `200`/`404` for other paths;
- logs the request and the source;
- does not need the 167 MB firmware ROM for the ROP.

Public sample:

```bash
cd poc
FAKE_MODE=rop_stack FAKE_CDN_PORT=18081 python3 fake_cdn_trigger.py
```

Environment variables (see `poc/README.md`): `FAKE_CDN_PORT` and `FAKE_MODE`; the server reads `rop_stack_response.xml` next to it. The XML uses TEST-NET URLs; replace them with your lab values.
The server binds `0.0.0.0`.

The XML must be valid; `poc/rop_a_telnetd.py --write` regenerates it. The relevant fields:

```xml
<RESPONSE>
  <REQ_ID>...</REQ_ID>
  <RESULT_CD>900</RESULT_CD>
  <MSG>u</MSG>
  <IMAGE_URL>http://192.0.2.10:18081/fw.ROM</IMAGE_URL>
  <UPDATE_CNT>1</UPDATE_CNT>
  <IMAGE_SIZE>...416-byte payload...</IMAGE_SIZE>
  <IMAGE_DIR>x</IMAGE_DIR>
  <IMAGE_NAME>x</IMAGE_NAME>
  <IMAGE_REV>1</IMAGE_REV>
  <IMAGE_VER>1</IMAGE_VER>
  <CDN_URL>http://192.0.2.10:18081/</CDN_URL>
</RESPONSE>
```

The player base64-encodes/decodes the body; the PoC handles that. `UPDATE_CNT=1` is what reaches the
`IMAGE_SIZE` copy. The normal boot check uses `UPDATE_CNT=0` and never exercises the bug.

## 5. Triggering

1. Start the fake CDN and the redirect.
2. Confirm the fake CDN is reachable from the lab and the redirect rule matches the player IP.
3. Power-cycle the player (clears the DNS cache and triggers the boot update check). If the boot check
   does not fire, open **Settings → Support → Software Update → Check for update**.
4. The player sends the BE POST. The fake CDN logs it and returns the XML.
5. The update UI freezes (the process is blocked in `system()`); `telnet <BLURAY_IP> 2323` (or `nc`)
   returns a root shell.
6. Power-cycle to restore. The player is not flashed; the ROP is RAM-only.

## 6. Recovery / rollback

- Stop the fake CDN and remove the redirect/DNAT rules.
- Remove any AdGuard/dnsmasq/hosts rewrite for `acdnus.lge.com`; restore the normal public DNS.
- Power-cycle the player. It boots normally; the Blu-ray/UI is unaffected.
- The exploit left no NAND writes. The only changes are on your lab host/router and (optionally) the
  TV's data partitions for the post-exploitation app/SSH, which are documented separately.

## 7. Testing the fake CDN without the player

A direct POST to `http://<LAB_HOST>:18081/servlet/CdnCheckBEInfoCmd.cbec` with a base64 body should
return the XML with `IMAGE_SIZE` 416 bytes. The `rop_a_telnetd.py --write` output and the
`flow_unicorn_test.py` validate the XML/Expat/payload independently. The poweroff oracle
(`rop_a_poweroff.py --write`) is the best end-to-end network/base test: if the TV powers off, the path
is correct and only the shell command failed.

## 8. Common mistakes

| Symptom | Likely cause |
|---|---|
| “Retry after checking the network connection” | `acdnus` resolves to a private IP or the redirect is missing; the update app rejects private peers. |
| DNS resolves but no TCP to the lab | Same; the app validates the server IP before connecting. |
| BE POST arrives but UI does not freeze / no 2323 | Wrong base/offset/build; check A vs B and the `IMAGE_SIZE` callback. |
| TV reboots or powers off instead of shell | You may be serving the poweroff oracle or a broken chain; use the poweroff oracle to isolate the base. |
| 2323 open but no root | The command ran; check `ps`/`/proc/self/status`; the telnetd is root. |
| Port 23 instead of 2323 | The command is for 2323; port 23 is only in old historical chains. |
| Works once, then not after reboot | The ROP is RAM-only; repeat the update check with the fake CDN/redirect. |
