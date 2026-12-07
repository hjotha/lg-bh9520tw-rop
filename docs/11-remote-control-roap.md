# Remote control: ROAP / NETRCU protocol

The BH9520TW runs LG's **NetCast remote-control (NETRCU/ROAP)** service. It is a
separate channel from the firmware-update path and needs no exploit: it is
enabled from a normal boot and answers on the LAN.

Discovered and validated on 2026-12-07. With the screenshot tool
(`docs/10-screenshot-via-devmem.md`) every key injection can be verified
visually, without standing next to the TV.

## Socket map (verified live)

| Socket | Owner | Role |
|---|---|---|
| **TCP 13000** (0.0.0.0) | `bdpprog` | main RC channel — keys/commands |
| **UDP 9741** | `bdpprog` | auth/ROAP (the port in the netrcu config) |
| **UDP 9740** | `netrcu_mgr av.bh.7220` | discovery |

Historical correction: an early probe tested **TCP** 9741 and concluded "ROAP
does not answer". The real ports are **UDP 9741** (auth/ROAP) and **TCP 13000**
(main channel). The channel had always been open.

## Protocol

- One UDP datagram = one `ROAPMessage` (protobuf-lite). No extra framing.
- `bdpprog` binds `0.0.0.0:9741`, `recvfrom` up to 0x400 bytes, parses, and
  dispatches `REQUEST` (auth/demand) or `COMMAND` (keys).
- The LG firmware embeds the serialized `roap.proto` `FileDescriptorProto`, so
  the schema is recoverable from the binary:

```proto
message ROAPMessage {
  required MessageType type = 1;        // REQUEST=1 RESPONSE=2 COMMAND=3 EVENT=4
  optional string session_id = 2;
  optional RequestMessage request_message = 3;
  optional ResponseMessage response_message = 4;
  optional CommandMessage command_message = 5;
  optional EventMessage event_message = 6;
}
message RequestMessage  { required RequestType type = 1;  // AUTHENTICATION=1 DATA=2 DEMAND=3
                          optional Authentication auth_message = 2; ... }
message ResponseMessage { required ResponseType type = 1;
                          optional Authentication auth_message = 2; ... }
message CommandMessage  { required CommandType type = 1;  // KEY=1 TOUCH=2 ACTION=3
                          optional Key key_message = 2; ... }
message Key { required KeyCode code = 1; required Action action = 2;
              enum Action { UNKNOWN=0; UP=1; DOWN=2; } ... }
message Authentication {
  required AuthenticationType type = 1;  // AUTH_REQUST_KEY=1 AUTH_SEND_KEY=2
                                         // AUTH_RESULT=3 AUTH_CANCEL=4
  optional string authKey = 2;
  optional AuthResult authResult = 3;
}
```

`ROAPMessage` has an embedded `RequestMessage`, not a separate `req_message`
field. The PoC (`skills/lg78-remote-control/scripts/lg78-rc.py`) builds exactly
these fields with hand-rolled varint helpers.

## Authentication

1. `REQUEST{AUTHENTICATION{AUTH_REQUST_KEY}}` → `RESPONSE` with
   `authResult=0` (OK). The player does **not** generate a challenge key.
2. `REQUEST{AUTHENTICATION{AUTH_SEND_KEY, authKey}}` → `RESPONSE` with
   `session_id` and `authResult=0`.

The handler compares **6 bytes**. This firmware's factory default is `123456`
(the LG BDav/NetCast default); a custom PIN in the service menu would change
it. With the correct key the device returns its constant model token as the
session id — not a random value — and no pairing popup appears, even while the
screensaver is active.

In the A build (`bdpprog` ~21 MB) the dispatcher is at `0x3b444`; the
`AUTH_SEND_KEY` branch at `0x3b534` loads the expected key through a global
object at `0x146f1a8` and calls the 6-byte compare at `0x32718`.

## Key injection

```
ROAPMessage(type=COMMAND, session_id=<token>,
  command_message{type=KEY, key_message{code=KEYCODE_x, action=DOWN|UP}})
  -> UDP 9741 -> bdpprog dispatcher 0x3ca24
  -> "[RMT_CTL]:send key to micom!"
  -> injected into the UI as if it came from the physical remote
```

The player sends no ACK for `COMMAND`; absence of a reply is normal. A
`DOWN`(2) followed by `UP`(1) is a press. The firmware filters a few keys by
model (`[RMT_CTL]:HB907 skip some keys!`) and auto-pauses playback on some
events.

Verified sequence (screensaver active, no local interaction):

| Key | Observed effect |
|---|---|
| `KEYCODE_HOME` (21) | left the screensaver, returned to the UI (Settings) |
| `KEYCODE_DOWN` (13) | moved the selection `DISPLAY` → `LANGUAGE` |

## What this channel is not

- **No exec/command type.** ROAP carries keys, capability queries and content
  lists; it does not run shell commands. Any code execution still needs the
  ROP path from this repo (or another bug).
- It is not encrypted and the auth key is only 6 bytes, so it is trivially
  brute-forceable on a LAN — one more reason these players belong on an
  isolated network.

## Pairing with screenshots

`skills/lg78-remote-control` sends keys; `skills/lg78-screenshot` reads the OSD
plane over SSH. Together they allow blind navigation with visual confirmation:
press → screenshot → check the menu state. That is how the HOME/DOWN effects
above were verified.

## Boot automation (RC → dock → root services)

Goal: after a power cycle, bring SSH/telnet back **without the ROP**, by injecting
the same keys a person would press. Validated live on 2026-12-07 with the SSH
app as the third dock item.

### Preconditions

- The app is installed and registered: slot **1077** (patched
  `ConstellationStory.swf`) or slot **3392** (`app_type=4`, script executed via
  `addon_mgr`). See `docs/06-shell-and-persistence.md`.
- The dock entry exists in `fl_launcherbar_contentslist.xml`. The dock reads
  this file **at boot**, so adding/removing entries requires a reboot.
- **No leftover port-80 DNAT** from the fake-CDN experiment. That residue was
  the actual cause of the “Not connected to the Internet” popup: the dock checks
  connectivity before launching, and every TCP:80 connection was being sent to
  a dead lab port. Remove the rules (or reboot the router with the persistence
  disabled) before blaming the app.
- `lg78-rc.py` can authenticate (`auth`) and the player is on the home screen.

### Verified key sequence

With the dock layout used in the test (`Search`, `LG`, `SSH`):

```text
HOME → DOWN → RIGHT → RIGHT → ENTER
```

`HOME` leaves the screensaver/app and returns to the home board, `DOWN` focuses
the dock, the two `RIGHT` presses move to the third item, `ENTER` launches it.
The app starts `start.sh` as root, daemonizes Dropbear on 22 and telnetd on
2323, then closes itself; the daemons keep running (PPid 1) until the next
reboot.

Caveats:

- Dock order is part of the device state. Confirm it with
  `lg78-screenshot` before trusting the sequence; if SSH moved, adjust the
  number of `RIGHT` presses (or use **My Apps**, which has no network check).
- A cold boot can show a popup before the home screen settles. Send `BACK` or
  `HOME` first if the screenshot shows one.
- The screen may read black-opaque for a moment after the app closes (the OSD
  plane is not repainted); `BACK`/`MENU` forces a redraw. This is cosmetic.

### Example automation

Run once per boot (the guard makes it safe to re-run):

```bash
#!/bin/sh
# boot-ssh.sh — LG BH9520TW: wait for the UI, open the dock app, verify root services
set -eu
HOST=${LG78_HOST:-192.0.2.78}
RC="python3 skills/lg78-remote-control/scripts/lg78-rc.py"

# already up? nothing to do
if nc -z "$HOST" 22 2>/dev/null && nc -z "$HOST" 2323 2>/dev/null; then
  echo "root services already up on $HOST"; exit 0
fi

# 1. wait for the player and for bdpprog (auth only answers when the UI stack is up)
until ping -c1 -W1 "$HOST" >/dev/null 2>&1; do sleep 2; done
until $RC auth >/dev/null 2>&1; do sleep 3; done
sleep 20                      # let the home screen settle

# 2. dock: SSH is the third item in the validated layout
$RC keys HOME,DOWN,RIGHT,RIGHT,ENTER

# 3. verify (up to 60 s for the app to fork the daemons)
for p in 22 2323; do
  timeout 60 sh -c "until nc -z $HOST $p; do sleep 2; done"
done
echo "root services up on $HOST"
```

Wire it to a systemd timer on the lab host (or a cron `@reboot` plus a periodic
retry). Keep the “already up” guard: pressing the sequence again while the app
is open only re-launches it.

### Why not just call the protocol?

ROAP has no exec message. The root shell comes from the **app framework**
(`addon_mgr` → `fork+execve` of `start.sh` as root), triggered by UI key events.
So the automation is literally a robot pressing buttons — reliable, but tied to
the dock layout.

## Files

- `skills/lg78-remote-control/SKILL.md` — usage.
- `skills/lg78-remote-control/scripts/lg78-rc.py` — auth, key, keys, wake.
- `docs/10-screenshot-via-devmem.md` — the visual verification side.
