---
name: lg78-remote-control
description: Drive the LG BH9520TW Blu-ray UI over the network with the ROAP/bdpprog remote-control protocol (UDP 9741 auth, key injection), e.g. to wake the screensaver, navigate menus or validate what a screenshot shows. Use when asked to press keys, send a remote-control sequence or wake the player.
---

# LG BH9520TW remote control (ROAP / bdpprog)

Sends authenticated key events to the player exactly as the physical remote does.
It does **not** execute shell commands; the ROAP protocol only carries keys and
capability queries. Combine it with `lg78-screenshot` to verify each step.

## Requirements

- Network reachability to the player on **UDP 9741** (auth/ROAP) and
  **TCP 13000** (main RC channel), on the same LAN.
- Python 3, standard library only.
- The lab address through the environment:

```bash
export LG78_HOST=192.0.2.78          # replace with your player
export LG78_AUTH_KEY=123456          # factory default; change it if yours differs
```

The **factory default** auth key of this firmware is `123456`. It is a device
default, not a user secret; the player accepts it whenever no custom remote PIN
has been configured.

## Usage

```bash
python3 scripts/lg78-rc.py auth                  # authenticate, print session
python3 scripts/lg78-rc.py key KEYCODE_DOWN      # one key (down + up)
python3 scripts/lg78-rc.py key KEYCODE_UP --count 3
python3 scripts/lg78-rc.py keys HOME,DOWN,ENTER  # sequence
python3 scripts/lg78-rc.py wake                  # HOME, leaves the screensaver
python3 scripts/lg78-rc.py raw-down KEYCODE_ENTER
```

`key`/`keys` authenticate first, then send `Key{code, action}` events
(`2` = DOWN, `1` = UP). Unknown names can be passed as raw numeric codes.

## Protocol summary

- One UDP datagram = one `ROAPMessage` (protobuf-lite).
- Auth: `RequestMessage::AUTHENTICATION` → `AUTH_REQUST_KEY` → OK;
  `AUTH_SEND_KEY` with the auth key → `Response` carrying the session id + OK.
- Keys: `ROAPMessage(COMMAND, session_id)` + `CommandMessage(KEY)` +
  `Key(code, action)`. The player dispatches them as `CPBSKeyEventCommand` and
  finally **injects them to the micom/MCU as if they came from the physical
  remote** (`[RMT_CTL]:send key to micom!`).
- `netrcu_mgr` (a separate process) handles discovery on UDP 9740; `bdpprog`
  owns UDP 9741 and TCP 13000.
- There is **no exec/command type** in ROAP — key injection only.

See `docs/11-remote-control-roap.md` for the socket map, the auth handler, the
key-code table and the limitations (model filtering, auto-pause during playback).

## Scope

Own device, lab network, authorized testing only. The client is read/write on
the UI state (it presses keys) but performs no flash or filesystem writes.
