#!/usr/bin/env python3
"""LG BH9520TW remote-control client — ROAP/bdpprog channel.

Discovered and validated on 2026-12-07 (see docs/10-remote-control.md):
  - Transport: UDP 9741 (one datagram = one ROAPMessage protobuf).
  - Auth: REQUEST{AUTH_REQUST_KEY} -> OK; REQUEST{AUTH_SEND_KEY, authKey} with the
    factory default "123456" -> Response with a device-specific session_id + OK.
  - Keys: ROAPMessage(COMMAND, session_id) + CommandMessage(KEY) + Key(code, action).

Usage:
  lg78-rc.py auth                       # authenticate and print the session
  lg78-rc.py key KEYCODE_DOWN           # one key (down+up)
  lg78-rc.py key KEYCODE_UP --count 3
  lg78-rc.py keys HOME,DOWN,ENTER       # sequence (down+up per key)
  lg78-rc.py wake                       # HOME (leaves the screensaver)
  lg78-rc.py raw-down KEYCODE_ENTER     # only the DOWN event

Dependencies: stdlib only.
"""
import socket, time, sys, argparse, os

HOST = os.environ.get("LG78_HOST", "192.0.2.78")
PORT = 9741
DEFAULT_KEY = os.environ.get("LG78_AUTH_KEY", "123456")  # factory default
SESSION = None         # filled from the auth reply (device-specific)
TIMEOUT = 2.0

KEYS = {
    "KEYCODE_POWER":1,"KEYCODE_0":2,"KEYCODE_1":3,"KEYCODE_2":4,"KEYCODE_3":5,
    "KEYCODE_4":6,"KEYCODE_5":7,"KEYCODE_6":8,"KEYCODE_7":9,"KEYCODE_8":10,
    "KEYCODE_9":11,"KEYCODE_UP":12,"KEYCODE_DOWN":13,"KEYCODE_LEFT":14,
    "KEYCODE_RIGHT":15,"KEYCODE_UP_LEFT":16,"KEYCODE_UP_RIGHT":17,
    "KEYCODE_DOWN_LEFT":18,"KEYCODE_DOWN_RIGHT":19,"KEYCODE_ENTER":20,
    "KEYCODE_HOME":21,"KEYCODE_MENU":22,"KEYCODE_BACK":23,"KEYCODE_VOLUME_UP":24,
    "KEYCODE_VOLUME_DOWN":25,"KEYCODE_MUTE":26,"KEYCODE_CHANNEL_UP":27,
    "KEYCODE_CHANNEL_DOWN":28,"KEYCODE_BLUE":29,"KEYCODE_GREEN":30,"KEYCODE_RED":31,
    "KEYCODE_YELLOW":32,"KEYCODE_PLAY":33,"KEYCODE_PAUSE":34,"KEYCODE_STOP":35,
    "KEYCODE_FAST_FORWARD":36,"KEYCODE_FAST_BACKWARD":37,"KEYCODE_SKIP_FORWARD":38,
    "KEYCODE_SKIP_BACKWARD":39,"KEYCODE_RECORD":40,"KEYCODE_REPEAT":42,
    "KEYCODE_INFO":45,"KEYCODE_SETUP":65,"KEYCODE_EXIT":100,
}

# ---------- protobuf helpers ----------
def varint(n):
    out = b""
    while True:
        b = n & 0x7F; n >>= 7
        if n: out += bytes([b | 0x80])
        else: return out + bytes([b])

def fv(num, v): return varint(num << 3 | 0) + varint(v)
def fb(num, data):
    if isinstance(data, str): data = data.encode()
    return varint(num << 3 | 2) + varint(len(data)) + data

def rv(d, i):
    n = 0; sh = 0
    while True:
        b = d[i]; i += 1; n |= (b & 0x7F) << sh; sh += 7
        if not b & 0x80: return n, i

def fields(b):
    i = 0; out = []
    while i < len(b):
        t, i = rv(b, i); num, wire = t >> 3, t & 7
        if wire == 0:
            v, i = rv(b, i); out.append((num, 0, v))
        elif wire == 2:
            ln, i = rv(b, i); out.append((num, 2, b[i:i+ln])); i += ln
        else:
            break
    return out

# ---------- protocol ----------
def auth_msg(atype, key=None):
    a = fv(1, atype) + (fb(2, key) if key is not None else b"")
    req = fv(1, 1) + fb(2, a)                      # RequestMessage AUTHENTICATION
    return fv(1, 1) + fb(2, "lg78-rc") + fb(3, req)  # ROAPMessage REQUEST

def command_msg(sid, keycode, action):
    key = fv(1, keycode) + fv(2, action)           # Key{code, action}
    cmd = fv(1, 1) + fb(2, key)                    # CommandMessage{type=KEY, key_message}
    return fv(1, 3) + fb(2, sid) + fb(5, cmd)      # ROAPMessage COMMAND

class Client:
    def __init__(self):
        self.s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.s.settimeout(TIMEOUT)
        self.session = None

    def send(self, payload):
        self.s.sendto(payload, (HOST, PORT))
        return self._recv()

    def _recv(self):
        try:
            return self.s.recvfrom(4096)[0]
        except socket.timeout:
            return None

    def login(self, key=DEFAULT_KEY, verbose=False):
        r = self.send(auth_msg(1))                 # AUTH_REQUST_KEY
        ok = r is not None
        res = None
        if ok:
            res = None
            f = fields(r)
            body = [v for n, w, v in f if n == 4]
            if body:
                af = fields(body[0])
                au = [v for n, w, v in af if n == 2]
                if au:
                    r3 = [v for n, w, v in fields(au[0]) if n == 3]
                    res = r3[0] if r3 else None
        r2 = self.send(auth_msg(2, key))           # AUTH_SEND_KEY
        sid = None; res2 = None
        if r2:
            f = fields(r2)
            sidl = [v.decode() for n, w, v in f if n == 2]
            sid = sidl[0] if sidl else None
            body = [v for n, w, v in f if n == 4]
            if body:
                af = fields(body[0])
                au = [v for n, w, v in af if n == 2]
                if au:
                    r3 = [v for n, w, v in fields(au[0]) if n == 3]
                    res2 = r3[0] if r3 else None
        if verbose:
            print(f"REQUST authResult={res}  SEND authResult={res2}  session={sid}")
        if sid:
            self.session = sid
        return sid is not None and res2 == 0

    def key(self, keycode, action):
        if not self.session:
            raise RuntimeError("no session - authenticate first")
        return self.send(command_msg(self.session, keycode, action))

    def press(self, keycode, delay=0.15):
        self.key(keycode, 2)                       # DOWN
        time.sleep(delay)
        self.key(keycode, 1)                       # UP
        time.sleep(delay)

def resolve(name):
    if name.isdigit():
        return int(name)
    k = KEYS.get(name.upper())
    if k is None:
        sys.exit(f"unknown key: {name} (use KEYCODE_* or a number; full table in docs)")
    return k

def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd")
    sub.add_parser("auth")
    p_key = sub.add_parser("key")
    p_key.add_argument("keycode"); p_key.add_argument("--count", type=int, default=1)
    p_key.add_argument("--authkey", default=DEFAULT_KEY)
    p_keys = sub.add_parser("keys")
    p_keys.add_argument("sequence")
    p_wake = sub.add_parser("wake")
    p_raw = sub.add_parser("raw-down")
    p_raw.add_argument("keycode")
    args = ap.parse_args()

    c = Client()
    if args.cmd == "auth":
        ok = c.login(verbose=True)
        sys.exit(0 if ok else 1)

    if not c.login(verbose=True):
        sys.exit("auth failed")

    if args.cmd == "key":
        k = resolve(args.keycode)
        for _ in range(args.count):
            c.press(k)
        print(f"{args.keycode} x{args.count} sent")
    elif args.cmd == "keys":
        for name in args.sequence.split(","):
            c.press(resolve(name.strip()))
            print(f"  {name.strip()} ok")
        print("sequence sent")
    elif args.cmd == "wake":
        c.press(KEYS["KEYCODE_HOME"])
        print("HOME sent (wake)")
    elif args.cmd == "raw-down":
        c.key(resolve(args.keycode), 2)
        print("DOWN sent")

if __name__ == "__main__":
    main()
