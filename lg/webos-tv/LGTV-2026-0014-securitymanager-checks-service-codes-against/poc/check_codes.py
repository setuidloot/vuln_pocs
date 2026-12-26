#!/usr/bin/env python3
"""Check the recovered AccessUSB service-mode codes against the running securitymanager.

Run this on the television with /usr/bin/python3.10, as any user, after
recover_codes.py has written the codes file. If you run it as root, all bus
calls come from a forked child that first drops to --uid/--gid (default 505,
the uid of the web application runtime).

The child registers under a name with only the compat public and private
groups (com.webos.app.webapphost-*, the grant of an ordinary web app) and:

  1 checks that an ungranted control name is refused by the hub,
  2 reads accessusb/getStatus and stops if an AccessUSB token is attached,
  3 sends accessusb/requestAuthentication {"mode": M, "password": C} for each
    of the four modes M and each recovered code C (16 requests), and reads
    getStatus after each request.

PASS means: with no token attached, each mode accepts exactly one recovered
code (returnValue true) and rejects the other three. The codes are printed
as labels (code-1 ... code-4) and are never written to the output.
"""

import argparse
import json
import random
import sys

SM = "luna://com.webos.service.sm/accessusb"
MODES = ("factory", "usblog", "bno", "safe")

# ---------------------------------------------------------------------------
# Minimal luna-service2 client. It uses ctypes only, so nothing is installed
# on the television. Run the script with /usr/bin/python3.10: the hub finds
# the role of the caller from /proc/<pid>/exe, and the shipped role of that
# interpreter is "type": "regular". The hub thus applies the normal
# access-control groups to each call.
# ---------------------------------------------------------------------------
LS_LIB = "/usr/lib/libluna-service2.so.3"
GLIB_LIB = "/usr/lib/libglib-2.0.so.0"
HUB_DENIAL = "Denied method call"


class Bus(object):
    """One registration on the bus under a chosen service name."""

    def __init__(self, name):
        import ctypes
        self.ct = ctypes
        self.ls = ctypes.CDLL(LS_LIB)
        self.gl = ctypes.CDLL(GLIB_LIB)

        class LSError(ctypes.Structure):
            _fields_ = [("error_code", ctypes.c_int), ("message", ctypes.c_char_p),
                        ("file", ctypes.c_char_p), ("line", ctypes.c_int),
                        ("func", ctypes.c_char_p), ("padding", ctypes.c_void_p),
                        ("magic", ctypes.c_ulong)]

        self.err = LSError()
        self.ls.LSErrorInit(ctypes.byref(self.err))
        self.handle = ctypes.c_void_p()
        if not self.ls.LSRegister(name.encode(), ctypes.byref(self.handle),
                                  ctypes.byref(self.err)):
            raise RuntimeError("LSRegister failed: %s" % self._msg())
        self.gl.g_main_loop_new.restype = ctypes.c_void_p
        self.loop = ctypes.c_void_p(self.gl.g_main_loop_new(None, 0))
        self.ls.LSGmainAttach(self.handle, self.loop, ctypes.byref(self.err))
        self.ls.LSMessageGetPayload.restype = ctypes.c_char_p
        self.replies = []
        reply_t = ctypes.CFUNCTYPE(ctypes.c_bool, ctypes.c_void_p, ctypes.c_void_p,
                                   ctypes.c_void_p)
        timer_t = ctypes.CFUNCTYPE(ctypes.c_int, ctypes.c_void_p)
        self._reply_cb = reply_t(self._on_reply)
        self._timer_cb = timer_t(self._on_timeout)

    def _msg(self):
        return (self.err.message or b"").decode("utf-8", "replace")

    def _on_reply(self, _handle, message, _ctx):
        payload = self.ls.LSMessageGetPayload(message) or b""
        self.replies.append(payload.decode("utf-8", "replace"))
        self.gl.g_main_loop_quit(self.loop)
        return True

    def _on_timeout(self, _data):
        self.gl.g_main_loop_quit(self.loop)
        return 0

    def call(self, uri, payload, timeout=8):
        """Return the reply text, or None if no reply came within timeout."""
        ct = self.ct
        self.replies = []
        token = ct.c_ulong(0)
        if not self.ls.LSCallOneReply(self.handle, uri.encode(), payload.encode(),
                                      self._reply_cb, None, ct.byref(token),
                                      ct.byref(self.err)):
            return "CALL-FAILED: " + self._msg()
        timer = self.gl.g_timeout_add_seconds(int(timeout), self._timer_cb, None)
        self.gl.g_main_loop_run(self.loop)
        if self.replies:
            self.gl.g_source_remove(timer)
            return self.replies[0]
        return None


def cap_eff():
    try:
        with open("/proc/self/status") as fh:
            for line in fh:
                if line.startswith("CapEff:"):
                    return line.split()[1]
    except OSError:
        pass
    return "?"


def run_as(uid, gid, work):
    """Run work() in a forked child and return its JSON-safe result.

    If the script runs as root, the child drops to uid/gid (setgroups, setgid,
    setuid) before it touches the bus. This clears all capabilities, so the
    child has the privileges of an ordinary app process. The result records
    the uid and CapEff of the child, so the output shows the drop.
    """
    import json
    import os

    rfd, wfd = os.pipe()
    pid = os.fork()
    if pid == 0:
        os.close(rfd)
        try:
            if os.getuid() == 0 and uid is not None:
                os.setgroups([])
                os.setgid(gid)
                os.setuid(uid)
            result = {"uid": os.getuid(), "capeff": cap_eff(), "result": work()}
        except BaseException as exc:  # report it; never raise across the fork
            result = {"uid": os.getuid(), "capeff": cap_eff(), "error": repr(exc)}
        os.write(wfd, json.dumps(result).encode())
        os._exit(0)
    os.close(wfd)
    data = b""
    while True:
        chunk = os.read(rfd, 65536)
        if not chunk:
            break
        data += chunk
    os.close(rfd)
    os.waitpid(pid, 0)
    return json.loads(data.decode() or "{}")


def one_call(uid, gid, name, uri, payload, timeout=8):
    """Register as name in a dropped child, send one call, return the reply."""
    return run_as(uid, gid, lambda: Bus(name).call(uri, payload, timeout))


def is_denied(reply):
    """Only the hub writes this text. Any other reply came from the service."""
    return HUB_DENIAL in (reply or "")


def compact(text):
    return "".join((text or "").split())


def load_codes(path):
    codes = []
    with open(path) as fh:
        for line in fh:
            parts = line.split()
            if parts:
                codes.append(parts[-1])
    return codes


def main():
    nonce = "%06x" % random.randrange(1 << 24)
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0],
                                 formatter_class=argparse.RawDescriptionHelpFormatter,
                                 epilog=__doc__.split("\n\n", 1)[1])
    ap.add_argument("codes_file", help="file from recover_codes.py --out")
    ap.add_argument("--name", default="com.webos.app.webapphost-poc" + nonce,
                    help="service name with the public and private groups (default: %(default)s)")
    ap.add_argument("--control-name", default="com.example.nogrant.poc" + nonce,
                    help="service name that no permission file grants")
    ap.add_argument("--uid", type=int, default=505,
                    help="uid for the calls when run as root (default 505)")
    ap.add_argument("--gid", type=int, default=505,
                    help="gid for the calls when run as root (default 505)")
    args = ap.parse_args()

    codes = load_codes(args.codes_file)
    if not codes:
        print("ABORT: no codes in %s" % args.codes_file)
        return 2

    ctl = one_call(args.uid, args.gid, args.control_name, SM + "/getStatus", "{}")
    print("control uid=%s CapEff=%s reply=%s" % (ctl.get("uid"), ctl.get("capeff"),
                                                 ctl.get("result", ctl.get("error"))))

    def matrix():
        bus = Bus(args.name)
        rows = []
        base = bus.call(SM + "/getStatus", "{}")
        rows.append({"step": "baseline", "status": base})
        if '"isAttached":true' in compact(base):
            return rows
        for mode in MODES:
            for idx, code in enumerate(codes):
                body = json.dumps({"mode": mode, "password": code})
                reply = bus.call(SM + "/requestAuthentication", body)
                rows.append({"step": "auth", "mode": mode, "code": "code-%d" % (idx + 1),
                             "reply": reply, "status": bus.call(SM + "/getStatus", "{}")})
        return rows

    res = run_as(args.uid, args.gid, matrix)
    print("app     uid=%s CapEff=%s name=%s" % (res.get("uid"), res.get("capeff"), args.name))
    if "error" in res:
        print("ERROR: %s" % res["error"])
        return 1
    rows = res["result"]
    print("baseline status: %s" % rows[0]["status"])
    if not is_denied(ctl.get("result")):
        print("INCONCLUSIVE: the control name was not refused by the hub.")
        return 2
    if '"isAttached":true' in compact(rows[0]["status"]):
        print("ABORT: an AccessUSB token is attached; remove it and run again.")
        return 2

    accepted = {}
    for row in rows[1:]:
        ok = '"returnValue":true' in compact(row["reply"])
        if ok:
            accepted.setdefault(row["mode"], []).append(row["code"])
        print("  mode=%-7s %s -> %-8s reply=%s status=%s" % (
            row["mode"], row["code"], "ACCEPTED" if ok else "rejected",
            compact(row["reply"]), compact(row["status"])))

    if all(len(accepted.get(m, [])) == 1 for m in MODES):
        print("PASS: with no AccessUSB token attached, each of the four modes accepted "
              "exactly one code recovered offline from the binary.")
        return 0
    print("FAIL: accepted per mode = %s" % json.dumps(accepted))
    return 1


if __name__ == "__main__":
    sys.exit(main())
