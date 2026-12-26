#!/usr/bin/env python3
"""LGTV-2026-0058 -- deviceid/getIDs hands the hardware MAC address to an
unprivileged caller on the public luna bus.

This runs ON THE TELEVISION and makes the calls. It is not an analysis of a
firmware image; it is the measurement.

What it does, in order:

  1. Drops privilege. Started as root it setgid/setuid()s to an unprivileged
     account -- uid 505 (`wam`), the account webOS runs applications under --
     and re-executes itself there, so every luna call below is issued by a
     caller that holds no privilege. Started unprivileged it simply runs, so
     it can also be dropped into an application sandbox unchanged.
  2. Positive control, FIRST. Calls a DIFFERENT public-bus service
     (tv.systemproperty/getSystemInfo). If that does not answer, the harness is
     broken and nothing below is evidence, so the script stops.
  3. The measurement. Calls com.webos.service.sm/deviceid/getIDs once per
     identifier type and records what comes back.
  4. Negative control. Calls the same method with an identifier type that
     cannot exist, which must be refused. A method that answers everything is
     not disclosing anything in particular.
  5. Discriminates the three refusal shapes, so "no value" is never conflated:
     ERR.801 unsupported type, ERR.002 recognized type failing internally, and
     a returned idValue.

Usage, on the television:

    python3 LGTV-2026-0058-getids-mac-address.py              # values redacted
    python3 LGTV-2026-0058-getids-mac-address.py --show-values
    python3 LGTV-2026-0058-getids-mac-address.py --as-uid 504

By default the identifiers themselves are NOT printed: the script prints each
value's shape and a truncated SHA-256 over it, which is enough to show that a
persistent device-unique identifier was returned and enough to compare two runs,
without writing the set's own identifiers into a transcript. `--show-values`
prints them for an operator reading their own set.

Exit status 0 means the disclosure reproduced with its controls intact; 1 means
it did not; 2 means the harness could not be trusted and nothing was measured.
"""

import argparse
import hashlib
import json
import os
import pwd
import re
import subprocess
import sys

LUNA = "/usr/bin/luna-send-pub"
METHOD = "luna://com.webos.service.sm/deviceid/getIDs"
CONTROL = "luna://com.webos.service.tv.systemproperty/getSystemInfo"

# Every type the handler dispatches on, plus one that cannot exist. The bogus
# name is the negative control and must be refused.
TYPES = ("MAC", "LGUDID", "DUID", "HBBTVID", "IFAID")
BOGUS = "NOT_A_REAL_ID_TYPE"

# What a disclosed value has to look like for us to call it one. A reply with
# returnValue true and an empty or placeholder idValue is not a disclosure.
SHAPES = {
    "MAC": (re.compile(r"^(?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}$"),
            "17-character colon-separated hardware MAC address"),
    "LGUDID": (re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}"
                          r"-[0-9a-f]{4}-[0-9a-f]{12}$"),
               "36-character lowercase UUID"),
}

_rows = []


def record(ok, label, detail=""):
    _rows.append((ok, label, detail))
    mark = {True: "PASS", False: "FAIL", None: "INFO"}[ok]
    print("  [%s] %s%s" % (mark, label, (" -- " + detail) if detail else ""))


def drop_privilege(target):
    """Re-exec as an unprivileged uid. Returns only if already unprivileged."""
    if os.geteuid() != 0:
        print("running as uid=%d gid=%d (already unprivileged)"
              % (os.geteuid(), os.getegid()))
        return
    try:
        ent = pwd.getpwuid(target) if isinstance(target, int) \
            else pwd.getpwnam(target)
    except KeyError:
        sys.exit("no such account on this set: %r -- pass --as-uid" % (target,))
    if ent.pw_uid == 0:
        sys.exit("refusing to run the measurement as root; pick an unprivileged uid")
    print("started as root; dropping to %s (uid=%d gid=%d) and re-executing"
          % (ent.pw_name, ent.pw_uid, ent.pw_gid))
    # HOME and XDG_RUNTIME_DIR follow the uid; luna-send-pub needs neither, but
    # leaving root's HOME behind is how a dropped-privilege test accidentally
    # keeps a root-owned path it can still write.
    os.environ["HOME"] = ent.pw_dir
    os.setgroups([])
    os.setgid(ent.pw_gid)
    os.setuid(ent.pw_uid)
    if os.geteuid() != ent.pw_uid or os.getuid() != ent.pw_uid:
        sys.exit("privilege drop did not take; refusing to continue")
    os.execv(sys.executable, [sys.executable, os.path.abspath(__file__),
                              "--already-dropped"] + sys.argv[1:])


def call(uri, payload, timeout=15):
    """One public-bus call. Returns (parsed_reply_or_None, raw_text)."""
    try:
        p = subprocess.run([LUNA, "-n", "1", "-f", uri, json.dumps(payload)],
                           stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                           timeout=timeout)
    except FileNotFoundError:
        return None, "%s is not on this set" % LUNA
    except subprocess.TimeoutExpired:
        return None, "<no reply within %ds>" % timeout
    raw = p.stdout.decode("utf-8", "replace").strip()
    try:
        return json.loads(raw), raw
    except ValueError:
        return None, raw


def fingerprint(value):
    return hashlib.sha256(value.encode("utf-8")).hexdigest()[:16]


# The method reports a per-type outcome in TWO different places and a reader that
# knows only one of them draws the wrong conclusion. A type it recognizes but
# cannot serve comes back with top-level returnValue TRUE and the error nested in
# idList[0].errorCode; a malformed request is refused at the top level instead.
# Collapsing the first case to "the call succeeded" is what makes an unsupported
# type look like a silent empty answer.
def outcome(reply):
    """Return (idValue, errorCode, errorText, where) for a single-type reply."""
    if not isinstance(reply, dict):
        return None, None, None, "unparseable"
    ids = reply.get("idList")
    if isinstance(ids, list) and ids and isinstance(ids[0], dict):
        e = ids[0]
        if e.get("idValue"):
            return e["idValue"], None, None, "idList[0].idValue"
        if e.get("errorCode"):
            return None, e.get("errorCode"), e.get("errorText"), "idList[0]"
    if reply.get("errorCode"):
        return None, reply.get("errorCode"), reply.get("errorText"), "top level"
    if reply.get("returnValue") is False:
        return None, "", reply.get("errorText"), "top level"
    return None, None, None, "neither a value nor an error"


MEANING = {
    "ERR.801": "unsupported type -- not implemented on this chassis",
    "ERR.002": "a RECOGNIZED type failing internally",
    "ERR.001": "invalid parameters -- the request was rejected, not the type",
}


def main():
    ap = argparse.ArgumentParser(add_help=True)
    ap.add_argument("--as-uid", default="wam",
                    help="account to drop to (name or uid; default wam/505)")
    ap.add_argument("--show-values", action="store_true",
                    help="print the identifiers instead of their fingerprints")
    ap.add_argument("--already-dropped", action="store_true",
                    help=argparse.SUPPRESS)
    args = ap.parse_args()

    if not args.already_dropped:
        target = args.as_uid
        drop_privilege(int(target) if str(target).isdigit() else target)
    else:
        print("running as uid=%d gid=%d after privilege drop"
              % (os.geteuid(), os.getegid()))

    print("\n== 1. POSITIVE CONTROL, run first: does the public bus answer? ==")
    reply, raw = call(CONTROL, {"keys": ["modelName"]})
    if not (reply and reply.get("returnValue") and reply.get("modelName")):
        record(False, "public-bus control did not answer", raw[:200])
        print("\nThe harness is not known good. Nothing below would be evidence.")
        return 2
    model = reply["modelName"]
    record(True, "public bus answers an unprivileged caller",
           "%s reports modelName=%s" % ("tv.systemproperty/getSystemInfo", model))

    print("\n== 2. NEGATIVE CONTROL: an identifier type that cannot exist ==")
    reply, raw = call(METHOD, {"idType": [BOGUS]})
    val, code, text, where = outcome(reply)
    if val:
        record(False, "impossible idType RETURNED A VALUE",
               "the method answers indiscriminately, so a returned value proves "
               "nothing; raw=%s" % raw[:200])
    elif code:
        record(True, "impossible idType is refused",
               "errorCode=%s (%s) at %s, errorText=%r"
               % (code, MEANING.get(code, "refused"), where, text))
    else:
        record(False, "impossible idType produced neither a value nor an error",
               "raw=%s" % raw[:200])

    print("\n== 3. MEASUREMENT: one call per identifier type ==")
    disclosed = {}
    for t in TYPES:
        reply, raw = call(METHOD, {"idType": [t]})
        if reply is None:
            record(None, "%-8s no parseable reply" % t, raw[:160])
            continue
        val, code, text, where = outcome(reply)
        if code:
            record(None, "%-8s refused" % t,
                   "errorCode=%s at %s -- %s"
                   % (code, where, MEANING.get(code, "refused")))
            continue
        if not val:
            record(None, "%-8s neither a value nor an error" % t,
                   "not a disclosure; raw=%s" % raw[:120])
            continue
        disclosed[t] = val
        rx, shape = SHAPES.get(t, (None, "value"))
        shown = val if args.show_values else "<redacted; sha256:%s>" % fingerprint(val)
        if rx and not rx.match(val):
            record(False, "%-8s returned a value of an unexpected shape" % t,
                   "expected %s, got %r" % (shape, shown))
        else:
            record(True, "%-8s RETURNED to an unprivileged caller" % t,
                   "%s = %s" % (shape, shown))

    print("\n== 4. RESULT ==")
    ok = True
    if "MAC" in disclosed:
        record(True, "the hardware MAC address is returned to a caller with no "
                     "application identity",
               "idType MAC, one call, returnValue true")
    else:
        record(False, "MAC was not returned on this set")
        ok = False
    if "LGUDID" in disclosed:
        record(True, "the persistent LGUDID is returned to the same caller")

    # The MAC the set presents on the wire, read from a path that needs no
    # privilege to confirm. If the disclosed value equals it, the identifier is
    # not an application-scoped token: it is the set's network address.
    if "MAC" in disclosed:
        same = None
        for path in ("/sys/class/net/eth0/address", "/sys/class/net/wlan0/address"):
            try:
                with open(path) as fh:
                    if fh.read().strip().lower() == disclosed["MAC"].lower():
                        same = path
                        break
            except OSError:
                continue
        if same:
            record(True, "the disclosed value IS the set's network address",
                   "identical to %s, so it is not an app-scoped identifier" % same)
        else:
            record(None, "could not match the disclosed MAC to a local interface",
                   "unprivileged read of /sys/class/net was unavailable or differed")

    npass = sum(1 for o, _, _ in _rows if o is True)
    nfail = sum(1 for o, _, _ in _rows if o is False)
    ninfo = sum(1 for o, _, _ in _rows if o is None)
    print("\npass=%d fail=%d info=%d  (model %s, uid %d)"
          % (npass, nfail, ninfo, model, os.geteuid()))
    return 0 if (ok and nfail == 0) else 1


if __name__ == "__main__":
    sys.exit(main())
