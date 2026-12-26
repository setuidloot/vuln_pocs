#!/usr/bin/env python3
"""securitymanager doDigitalSign sends one caller's signing progress, with its sourcePath, to other callers' subscriptions.

Run this on the television, as any user. If you run it as root, the bus
clients run as --uid/--gid (default 505, the uid of the web application
runtime).

crypto/doDigitalSign on com.webos.service.sm accepts "subscribe": true and
then streams the progress of a signing operation: status, progress,
totalSize, readSize, mode, verify, sigType, sigSize and sourcePath. The
service sends each progress reply to a subscriber list that it keys on the
caller's application ID. An ordinary client cannot assert an application
ID (the bus refuses it as "not privileged"), so every ordinary client has
the same empty ID and all of them share one list. A subscriber therefore
receives the progress of every other client's signing operation, including
the path of the file that client signed.

The script uses the public-bus client /usr/bin/luna-send-pub (mode 0755).
Step 0 asks for a signing call with -a, the option that asserts an
application ID. The bus refuses it as "not privileged".

Then each client registers under its own service name and asks to sign
its own uniquely named file:

  A  name com.example.signa.<nonce>  subscribes for <scratch>/A_src_<nonce>_AAAA
  B  name com.example.signb.<nonce>  subscribes for <scratch>/B_src_<nonce>_BBBB
  T  name com.example.signt.<nonce>  signs <scratch>/T_src_<nonce>_TTTT while
                                     A and B are still subscribed

A and B stay subscribed for --window seconds. The operations must overlap:
a subscriber that waits while nobody else signs receives nothing.

The script then counts, in each subscriber's stream, the sourcePath values
of every client. Own-delivery (A sees A, B sees B) is the control that the
service answered and that the matcher works.

PASS means: each subscriber received its own operation, and at least one
subscriber received the sourcePath of an operation another client started.

--verify (run as root) adds the isolation control with the private-bus
client /usr/bin/luna-send, which only root can run and which may assert an
application ID. A and B run again with two different IDs
(com.example.appone, com.example.apptwo) and T with a third. Each must see
only its own sourcePath. That shows the service separates callers by
application ID, and that the cross-delivery above comes from the shared
empty ID.

Every file the script creates is under --workdir/poc0060-<nonce>/ and is
removed at the end.
"""

import argparse
import os
import random
import re
import shutil
import subprocess
import sys
import time

URI = "luna://com.webos.service.sm/crypto/doDigitalSign"
PUB = "/usr/bin/luna-send-pub"
PRIV = "/usr/bin/luna-send"
SOURCE_PATH = re.compile(r'"sourcePath"\s*:\s*"((?:[^"\\]|\\.)*)"')


def dropper(uid, gid):
    """preexec_fn: drop to uid/gid before exec, if we are root."""
    def drop():
        if os.getuid() == 0 and uid is not None:
            os.setgroups([])
            os.setgid(gid)
            os.setuid(uid)
    return drop


def request(path, subscribe):
    body = '{"mode":"CDS","sourcePath":"%s"' % path
    return body + (',"subscribe":true}' if subscribe else "}")


class Client(object):
    """One luna-send client. Its stdout is a pty, so it writes each reply as a
    line at once and nothing is lost in a buffer when the client is stopped."""

    def __init__(self, argv, uid, gid):
        import threading
        # os.openpty, not the pty module: the TV's python3.10 ships without pty.
        master, slave = os.openpty()
        self.proc = subprocess.Popen(argv, stdout=slave, stderr=slave, stdin=subprocess.DEVNULL,
                                     preexec_fn=dropper(uid, gid), close_fds=True)
        os.close(slave)
        self.master, self.chunks, self.times = master, [], []
        self.reader = threading.Thread(target=self._read)
        self.reader.daemon = True
        self.reader.start()

    def _read(self):
        while True:
            try:
                data = os.read(self.master, 65536)
            except OSError:
                break
            if not data:
                break
            self.chunks.append(data)
            self.times.append(time.time())

    def stop(self):
        if self.proc.poll() is None:
            self.proc.terminate()
        try:
            self.proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            self.proc.wait()
        self.reader.join(timeout=2)
        os.close(self.master)
        return b"".join(self.chunks).decode("utf-8", "replace").replace("\r\n", "\n")


def paths_in(stream):
    return [p.replace("\\/", "/") for p in SOURCE_PATH.findall(stream)]


def run_arm(label, clients, window, uid, gid, gap=0.4):
    """clients: list of (tag, argv_prefix, path). The last client is the trigger."""
    procs = {}
    t0 = time.time()
    for tag, prefix, path in clients[:-1]:
        procs[tag] = Client(prefix + ["-i", URI, request(path, True)], uid, gid)
        time.sleep(gap)
    tag, prefix, path = clients[-1]
    trig = Client(prefix + ["-n", "4", URI, request(path, True)], uid, gid)
    time.sleep(window)
    streams = {t: p.stop() for t, p in procs.items()}
    streams[tag] = trig.stop()
    own = {t: p for t, _, p in clients}
    print("=== %s" % label)
    # When each client's output arrived, in seconds after A started. The three
    # operations overlap only if these intervals overlap.
    for t, p in list(procs.items()) + [(tag, trig)]:
        if p.times:
            print("    %s output from +%.2fs to +%.2fs" % (t, p.times[0] - t0, p.times[-1] - t0))
    for t, _, _ in clients:
        print("--- %s stream (asked for %s):" % (t, os.path.basename(own[t])))
        for line in streams[t].strip().splitlines():
            print("    " + line.strip())
    matrix = {}
    for t in procs:
        seen = paths_in(streams[t])
        matrix[t] = {o: seen.count(own[o]) for o in own}
    print("--- sourcePath counts per subscriber stream")
    for t in procs:
        print("    %s: %s" % (t, ", ".join("%s=%d" % (o, n) for o, n in matrix[t].items())))
    return matrix


def write_file(path, data, uid, gid):
    with open(path, "wb") as fh:
        fh.write(data)
    if os.getuid() == 0:
        os.chown(path, uid, gid)


def main():
    nonce = "%06x" % random.randrange(1 << 24)
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0],
                                 formatter_class=argparse.RawDescriptionHelpFormatter,
                                 epilog=__doc__.split("\n\n", 1)[1])
    ap.add_argument("--workdir", default="/tmp", help="parent of the scratch directory")
    ap.add_argument("--window", type=float, default=3.0,
                    help="seconds the subscriptions stay open after the trigger (default 3)")
    ap.add_argument("--uid", type=int, default=505, help="uid for the clients when run as root")
    ap.add_argument("--gid", type=int, default=505, help="gid for the clients when run as root")
    ap.add_argument("--verify", action="store_true",
                    help="as root: add the different-application-ID isolation control")
    ap.add_argument("--size", type=int, default=0,
                    help="bytes in each file to sign (default: a 16-byte line; larger files are "
                         "extended sparse). A larger file "
                         "keeps each operation running long enough for the three to overlap "
                         "on a fast set")
    ap.add_argument("--gap", "--stagger", type=float, default=0.4,
                    help="seconds between starting A, B and T (default 0.4)")
    args = ap.parse_args()

    if args.verify and os.getuid() != 0:
        print("--verify uses %s, which only root can run." % PRIV)
        return 2

    scratch = os.path.join(args.workdir, "poc0060-" + nonce)
    os.mkdir(scratch, 0o755)
    if os.getuid() == 0:
        os.chown(scratch, args.uid, args.gid)
    files = {}
    for tag in "ABT":
        files[tag] = os.path.join(scratch, "%s_src_%s_%s" % (tag, nonce, tag * 4))
        data = ("signing input %s\n" % tag).encode()
        write_file(files[tag], data, args.uid, args.gid)
        if args.size > len(data):
            # Sparse: the file reads as args.size bytes but takes no memory on tmpfs.
            os.truncate(files[tag], args.size)
    print("scratch %s   clients run as uid %s" % (
        scratch, args.uid if os.getuid() == 0 else os.getuid()))
    try:
        # Step 0: an ordinary client asks to carry an application ID. The bus
        # refuses it ("not privileged"), so ordinary clients all carry none.
        probe = Client([PUB, "-n", "1", "-w", "5000", "-a", "com.example.claimed", URI,
                        request(files["A"], False)], args.uid, args.gid)
        time.sleep(2)
        print("=== step 0: %s -a com.example.claimed" % PUB)
        for line in probe.stop().strip().splitlines():
            print("    " + line.strip())

        pub = [(t, [PUB, "-m", "com.example.sign%s.poc%s" % (t.lower(), nonce)], files[t])
               for t in "ABT"]
        m = run_arm("public bus, ordinary clients (no application ID)", pub, args.window,
                    args.uid, args.gid, args.gap)
        iso = None
        if args.verify:
            ids = {"A": "com.example.appone", "B": "com.example.apptwo", "T": "com.example.appthree"}
            priv = [(t, [PRIV, "-a", ids[t]], files[t]) for t in "ABT"]
            iso = run_arm("verify: private bus as root, three different application IDs", priv,
                          args.window, None, None, args.gap)
    finally:
        shutil.rmtree(scratch, ignore_errors=True)
        print("cleanup removed %s%s" % (scratch, " -- STILL PRESENT" if os.path.exists(scratch) else ""))

    if not (m["A"]["A"] and m["B"]["B"]):
        print("INCONCLUSIVE: a subscriber did not receive its own operation, so the service did "
              "not answer or the operations did not run.")
        return 2
    cross = {"A": m["A"]["B"] + m["A"]["T"], "B": m["B"]["A"] + m["B"]["T"]}
    if iso is not None:
        leak = iso["A"]["B"] + iso["A"]["T"] + iso["B"]["A"] + iso["B"]["T"]
        print("verify : different application IDs -> %d foreign sourcePath replies "
              "(own: A=%d, B=%d)" % (leak, iso["A"]["A"], iso["B"]["B"]))
    if cross["A"] or cross["B"]:
        print("PASS: subscriber A received %d replies about other clients' files and subscriber B "
              "received %d; each also received its own operation." % (cross["A"], cross["B"]))
        return 0
    print("FAIL: no subscriber received another client's sourcePath.")
    return 1


if __name__ == "__main__":
    sys.exit(main())
