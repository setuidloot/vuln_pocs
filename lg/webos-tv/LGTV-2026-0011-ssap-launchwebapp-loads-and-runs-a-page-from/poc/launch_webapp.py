#!/usr/bin/env python3
"""Make an LG webOS TV load and run a page from an arbitrary URL.

The second-screen gateway (SSAP, TCP 3000/3001) forwards
ssap://webapp/launchWebApp to the web application manager. The webAppUrl
parameter has no allow-list. After one accepted pairing, a LAN client can make
the television load any remote URL and run its script.

This script:

  1. serves probe.html, /ping.png and a /beacon endpoint over HTTP,
  2. registers with the gateway (one pairing prompt on the television, or a
     client key from an earlier pairing),
  3. sends launchWebApp with webAppUrl set to the probe page,
  4. waits for the page to send back a per-run nonce.

The probe page writes a marker on the screen and reports its user agent and
URL. It makes no other request.

Exit status: 0 when the nonce comes back from the television, 1 when it does
not, 2 for a usage or connection error.

Standard library only. Run it against a television you own or may test.
"""

import argparse
import base64
import http.server
import json
import os
import secrets
import sys
import threading
import time
import urllib.parse

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from ssap_client import SsapClient, SsapError  # noqa: E402

# A valid 1x1 PNG. The television requests /ping.png from the page host before it
# loads the page, and continues only when the answer is an image.
PING_PNG = base64.b64decode(
    "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGA"
    "hKmMIQAAAABJRU5ErkJggg==")


class State(object):
    def __init__(self, nonce):
        self.nonce = nonce
        self.requests = []
        self.beacons = []
        self.lock = threading.Lock()


def make_handler(state, page):
    class Handler(http.server.BaseHTTPRequestHandler):
        def _send(self, code, ctype, body):
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            url = urllib.parse.urlsplit(self.path)
            with state.lock:
                state.requests.append((time.time(), self.client_address[0], url.path,
                                       self.headers.get("User-Agent", "")))
            print("[http] %s GET %s" % (self.client_address[0], url.path), flush=True)
            if url.path == "/ping.png":
                self._send(200, "image/png", PING_PNG)
            elif url.path == "/beacon":
                q = urllib.parse.parse_qs(url.query)
                item = {k: v[0] for k, v in q.items()}
                item["_from"] = self.client_address[0]
                with state.lock:
                    state.beacons.append(item)
                print("[beacon] " + json.dumps(item, sort_keys=True), flush=True)
                self._send(200, "image/png", PING_PNG)
            elif url.path in ("/", "/probe.html"):
                self._send(200, "text/html; charset=utf-8", page)
            else:
                self._send(404, "text/plain", b"not found\n")

        def log_message(self, *_args):
            return

    return Handler


def main():
    ap = argparse.ArgumentParser(
        description="Load an arbitrary remote URL on an LG webOS TV with "
                    "ssap://webapp/launchWebApp.")
    ap.add_argument("--tv", required=True, metavar="ADDR", help="television address")
    ap.add_argument("--serve-ip", required=True, metavar="ADDR",
                    help="address of this host as the television reaches it")
    ap.add_argument("--serve-port", type=int, default=8011, metavar="PORT")
    ap.add_argument("--ssap-port", type=int, default=3001, choices=(3000, 3001),
                    help="3001 = wss (default), 3000 = ws")
    ap.add_argument("--client-key", metavar="KEY",
                    help="client key from an earlier pairing; without it the "
                         "television shows one pairing prompt")
    ap.add_argument("--key-out", metavar="FILE",
                    help="write the client key to FILE after a new pairing")
    ap.add_argument("--wait", type=float, default=30.0, metavar="S",
                    help="seconds to wait for the beacon (default 30)")
    ap.add_argument("--keep-open", action="store_true",
                    help="leave the page on screen (default: close it at the end)")
    args = ap.parse_args()

    nonce = secrets.token_hex(8)
    app_name = "probe" + secrets.token_hex(4)   # the gateway needs an id with no dot
    with open(os.path.join(HERE, "probe.html"), "rb") as f:
        page = f.read()

    state = State(nonce)
    httpd = http.server.ThreadingHTTPServer(("0.0.0.0", args.serve_port),
                                            make_handler(state, page))
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    page_url = "http://%s:%d/probe.html?n=%s" % (args.serve_ip, args.serve_port, nonce)
    print("[*] serving %s" % page_url)

    client = SsapClient(args.tv, args.ssap_port)
    try:
        client.connect()
        key = client.register(
            args.client_key,
            on_prompt=lambda: print("[!] accept the pairing prompt on the television"))
    except (OSError, SsapError) as exc:
        print("[-] SSAP: %s" % exc)
        return 2
    print("[+] registered with the gateway")
    if key and args.key_out and key != args.client_key:
        with open(args.key_out, "w") as f:
            f.write(key + "\n")
        os.chmod(args.key_out, 0o600)
        print("[*] client key written to %s" % args.key_out)

    resp = client.request("ssap://webapp/launchWebApp",
                          {"webAppId": app_name, "webAppUrl": page_url})
    print("[<] launchWebApp: %s" % json.dumps(resp))

    deadline = time.time() + args.wait
    hit = None
    while time.time() < deadline and hit is None:
        with state.lock:
            hit = next((b for b in state.beacons if b.get("n") == nonce), None)
        time.sleep(0.2)

    if not args.keep_open:
        app_id = "com.lgsmartplatform.redirect." + app_name
        r = client.request("ssap://system.launcher/close", {"id": app_id})
        print("[*] close %s: %s" % (app_id,
              (r or {}).get("payload", {}).get("returnValue")))
    client.close()
    httpd.shutdown()

    print()
    with state.lock:
        tv_requests = [r for r in state.requests if r[1] == args.tv]
    print("[=] HTTP requests from the television: %d" % len(tv_requests))
    for _t, _ip, path, ua in tv_requests:
        print("      %-14s %s" % (path, ua))
    if hit:
        print("[PASS] the television loaded %s and its script returned nonce %s"
              % (page_url, nonce))
        print("       page user agent: %s" % hit.get("ua", ""))
        print("       page location:   %s" % hit.get("href", ""))
        return 0
    print("[FAIL] no beacon with nonce %s within %.0f s" % (nonce, args.wait))
    return 1


if __name__ == "__main__":
    sys.exit(main())
