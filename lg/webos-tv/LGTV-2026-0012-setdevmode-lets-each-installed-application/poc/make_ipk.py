#!/usr/bin/env python3
"""Package app/ as an installable webOS IPK, without the webOS CLI.

    python3 make_ipk.py [--app app] [--out out/]

Writes out/<id>_<version>_all.ipk with the layout ares-package produces: an
ar archive of debian-binary, control.tar.gz and data.tar.gz, where data.tar.gz
holds ./usr/palm/applications/<id>/ (the files of app/) and
./usr/palm/packages/<id>/packageinfo.json. Standard library only. The result
installs with `ares-install`.
"""

import argparse
import gzip
import io
import json
import os
import sys
import tarfile
import time


def tar_gz(entries, mtime):
    """entries: list of (path, bytes or None for a directory). Returns gzip bytes."""
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w", format=tarfile.GNU_FORMAT) as tf:
        for path, data in entries:
            ti = tarfile.TarInfo(path)
            ti.uid = ti.gid = 0
            ti.uname = ti.gname = "root"
            ti.mtime = mtime
            if data is None:
                ti.type = tarfile.DIRTYPE
                ti.mode = 0o755
                tf.addfile(ti)
            else:
                ti.mode = 0o644
                ti.size = len(data)
                tf.addfile(ti, io.BytesIO(data))
    out = io.BytesIO()
    with gzip.GzipFile(fileobj=out, mode="wb", mtime=mtime) as gz:
        gz.write(raw.getvalue())
    return out.getvalue()


def ar(members, mtime):
    out = bytearray(b"!<arch>\n")
    for name, data in members:
        hdr = "%-16s%-12d%-6d%-6d%-8o%-10d`\n" % (name, mtime, 0, 0, 0o100644, len(data))
        out += hdr.encode("ascii") + data
        if len(data) % 2:
            out += b"\n"
    return bytes(out)


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    here = os.path.dirname(os.path.abspath(__file__))
    ap.add_argument("--app", default=os.path.join(here, "app"))
    ap.add_argument("--out", default=os.path.join(here, "out"))
    args = ap.parse_args()

    info = json.load(open(os.path.join(args.app, "appinfo.json")))
    app_id, version = info["id"], info["version"]
    for f in (info.get("main"), info.get("icon")):
        if f and not os.path.isfile(os.path.join(args.app, f)):
            sys.exit("appinfo.json names %s, which is not in %s" % (f, args.app))
    mtime = int(time.time())

    adir = "./usr/palm/applications/%s" % app_id
    pdir = "./usr/palm/packages/%s" % app_id
    data = [(d, None) for d in ("./", "./usr", "./usr/palm", "./usr/palm/applications", adir,
                                "./usr/palm/packages", pdir)]
    size = 0
    for name in sorted(os.listdir(args.app)):
        p = os.path.join(args.app, name)
        if os.path.isfile(p):
            body = open(p, "rb").read()
            size += len(body)
            data.append(("%s/%s" % (adir, name), body))
    pkginfo = json.dumps({"app": app_id, "id": app_id, "loc_name": info.get("title", app_id),
                          "package_format_version": 2, "vendor": info.get("vendor", ""),
                          "version": version}, indent=2).encode()
    data.append(("%s/packageinfo.json" % pdir, pkginfo))
    size += len(pkginfo)

    control = ("Package: %s\nVersion: %s\nSection: misc\nPriority: optional\nArchitecture: all\n"
               "Installed-Size: %d\nMaintainer: N/A <nobody@example.com>\n"
               "Description: This is a webOS application.\n"
               "webOS-Package-Format-Version: 2\nwebOS-Packager-Version: x.y.x\n"
               % (app_id, version, size)).encode()
    ipk = ar([("debian-binary", b"2.0\n"),
              ("control.tar.gz", tar_gz([("./", None), ("./control", control)], mtime)),
              ("data.tar.gz", tar_gz(data, mtime))], mtime)
    os.makedirs(args.out, exist_ok=True)
    path = os.path.join(args.out, "%s_%s_all.ipk" % (app_id, version))
    with open(path, "wb") as fh:
        fh.write(ipk)
    print("%s (%d bytes)" % (path, len(ipk)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
