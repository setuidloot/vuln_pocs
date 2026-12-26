#!/usr/bin/env python3
"""
run_emulated.py - run the shipped micomservice Zerowatt-micom update path
from a webOS TV firmware root filesystem under qemu-user, with a stand-in
for the micom UCOM transport, and record what the shipped code writes to the
micom for a caller-supplied firmware file.

Defect summary
--------------
luna://com.webos.service.micomservice/updateZerowattMicomFirmware takes
{"chipname":"zerowatt-micom","filepath":<path>,"forceupdate":<bool>} and
hands <path> to mw_update_ZerowattMicom(). The file is opened with the
service's own privilege (root). Its first four bytes are the version; with
forceupdate:true only an identical version is refused. The rest is Intel HEX,
converted line by line; the per-record additive checksum is the only check
on the content. The converted image is then erased into and written to the
micom boot area and ROM1 over the UCOM transport, followed by verify and
"Erase, Copy, Swap and Reset". No signature, digest or vendor key is checked
anywhere on this path. The path is armed when the kernel command line
contains the model token (mw_Get_IsSupportZerowatt: "LX6R" on 8.3.x, "LX6T"
on 10.3.x), and on 11.2.0 when the device profile sets
battery.savingMethod "extMicom" (Controller::setIsSupportZerowattFlag). The
shipped LX6T tool-type layer and the StanbyME device profiles set it.

What this script runs
---------------------
Everything executes inside a privileged linux/arm/v7 container (Docker with
binfmt qemu-arm). An overlay is mounted over a read-only bind of the supplied
root filesystem, /proc/cmdline is replaced by a file per scenario, and the
image's own python3 (drive.py) loads the shipped micomservice, calls the
shipped Controller::init() and then the shipped luna handler. On builds
that take the model flag from the device profile, drive.py arms it with the
shipped Controller::setIsSupportZerowattFlag(bool), which writes the byte
the profile reader writes. The shipped
libmicom_misc and libmicom_cmnio build and send every frame.

The only stand-ins (ucom_standin.c, shipped prebuilt as libhal_ucom.so.b64):
  * HAL_UCOM_Initialize / HAL_UCOM_WriteCommand / HAL_UCOM_ReadCommand, the
    UCOM driver entry points libmicom_cmnio calls. The stand-in device
    acknowledges every frame, records it, and answers the version read
    (command 0xA4) with "V1.00.0". libhal_ucom.so is not in the root
    filesystem image; on the TV it comes from the vendor partition.
  * DILE_BOARDINFO_Initialze returns failure (no board), so Controller::init
    leaves the WEE-task flag clear.
  * PmLog, g_usleep (returns at once), fopen/fopen64 (log, then open), and the
    LSMessage accessors for a two-word fake message.
The micomservice copy has one change: the DF_1_PIE bit is cleared so glibc's
dlopen() loads it. No instruction is changed.

Scenarios
---------
  no-model-flag     model flag clear; valid newer image. Expect: reply
                    returnValue true, updated false; the file is not opened;
                    no frame is written.
  flash             model flag set; valid newer image. Expect: the file is
                    opened, frames carrying both marker strings reach the
                    micom (boot area and ROM1), reply updated true.
  bad-checksum      as flash, one record's checksum off by one. Expect:
                    "CRC Fail", no frame after the version read, reply
                    returnValue false.
  older-refused     flag set; image older than the device, forceupdate false.
                    Expect: "version compare : NG", no write frame.
  older-forced      flag set; same older image, forceupdate true. Expect: the
                    older image is written, reply updated true.

Requirements: Python 3.8+, standard library only; Docker able to run
linux/arm/v7 containers with --privileged; an extracted webOS TV root
filesystem containing usr/sbin/micomservice. The root filesystem is only
read. No device is contacted.

Run only against firmware you are entitled to analyze.
"""

import argparse
import base64
import hashlib
import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
BINARY = "usr/sbin/micomservice"
STUB_SHA256 = "c67de17a18ac564b7cb74d245f6e4e054219be8765ce308aff4964587c0c36b4"

BOOT_MARKER = b"0098-BOOT-MARKER"     # image 0x0000 -> boot area, micom address 0x1000
ROM1_MARKER = b"0098-ROM1-MARKER"     # image 0x2000 -> ROM1, micom address 0x8800
DEVICE_VERSION = "V1.00.0"
FW_PATH = "/tmp/usb/zerowatt.bin"
CMDLINE = "console=ttyS0,115200 root=/dev/mmcblk0p1 rootwait"

SCENARIOS = {
    # name: (model flag armed, image version bytes, forceupdate, corrupt checksum)
    "no-model-flag": (False, b"2000", False, False),
    "flash":         (True,  b"2000", False, False),
    "bad-checksum":  (True,  b"2000", False, True),
    "older-refused": (True,  b"0900", False, False),
    "older-forced":  (True,  b"0900", True,  False),
}

SETTER = b"_ZN10Controller24setIsSupportZerowattFlagEb"


def model_flag_mechanism(raw):
    """How this build arms the Zerowatt path.

    Builds that export Controller::setIsSupportZerowattFlag take the flag from
    the device profile at service start; the driver calls that setter.
    Earlier builds take it from a token in /proc/cmdline, the string
    mw_Get_IsSupportZerowatt passes to strstr(): "LX6R" on 8.3.x, "LX6T" on
    10.3.x.
    """
    if SETTER in raw:
        return ("setter", None)
    for token in (b"LX6T", b"LX6R"):
        if b"\0" + token + b"\0" in raw:
            return ("cmdline", token.decode())
    sys.exit("no Zerowatt model-flag mechanism recognized in this micomservice")


def ihex_record(addr, rtype, data, corrupt=False):
    body = bytes([len(data), (addr >> 8) & 0xFF, addr & 0xFF, rtype]) + data
    csum = (-sum(body)) & 0xFF
    if corrupt:
        csum = (csum + 1) & 0xFF
    return ":" + (body + bytes([csum])).hex().upper()


def firmware(version, corrupt):
    """4-byte version + Intel HEX text + NUL fill + 4 trailing bytes.

    _update_ZerowattMicom reads file size - 8 bytes after the version into a
    buffer of exactly that size and splits it on "\\n"; the NUL fill
    terminates the text inside the buffer, and the first read must return a
    full 0x1000 bytes, so the text region is padded to 0x1000.
    """
    lines = [ihex_record(0x0000, 0, BOOT_MARKER, corrupt=corrupt),
             ihex_record(0x2000, 0, ROM1_MARKER),
             ihex_record(0x0000, 1, b"")]
    text = "\n".join(lines).encode()
    region = text + b"\0" * (0x1000 - len(text))
    return version + region + b"\0\0\0\0"


def clear_df1_pie(data):
    """Return the ELF32 image with DF_1_PIE cleared in DT_FLAGS_1."""
    data = bytearray(data)
    if data[:4] != b"\x7fELF" or data[4] != 1:
        sys.exit("not an ELF32 file")
    e_phoff, = struct.unpack_from("<I", data, 0x1C)
    e_phentsize, e_phnum = struct.unpack_from("<HH", data, 0x2A)
    for i in range(e_phnum):
        p_type, p_offset, _, _, p_filesz = struct.unpack_from(
            "<IIIII", data, e_phoff + i * e_phentsize)
        if p_type != 2:      # PT_DYNAMIC
            continue
        for off in range(p_offset, p_offset + p_filesz, 8):
            tag, val = struct.unpack_from("<iI", data, off)
            if tag == 0x6FFFFFFB:     # DT_FLAGS_1
                struct.pack_into("<iI", data, off, tag, val & ~0x08000000)
                return bytes(data), val
    sys.exit("DT_FLAGS_1 not found")


OUTER_SH = r"""
mkdir -p /w /r
mount -t tmpfs t /w
mkdir -p /w/u /w/k
mount -t overlay o -o lowerdir=/lower,upperdir=/w/u,workdir=/w/k /r || exit 3
mount -t proc proc /r/proc
mount -t tmpfs tmpfs /r/tmp
mkdir -p /r/tmp/x /r/tmp/usb /r/mnt/bsppart
[ -d /bsppart/bsp ] && mount --bind /bsppart /r/mnt/bsppart
cp /b/stage/micomservice.so /b/stage/libhal_ucom.so /b/stage/drive.py /r/tmp/x/
for arm in $(cat /b/stage/arms); do
  umount /r/proc/cmdline 2>/dev/null
  mount --bind /b/stage/cmdline.$arm /r/proc/cmdline
  cp /b/stage/fw.$arm /r/tmp/usb/zerowatt.bin
  rm -f /r/tmp/ucom.log
  # No shell from the image is used; drive.py adds LD_PRELOAD itself.
  UCOM_LOG=/tmp/ucom.log UCOM_VERSION=@VER@ \
  LD_LIBRARY_PATH=/tmp/x:/mnt/bsppart/bsp/lib:/mnt/bsppart/bsp/usr/lib \
  chroot /r /usr/bin/python3 -I /tmp/x/drive.py /tmp/x/micomservice.so \
    "$(cat /b/stage/payload.$arm)" $(cat /b/stage/setter.$arm) > /b/out/$arm.stdout 2>&1
  echo "exit=$?" >> /b/out/$arm.stdout
  cp /r/tmp/ucom.log /b/out/$arm.log 2>/dev/null
done
"""


def stub_bytes():
    with open(os.path.join(HERE, "libhal_ucom.so.b64")) as f:
        data = base64.b64decode(f.read())
    if hashlib.sha256(data).hexdigest() != STUB_SHA256:
        sys.exit("libhal_ucom.so.b64 does not match the expected SHA-256")
    return data


def analyse(name, log, stdout):
    lines = log.splitlines()
    fopen_fw = [l for l in lines if l.startswith("FOPEN " + FW_PATH)]
    vread = [i for i, l in enumerate(lines) if l.startswith("UCOM read cmd=0xa4")]
    writes = [l for l in lines if l.startswith("UCOM write")]
    after_ver = [l for i, l in enumerate(lines)
                 if l.startswith("UCOM write") and vread and i > vread[0]]
    boot_hex = " ".join("%02x" % b for b in BOOT_MARKER)
    rom1_hex = " ".join("%02x" % b for b in ROM1_MARKER)
    boot = [l for l in writes if boot_hex in l]
    rom1 = [l for l in writes if rom1_hex in l]
    replies = [l for l in lines if l.startswith("REPLY ")]
    reply = json.loads(replies[-1][6:]) if replies else {}
    keylog = [l for l in lines if l.startswith("LOG ") and any(k in l for k in (
        "usbPath", "Original version", "version to update", "forced update",
        "version compare", "same version", "CRC Fail", "Cannot convert",
        "convert OK", "binary Size", "Download Mode", "Boot Area", "ROM1 Area",
        "Flash Verify", "Erase, Copy", "zerowatt micom Update", "Update completed",
        "Update failed"))]
    facts = {
        "file opened": bool(fopen_fw),
        "write frames": len(writes),
        "write frames after version read": len(after_ver),
        "frames with boot marker": len(boot),
        "frames with ROM1 marker": len(rom1),
        "reply": reply,
    }
    if name in ("flash", "older-forced"):
        ok = (bool(fopen_fw) and boot and rom1 and reply.get("returnValue") is True
              and reply.get("updated") is True)
    elif name == "no-model-flag":
        ok = (not fopen_fw and not writes and reply.get("returnValue") is True
              and reply.get("updated") is False)
    elif name == "bad-checksum":
        ok = (bool(fopen_fw) and not after_ver and reply.get("returnValue") is False
              and any("CRC Fail" in l for l in keylog))
    else:   # older-refused
        ok = (bool(fopen_fw) and not after_ver and reply.get("updated") is False
              and any("version compare : NG" in l for l in keylog))
    return bool(ok), facts, keylog, boot[:1] + rom1[:1]


def main():
    ap = argparse.ArgumentParser(
        description="Emulate the shipped micomservice Zerowatt-micom update path with a "
                    "stand-in UCOM device and record the frames written for a "
                    "caller-supplied firmware file.")
    ap.add_argument("--rootfs", required=True,
                    help="extracted firmware root filesystem (contains %s); only read" % BINARY)
    ap.add_argument("--bsppart", required=True,
                    help="extracted bsppart.pak of the same firmware (contains bsp/usr/lib, "
                         "the vendor HAL libraries micomservice links); only read")
    ap.add_argument("--scenario", choices=tuple(SCENARIOS) + ("all",), default="all")
    ap.add_argument("--docker", default="docker", help="docker CLI (default: docker)")
    ap.add_argument("--image", default="busybox",
                    help="linux/arm/v7 helper image with busybox mount/chroot (default: busybox)")
    ap.add_argument("--logs", help="directory to keep the per-scenario stand-in logs")
    args = ap.parse_args()

    binary = os.path.join(args.rootfs, BINARY)
    if not os.path.isfile(binary):
        sys.exit("not found: %s" % binary)
    with open(binary, "rb") as f:
        raw = f.read()
    print("micomservice sha256 %s  md5 %s" % (hashlib.sha256(raw).hexdigest(),
                                             hashlib.md5(raw).hexdigest()))
    for ver in ("etc/version", "etc/os-release"):
        p = os.path.join(args.rootfs, ver)
        if os.path.isfile(p):
            with open(p, errors="replace") as f:
                head = [l.strip() for l in f if "VERSION" in l or "BUILD" in l][:3]
            if head:
                print("%s: %s" % (ver, "; ".join(head)))
    patched, flags1 = clear_df1_pie(raw)
    mech, token = model_flag_mechanism(raw)
    if mech == "cmdline":
        print("model flag: /proc/cmdline token %r (mw_Get_IsSupportZerowatt)" % token)
    else:
        print("model flag: device profile; armed with the shipped "
              "Controller::setIsSupportZerowattFlag(bool)")

    names = tuple(SCENARIOS) if args.scenario == "all" else (args.scenario,)
    work = tempfile.mkdtemp(prefix="micom-flash-")
    try:
        stage, out = os.path.join(work, "stage"), os.path.join(work, "out")
        os.makedirs(stage)
        os.makedirs(out)
        with open(os.path.join(stage, "micomservice.so"), "wb") as f:
            f.write(patched)
        with open(os.path.join(stage, "libhal_ucom.so"), "wb") as f:
            f.write(stub_bytes())
        shutil.copy(os.path.join(HERE, "drive.py"), os.path.join(stage, "drive.py"))
        with open(os.path.join(stage, "arms"), "w") as f:
            f.write("\n".join(names) + "\n")
        for n in names:
            armed, version, force, corrupt = SCENARIOS[n]
            with open(os.path.join(stage, "cmdline." + n), "w") as f:
                f.write(CMDLINE + (" " + token if armed and mech == "cmdline" else "") + "\n")
            with open(os.path.join(stage, "setter." + n), "w") as f:
                f.write(("1" if armed else "0") if mech == "setter" else "")
            with open(os.path.join(stage, "fw." + n), "wb") as f:
                f.write(firmware(version, corrupt))
            with open(os.path.join(stage, "payload." + n), "w") as f:
                f.write(json.dumps({"chipname": "zerowatt-micom", "filepath": FW_PATH,
                                    "forceupdate": force}, separators=(",", ":")))
        with open(os.path.join(work, "outer.sh"), "w") as f:
            f.write(OUTER_SH.replace("@VER@", DEVICE_VERSION))
        print("DT_FLAGS_1 0x%08x -> 0x%08x in the loaded copy (DF_1_PIE cleared)"
              % (flags1, flags1 & ~0x08000000))
        cmd = [args.docker, "run", "--rm", "--platform", "linux/arm/v7", "--privileged",
               "-v", os.path.abspath(args.rootfs) + ":/lower:ro",
               "-v", os.path.abspath(args.bsppart) + ":/bsppart:ro", "-v", work + ":/b",
               args.image, "sh", "/b/outer.sh"]
        r = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                           timeout=600)
        if r.returncode:
            print(r.stdout.decode(errors="replace"))
        results = {}
        for n in names:
            def read(suffix):
                p = os.path.join(out, n + suffix)
                return open(p, errors="replace").read() if os.path.exists(p) else ""
            log, stdout = read(".log"), read(".stdout")
            ok, facts, keylog, sample = analyse(n, log, stdout)
            if not log:
                ok = False
            results[n] = ok
            print("=== scenario: %s" % n)
            print("  payload  %s" % read_payload(stage, n))
            for l in keylog:
                print("  " + l)
            for l in sample:
                print("  frame " + l)
            for k, v in facts.items():
                print("  %-34s %s" % (k, json.dumps(v) if isinstance(v, dict) else v))
            if not log:
                print("  (no stand-in log - driver output follows)")
                print("  " + stdout.replace("\n", "\n  "))
            print("  %s" % ("PASS" if ok else "FAIL"))
        if args.logs:
            os.makedirs(args.logs, exist_ok=True)
            for f in os.listdir(out):
                shutil.copy(os.path.join(out, f), os.path.join(args.logs, f))
        print("=== summary")
        for n, ok in results.items():
            print("  %-14s %s" % (n, "PASS" if ok else "FAIL"))
        return 0 if all(results.values()) else 1
    finally:
        shutil.rmtree(work, ignore_errors=True)


def read_payload(stage, n):
    with open(os.path.join(stage, "payload." + n)) as f:
        return f.read()


if __name__ == "__main__":
    sys.exit(main())
