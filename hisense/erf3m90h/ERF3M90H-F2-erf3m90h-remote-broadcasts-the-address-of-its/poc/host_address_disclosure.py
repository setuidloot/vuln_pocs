#!/usr/bin/env python3
"""Proof of concept for ERF3M90H-F2: an ERF3M90H remote broadcasts the Bluetooth
address of the host it is paired to, in the clear, to any receiver in range.

Listens with an nRF Sniffer dongle and prints the paired host's address. It
transmits nothing to the remote, never connects, and needs no address known in
advance: the remote is recognised by what it broadcasts.

The remote gives the address away two separate ways, and this script reads both.

  1. `ADV_IND` carries a manufacturer-specific field, company `0x000D`, whose
     first six bytes are the host's address followed by `ERF3M90` in ASCII. The
     address is stored most significant byte first, the order an address is
     written in, which is the reverse of the order Bluetooth puts addresses on
     the air.
  2. `ADV_DIRECT_IND` names the same address in its InitA field, the ordinary
     air order, least significant byte first.

The remote alternates between two manufacturer payloads. One carries the host
address as above. The other carries only `ERF3M90ADV` in ASCII, with no address
and no Appearance record. This script reports which one it saw.

Sniffer mode requires an nRF52840 dongle or development kit running the nRF
Sniffer for Bluetooth LE firmware. Connectivity mode requires the pc-ble-driver
connectivity firmware, which is a different image. No address is compiled in.
"""

from __future__ import annotations

import argparse
import struct
import sys
import time

import serial

# nRF Sniffer host protocol.
SLIP_START = 0xAB
SLIP_END = 0xBC
SLIP_ESC = 0xCD
SLIP_ESC_START = 0xAC
SLIP_ESC_END = 0xBD
SLIP_ESC_ESC = 0xCE

REQ_FOLLOW = 0x00
REQ_SCAN_CONT = 0x05

EVENT_PACKET_ADV = 0x02

HEADER_LEN = 6      # u16 payload_len, u8 protover, u16 counter, u8 id
METADATA_LEN = 10   # len byte, flags, channel, rssi, u16 event counter, u32 time

# Advertising PDU types, the low nibble of the PDU header.
ADV_IND = 0x00
ADV_DIRECT_IND = 0x01

# The remote's manufacturer-specific field.
COMPANY_ID = 0x000D
MODEL_TAG = b"ERF3M90"
# The second variant, which carries no address.
SHORT_BODY = b"ERF3M90ADV"

AD_FLAGS = 0x01
AD_UUID16_COMPLETE = 0x03
AD_APPEARANCE = 0x19
AD_MANUFACTURER = 0xFF

VERBOSE = 0


def vsay(level: int, msg: str) -> None:
    if VERBOSE >= level:
        print(f"  | {msg}", flush=True)


def mac_air(raw: bytes) -> str:
    """Format six bytes that arrived in Bluetooth air order, least first."""
    return ":".join(f"{b:02X}" for b in raw[::-1])


def mac_written(raw: bytes) -> str:
    """Format six bytes that are already in the order an address is written."""
    return ":".join(f"{b:02X}" for b in raw)


def slip_encode(data: bytes) -> bytes:
    out = bytearray([SLIP_START])
    for b in data:
        if b == SLIP_START:
            out += bytes([SLIP_ESC, SLIP_ESC_START])
        elif b == SLIP_END:
            out += bytes([SLIP_ESC, SLIP_ESC_END])
        elif b == SLIP_ESC:
            out += bytes([SLIP_ESC, SLIP_ESC_ESC])
        else:
            out.append(b)
    out.append(SLIP_END)
    return bytes(out)


def slip_decode(buf: bytearray) -> list[bytes]:
    """Pull complete frames out of buf, consuming them."""
    frames = []
    while True:
        try:
            start = buf.index(SLIP_START)
            end = buf.index(SLIP_END, start + 1)
        except ValueError:
            if len(buf) > 65536:
                del buf[:-4096]
            return frames
        raw = bytes(buf[start + 1:end])
        del buf[:end + 1]
        out = bytearray()
        esc = False
        for b in raw:
            if esc:
                out.append({SLIP_ESC_START: SLIP_START,
                            SLIP_ESC_END: SLIP_END,
                            SLIP_ESC_ESC: SLIP_ESC}.get(b, b))
                esc = False
            elif b == SLIP_ESC:
                esc = True
            else:
                out.append(b)
        frames.append(bytes(out))


class Sniffer:
    """The dongle. Only control frames go out, and only to the dongle itself."""

    def __init__(self, port: str, baud: int = 1000000) -> None:
        vsay(1, f"opening {port} at {baud} baud")
        self.ser = serial.Serial(port, baud, timeout=0.05)
        self.ser.dtr = False
        self.ser.rts = False
        self.buf = bytearray()
        self.counter = 0

    def close(self) -> None:
        try:
            self.ser.close()
        except Exception:
            pass

    def send(self, pkt_id: int, payload: bytes = b"") -> None:
        self.counter = (self.counter + 1) & 0xFFFF
        hdr = struct.pack("<BBBHB", HEADER_LEN, len(payload), 3,
                          self.counter, pkt_id)
        self.ser.write(slip_encode(hdr + payload))
        self.ser.flush()

    def scan(self) -> None:
        """Report every advertisement the dongle hears."""
        self.send(REQ_SCAN_CONT)

    def follow(self, addr: str, addr_type: int = 0) -> None:
        raw = bytes(int(x, 16) for x in addr.split(":"))[::-1]
        vsay(1, f"following {addr}")
        self.send(REQ_FOLLOW, raw + bytes([addr_type, 0, 1, 0]))

    def read_frames(self) -> list[bytes]:
        data = self.ser.read(4096)
        if data:
            self.buf += data
        return slip_decode(self.buf)


def parse_ad(data: bytes) -> list[tuple[int, bytes]]:
    """Split an advertising payload into its length-type-value records."""
    out = []
    i = 0
    while i < len(data):
        n = data[i]
        if n == 0 or i + 1 + n > len(data):
            break
        out.append((data[i + 1], data[i + 2:i + 1 + n]))
        i += 1 + n
    return out


def host_from_manufacturer(records: list[tuple[int, bytes]]):
    """Return (host address bytes, tail) from the manufacturer field, or None.

    One variant is company 0x000D followed by six address bytes and then
    `ERF3M90`. The other carries `ERF3M90ADV` and no address.
    """
    for kind, value in records:
        if kind != AD_MANUFACTURER or len(value) < 2:
            continue
        company = int.from_bytes(value[:2], "little")
        if company != COMPANY_ID:
            vsay(2, f"manufacturer field from company 0x{company:04x}, ignoring")
            continue
        body = value[2:]
        if body.startswith(SHORT_BODY) or body.startswith(MODEL_TAG):
            return None, body
        if len(body) >= 6 + len(MODEL_TAG) and body[6:6 + len(MODEL_TAG)] == MODEL_TAG:
            return body[:6], body[6:]
        vsay(1, f"company 0x{COMPANY_ID:04x} field in an unknown shape: "
                f"{body.hex(' ')}")
    return None, None


class Watcher:
    def __init__(self, target: str | None) -> None:
        self.target = target.upper() if target else None
        self.remotes: dict[str, dict] = {}
        self.adv_seen = 0
        self.direct_seen = 0

    def note(self, remote: str) -> dict:
        return self.remotes.setdefault(remote, {
            "from_manufacturer": None,
            "from_direct": None,
            "short_variant": None,
            "adv_ind": 0,
            "adv_direct_ind": 0,
            "rssi": None,
        })

    def handle(self, frame: bytes) -> None:
        if len(frame) < HEADER_LEN:
            return
        plen, _ver, _ctr, pid = struct.unpack_from("<HBHB", frame)
        payload = frame[HEADER_LEN:HEADER_LEN + plen]
        if pid != EVENT_PACKET_ADV or len(payload) < METADATA_LEN + 4:
            return
        flags, channel, rssi = payload[1], payload[2], payload[3]
        ble = payload[METADATA_LEN:]
        if not flags & 0x01:
            vsay(2, "CRC bad, dropping")
            return
        # Access address 4 B, then the advertising PDU. This firmware reports
        # the PDU length as a 16-bit field, so its header is three bytes.
        if len(ble) < 4 + 3:
            return
        pdu = ble[4:]
        kind = pdu[0] & 0x0F
        length = struct.unpack_from("<H", pdu, 1)[0]
        body = pdu[3:3 + length]
        if len(body) < 6:
            return

        remote = mac_air(body[:6])
        if self.target and remote != self.target:
            return

        if kind == ADV_DIRECT_IND and len(body) >= 12:
            self.direct_seen += 1
            seen = self.note(remote)
            seen["adv_direct_ind"] += 1
            seen["rssi"] = -rssi
            host = mac_air(body[6:12])
            if seen["from_direct"] != host:
                seen["from_direct"] = host
                print(f"  ch{channel} -{rssi} dBm  ADV_DIRECT_IND from {remote} "
                      f"names {host}")
            return

        if kind != ADV_IND:
            return
        self.adv_seen += 1
        records = parse_ad(body[6:])
        vsay(2, f"ADV_IND from {remote}: "
                + " ".join(f"0x{t:02x}={v.hex()}" for t, v in records))
        addr, tail = host_from_manufacturer(records)
        if addr is None and tail is None:
            return
        seen = self.note(remote)
        seen["adv_ind"] += 1
        seen["rssi"] = -rssi
        if addr is None:
            text = tail.decode("ascii", "replace")
            if seen["short_variant"] != text:
                seen["short_variant"] = text
                print(f"  ch{channel} -{rssi} dBm  ADV_IND from {remote} "
                      f"carries '{text}', the variant with no address")
            return
        host = mac_written(addr)
        if seen["from_manufacturer"] != host:
            seen["from_manufacturer"] = host
            print(f"  ch{channel} -{rssi} dBm  ADV_IND from {remote} "
                  f"publishes {host}")


class ConnectivityScanner:
    """Read the manufacturer field with the pc-ble-driver connectivity firmware.

    This path sees `ADV_IND` only. The SoftDevice reports directed advertising
    through a `direct_addr` field that `pc_ble_driver_py` drops before the
    observer callback, so the `ADV_DIRECT_IND` half of the finding needs the
    sniffer firmware. The manufacturer field alone carries the host address, so
    this path still shows the disclosure.
    """

    def __init__(self, port: str, watcher: "Watcher") -> None:
        from pc_ble_driver_py import config
        config.__conn_ic_id__ = "NRF52"
        from pc_ble_driver_py.ble_driver import (BLEDriver, BLEDriverObserver,
                                                 BLEGapScanParams, BLEAdvData)
        self.types = BLEAdvData.Types
        self.watcher = watcher
        self.scan_params = BLEGapScanParams
        outer = self

        class Observer(BLEDriverObserver):
            def on_gap_evt_adv_report(self, ble_driver, conn_handle, peer_addr,
                                      rssi, adv_type, adv_data):
                outer.report(peer_addr, rssi, adv_type, adv_data)

        self.driver = BLEDriver(serial_port=port, baud_rate=1000000)
        self.observer = Observer()
        self.driver.observer_register(self.observer)

    def report(self, peer_addr, rssi, adv_type, adv_data) -> None:
        remote = ":".join(f"{b:02X}" for b in peer_addr.addr)
        if self.watcher.target and remote != self.watcher.target:
            return
        records = getattr(adv_data, "records", {}) or {}
        value = records.get(self.types.manufacturer_specific_data)
        vsay(2, f"adv {remote} type={adv_type} "
                + " ".join(f"{k}={bytes(v).hex()}" for k, v in records.items()))
        if value is None:
            return
        addr, tail = host_from_manufacturer([(AD_MANUFACTURER, bytes(value))])
        if addr is None and tail is None:
            return
        # Only count this remote's packets, not every advertiser in range.
        self.watcher.adv_seen += 1
        seen = self.watcher.note(remote)
        seen["adv_ind"] += 1
        # The SoftDevice reports RSSI as a negative number already.
        seen["rssi"] = rssi
        if addr is None:
            text = tail.decode("ascii", "replace")
            if seen["short_variant"] != text:
                seen["short_variant"] = text
                print(f"  {rssi} dBm  ADV_IND from {remote} carries "
                      f"'{text}', the variant with no address")
            return
        host = mac_written(addr)
        if seen["from_manufacturer"] != host:
            seen["from_manufacturer"] = host
            print(f"  {rssi} dBm  ADV_IND from {remote} publishes {host}")

    def run(self, seconds: float) -> None:
        self.driver.open()
        self.driver.ble_enable()
        self.driver.ble_gap_scan_start(
            scan_params=self.scan_params(interval_ms=100, window_ms=100,
                                         timeout_s=int(seconds) + 5))
        deadline = time.time() + seconds
        try:
            while time.time() < deadline:
                time.sleep(0.05)
        finally:
            try:
                self.driver.ble_gap_scan_stop()
            except Exception:
                pass
            try:
                self.driver.close()
            except Exception:
                pass


def main() -> int:
    global VERBOSE
    ap = argparse.ArgumentParser(
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--mode", choices=["sniffer", "connectivity"],
                    default="sniffer",
                    help="sniffer reads ADV_IND and ADV_DIRECT_IND with the nRF "
                         "Sniffer firmware. connectivity reads ADV_IND only, "
                         "with the pc-ble-driver connectivity firmware")
    ap.add_argument("--port", required=True,
                    help="serial port of the dongle")
    ap.add_argument("--baud", type=int, default=1000000)
    ap.add_argument("--target", default=None,
                    help="only report this remote. Omit it to report every "
                         "ERF3M90H in range, which is the point: nothing has to "
                         "be known in advance")
    ap.add_argument("--seconds", type=float, default=60,
                    help="how long to listen")
    ap.add_argument("-v", "--verbose", action="count", default=0)
    args = ap.parse_args()

    VERBOSE = args.verbose

    watcher = Watcher(args.target)
    print(f"listening on {args.port} for {args.seconds:.0f}s in {args.mode} "
          "mode. Nothing is sent to the remote.")
    if args.mode == "connectivity":
        print("  This mode sees ADV_IND only, so it reads the manufacturer "
              "field and not the InitA of ADV_DIRECT_IND.")
    print("")

    if args.mode == "connectivity":
        try:
            ConnectivityScanner(args.port, watcher).run(args.seconds)
        except KeyboardInterrupt:
            print("")
            print("  stopped early")
        except Exception as exc:
            print(f"  {args.port} failed: {type(exc).__name__}: {exc}")
            return 1
        return summary(watcher)

    sniffer = Sniffer(args.port, args.baud)
    try:
        sniffer.scan()
        time.sleep(0.2)
        if args.target:
            sniffer.follow(args.target)
        start = time.time()
        while time.time() - start < args.seconds:
            for frame in sniffer.read_frames():
                watcher.handle(frame)
    except KeyboardInterrupt:
        print("")
        print("  stopped early")
    finally:
        sniffer.close()

    return summary(watcher)


def summary(watcher: "Watcher") -> int:
    print("")
    print("=== result ===")
    print(f"  {watcher.adv_seen} ADV_IND and {watcher.direct_seen} "
          f"ADV_DIRECT_IND packets matched")
    if not watcher.remotes:
        print("")
        print("  No ERF3M90H advertisement was heard. The remote advertises "
              "for about 7.7 s after a key press and is silent between "
              "presses, so press a key and listen again while it is "
              "awake.")
        print("  If it still says nothing, check that the dongle runs the "
              "firmware this mode needs.")
        return 3

    paired = 0
    for remote, seen in sorted(watcher.remotes.items()):
        print("")
        print(f"  remote            {remote}  at {seen['rssi']} dBm")
        print(f"  ADV_IND           {seen['adv_ind']}")
        print(f"  ADV_DIRECT_IND    {seen['adv_direct_ind']}")
        if seen["from_manufacturer"]:
            paired += 1
            print(f"  paired host       {seen['from_manufacturer']}"
                  "   read from the manufacturer-specific field")
        if seen["from_direct"]:
            print(f"  paired host       {seen['from_direct']}"
                  "   read from the InitA field of ADV_DIRECT_IND")
        if (seen["from_manufacturer"] and seen["from_direct"]
                and seen["from_manufacturer"] != seen["from_direct"]):
            print("  the two sources disagree, which is worth looking into")
        if seen["short_variant"]:
            print(f"  other variant     '{seen['short_variant']}', carrying no "
                  "address")

    print("")
    if paired:
        print("  The address above was never supplied to this script. It was "
              "read off the air from a remote nobody touched, with no "
              "connection and no pairing.")
        print("  It is the value the remote treats as the only credential for "
              "replacing its bond.")
        return 0
    print("  A remote was heard, but no advertisement carried a host address. "
          "It sent only the short variant while this script was listening.")
    return 3


if __name__ == "__main__":
    sys.exit(main())
