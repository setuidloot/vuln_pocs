#!/usr/bin/env python3
"""Proof of concept for ERF3M90H-F3: uploads an unsigned firmware image to an
ERF3M90H remote.

Connects presenting the address of the host the remote is bonded to, encrypts
the link, and drives the whole update path on handle 0x4F:

  1. 5C 82 00 and 5C 83 00, to record the running version and check the battery
     threshold the dispatcher at 0x00DC04 applies.
  2. 5C F0 with the two-byte constant taken from the image's own offset 0x14,
     four bytes nothing reads, and the size in 128-byte units. The handler at
     0x00DB50 replies 5C F8, erases the bank and opens the session.
  3. 5C F1 with a 16-bit index and exactly 16 bytes, repeated for every block in
     order from 0. The handler at 0x00DABC writes each one to
     0x040000 + bank + index * 0x10 and replies 5C F0.
  4. 5C 84, which makes 0x00DA24 set the persistent boot flag.
  5. A reconnect, to read the version back from both the update interface and
     the Software Revision characteristic.

Nothing signs or digests the image. The only gates are the two-byte constant,
which is present in the shipping firmware, a block count bound, a size bound,
and a length word the firmware reads back out of the image it just stored.

By default the uploaded image is the supplied one with every copy of V1.07
replaced by V9.99, the same length, so a successful install shows up as a
changed version string on a remote that is otherwise untouched. Pass
--set-version "" to upload an image unchanged.

This script replaces the firmware on the remote. The upload targets 0x040000
and never touches the running image at 0x000000, so an incomplete or refused
upload leaves the remote as it was. The activate step is different: it sets a
boot flag in the non-volatile record store, and if the boot ROM then selects a
bank whose image does not run, the remote does not come back. The mask ROM that
makes that choice has never been read. Recovery would need the flash reprogrammed
over the SWire pads. The script refuses to write anything without
--confirm-install, and --no-activate uploads the blocks while leaving the boot
flag alone.

Requires an nRF52840 dongle running pc-ble-driver connectivity firmware.
Addresses are supplied on the command line; none are compiled in.
"""


from __future__ import annotations

import argparse
import sys
import time
from queue import Empty, Queue

from pc_ble_driver_py import config

config.__conn_ic_id__ = "NRF52"

from pc_ble_driver_py.ble_driver import (  # noqa: E402
    BLEConfig,
    BLEConfigConnGatt,
    BLEDriver,
    BLEDriverObserver,
    BLEGapAddr,
    BLEGapConnParams,
    BLEGapIOCaps,
    BLEGapScanParams,
    BLEGapSecKDist,
    BLEGapSecParams,
    BLEGapSecStatus,
    BLEGattcWriteParams,
    BLEGattExecWriteFlag,
    BLEGattWriteOperation,
)

CFG_TAG = 1
TARGET = None  # set from --target

H_NAME = 0x0003  # Device Name, read to prove the remote still answers
H_ATVV_CMD = 0x001F
H_ATVV_AUDIO = 0x0021
H_ATVV_CTL = 0x0024
H_HID_OUT_5E = 0x004C
H_HID_OUT_5F = 0x004F
H_VENDOR_7E61 = 0x0053

ATT_MTU = 247

# The remote requests exactly these and retries three times. They are granted
# in on_gap_evt_conn_param_update_request, not used for the CONNECT_IND: the
# firmware only tests them on the update path, and dictating latency 79 at link
# setup gets the connection dropped with 0x3E before the first event.
CONNECT_MIN_INTERVAL_MS = 15
CONNECT_MAX_INTERVAL_MS = 30
CONNECT_LATENCY = 0
CONNECT_TIMEOUT_MS = 6000
CONNECT_SETTLE_S = 0.2

# The link looks up until the 6 s supervision timeout expires, so any wait that
# is meant to tell a running remote from a stopped one must exceed it.
SUPERVISION_TIMEOUT_S = 6.0

VERBOSE = 0

GAP_ROLES = {0x01: "central", 0x02: "peripheral"}
HVX_TYPES = {0x01: "notification", 0x02: "indication"}

HANDLES = {
    H_NAME: "Device Name",
    H_ATVV_CMD: "ATVV.cmd",
    H_ATVV_AUDIO: "ATVV.audio",
    H_ATVV_CTL: "ATVV.ctl",
    H_HID_OUT_5E: "HID output report 0x5E",
    H_HID_OUT_5F: "HID output report 0x5F",
    H_VENDOR_7E61: "vendor 0x7E61",
}


def hname(handle: int) -> str:
    name = HANDLES.get(handle)
    return f"0x{handle:04x}" + (f" {name}" if name else "")


def hexdump(data: bytes, width: int = 16) -> str:
    rows = []
    for off in range(0, len(data), width):
        chunk = data[off:off + width]
        text = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
        rows.append(f"           {off:04x}  {chunk.hex(' '):<{width * 3}} {text}")
    return "\n".join(rows)


class Remote(BLEDriverObserver):
    """A central that presents the bonded host's address and speaks ATT."""

    def __init__(self, port: str, baud: int = 1000000,
                 att_mtu: int = ATT_MTU) -> None:
        self.port = port
        self.att_mtu = att_mtu
        self.read_mark = 0   # how far collect() has consumed self.replies
        self.driver = BLEDriver(serial_port=port, baud_rate=baud)
        self.driver.observer_register(self)
        self.conn_handle: int | None = None
        self.peer: BLEGapAddr | None = None
        self.events: Queue = Queue()
        self.mtu = 23
        self.notifications: list[tuple[int, bytes]] = []
        self.t0 = 0.0

    # -- lifecycle ---------------------------------------------------------

    def open(self) -> None:
        self.vsay(1, f"opening {self.port}")
        self.driver.open()
        cfg = BLEConfigConnGatt()
        cfg.att_mtu = self.att_mtu
        cfg.conn_cfg_tag = CFG_TAG
        self.driver.ble_cfg_set(BLEConfig.conn_gatt, cfg)
        self.driver.ble_enable()
        self.vsay(1, f"stack enabled, conn_gatt att_mtu={self.att_mtu} tag={CFG_TAG}")

    def close(self) -> None:
        if self.conn_handle is not None:
            self.vsay(1, f"disconnecting handle {self.conn_handle}")
            try:
                self.driver.ble_gap_disconnect(self.conn_handle)
                time.sleep(0.3)
            except Exception as exc:
                self.vsay(1, f"disconnect failed: {exc}")
        try:
            self.driver.close()
        except Exception as exc:
            self.vsay(1, f"driver close failed: {exc}")

    def elapsed(self) -> float:
        return time.time() - self.t0 if self.t0 else 0.0

    def say(self, msg: str) -> None:
        print(f"{self.elapsed():7.3f}s  {msg}", flush=True)

    def vsay(self, level: int, msg: str) -> None:
        if VERBOSE >= level:
            print(f"{self.elapsed():7.3f}s  | {msg}", flush=True)

    def put(self, event: str, value=None) -> None:
        self.vsay(2, f"queue += {event} {value!r}")
        self.events.put((event, value))

    # -- driver events -----------------------------------------------------

    def on_gap_evt_adv_report(self, ble_driver, conn_handle, peer_addr, rssi,
                              adv_type, adv_data):
        addr = _addr(peer_addr)
        mine = addr == TARGET
        if VERBOSE >= 2 or (VERBOSE >= 1 and mine):
            records = getattr(adv_data, "records", {}) or {}
            fields = " ".join(
                f"{k}={bytes(v).hex()}" for k, v in records.items()
            ) if VERBOSE >= 2 else ""
            self.vsay(1, f"adv {addr} type={adv_type} rssi=-{rssi}"
                         f"{' <- TARGET' if mine else ''} {fields}".rstrip())
        if self.peer is None and mine:
            self.peer = peer_addr
            self.vsay(1, f"latched peer {addr} (type={peer_addr.addr_type})")

    def on_gap_evt_connected(self, ble_driver, conn_handle, peer_addr, role,
                             conn_params):
        self.conn_handle = conn_handle
        self.vsay(1, f"CONNECT_IND handle={conn_handle} peer={_addr(peer_addr)} "
                     f"role={GAP_ROLES.get(role, role)} "
                     f"interval={conn_params.max_conn_interval_ms}ms "
                     f"latency={conn_params.slave_latency} "
                     f"timeout={conn_params.conn_sup_timeout_ms}ms")
        self.put("connected", conn_handle)

    def on_gap_evt_disconnected(self, ble_driver, conn_handle, reason):
        self.conn_handle = None
        self.say(f"disconnected by peer: {reason}")
        text = str(reason)
        if "remote_user_terminated" in text:
            if self.elapsed() >= 4.0:
                self.vsay(1, "0x13 at about 5 s: the remote terminates when "
                             "encryption has not completed")
            else:
                self.vsay(1, f"0x13 at {self.elapsed():.3f}s: too early for that "
                             "timer, so the firmware terminated on purpose")
        elif "failed_to_be_established" in text:
            self.vsay(1, "0x3E: the link never came up. The remote never answered "
                         "our CONNECT_IND, so nothing in the GATT flow ran")
        elif "conn_interval_unacceptable" in text:
            self.vsay(1, "0x3B: the remote rejected the connection interval")
        self.put("disconnected", reason)

    def on_gap_evt_sec_params_request(self, ble_driver, conn_handle, peer_params):
        if VERBOSE >= 1 and peer_params is not None:
            self.vsay(1, f"peer sec params bond={peer_params.bond} "
                         f"mitm={peer_params.mitm} lesc={peer_params.lesc} "
                         f"io_caps={peer_params.io_caps} "
                         f"keys={peer_params.min_key_size}-{peer_params.max_key_size}")
        self.put("sec_params_request")

    def on_gap_evt_auth_status(self, ble_driver, conn_handle, error_src, bonded,
                               sm1_levels, sm2_levels, kdist_own, kdist_peer,
                               auth_status=None):
        self.vsay(1, f"auth_status err_src={error_src} sm1={sm1_levels} "
                     f"sm2={sm2_levels} kdist_own={kdist_own} kdist_peer={kdist_peer}")
        self.put("auth_status", (bonded, auth_status))

    def on_gap_evt_conn_sec_update(self, ble_driver, conn_handle, conn_sec):
        self.vsay(1, "link encrypted; the termination timer is cancelled")
        self.put("conn_sec", conn_sec)

    def on_gap_evt_conn_param_update_request(self, ble_driver, conn_handle,
                                             conn_params):
        # Grant verbatim: the firmware tests interval == 9 and latency == 0x4f
        # before accepting them.
        self.say(
            f"conn param request {conn_params.min_conn_interval_ms}-"
            f"{conn_params.max_conn_interval_ms}ms latency="
            f"{conn_params.slave_latency} timeout={conn_params.conn_sup_timeout_ms}ms"
            " -> granting"
        )
        try:
            self.driver.ble_gap_conn_param_update(conn_handle, conn_params)
        except Exception as exc:
            self.say(f"conn param update failed: {exc}")

    def on_gap_evt_conn_param_update(self, ble_driver, conn_handle, conn_params):
        self.say(
            f"conn params now {conn_params.max_conn_interval_ms}ms "
            f"latency={conn_params.slave_latency}"
        )

    def on_gattc_evt_exchange_mtu_rsp(self, ble_driver, conn_handle, status, att_mtu):
        self.mtu = att_mtu
        self.say(f"ATT MTU = {att_mtu}, longest single write {att_mtu - 3} bytes")
        self.put("mtu", att_mtu)

    def on_gatts_evt_exchange_mtu_request(self, ble_driver, conn_handle, client_mtu):
        self.say(f"peer requests MTU {client_mtu}")
        for reply in dict.fromkeys([min(client_mtu, self.att_mtu), 23]):
            try:
                self.driver.ble_gatts_exchange_mtu_reply(conn_handle, reply)
                break
            except Exception:
                continue
        else:
            self.say("could not answer the MTU request")
            return
        self.mtu = max(self.mtu, min(client_mtu, self.att_mtu))
        self.say(f"ATT MTU = {self.mtu} (peer-initiated)")
        self.put("mtu", self.mtu)

    def on_gap_evt_data_length_update_request(self, ble_driver, conn_handle,
                                              data_length_params):
        self.vsay(1, "data length update request -> accepting defaults")
        try:
            self.driver.ble_gap_data_length_update(conn_handle, None, None)
        except Exception as exc:
            self.vsay(1, f"data length update failed: {exc}")

    def on_gattc_evt_write_rsp(self, ble_driver, conn_handle, status, error_handle,
                               attr_handle, write_op, offset, data):
        self.vsay(1, f"write_rsp {hname(attr_handle)} status={status} "
                     f"op={write_op} err_handle=0x{error_handle:04x}")
        self.put("write_rsp", (attr_handle, str(status)))

    def on_gattc_evt_read_rsp(self, ble_driver, conn_handle, status, error_handle,
                              attr_handle, offset, data):
        self.put("read_rsp", (attr_handle, str(status), bytes(data or b"")))

    def on_gattc_evt_hvx(self, ble_driver, conn_handle, status, error_handle,
                         attr_handle, hvx_type, data):
        payload = bytes(data)
        self.notifications.append((attr_handle, payload))
        self.say(f"notify {hname(attr_handle)} {payload.hex()} "
                 f"({len(payload)} bytes, {HVX_TYPES.get(hvx_type, hvx_type)})")
        if VERBOSE >= 2:
            print(hexdump(payload), flush=True)

    # -- operations --------------------------------------------------------

    def wait(self, kind: str, timeout: float):
        self.vsay(2, f"wait for {kind} up to {timeout}s")
        deadline = time.time() + timeout
        while time.time() < deadline:
            try:
                event, value = self.events.get(timeout=0.2)
            except Empty:
                continue
            if event == kind:
                return value
            if event == "disconnected":
                return None
            self.vsay(2, f"wait({kind}) discarded {event}")
        self.vsay(1, f"wait({kind}) timed out after {timeout}s")
        return None

    def _issue(self, params, handle: int, timeout: float, label: str) -> str | None:
        if self.conn_handle is None:
            return "link down"
        self.vsay(1, f"{label} on {hname(handle)}")
        try:
            self.driver.ble_gattc_write(self.conn_handle, params)
        except Exception as exc:
            self.vsay(1, f"ble_gattc_write raised {type(exc).__name__}: {exc}")
            return f"{type(exc).__name__}: {exc}"
        deadline = time.time() + timeout
        while time.time() < deadline:
            try:
                event, value = self.events.get(timeout=0.2)
            except Empty:
                continue
            if event == "write_rsp":
                return None if "success" in value[1].lower() else value[1]
            if event == "disconnected":
                return "disconnected"
            self.vsay(2, f"{label} discarded {event}")
        return "timeout"

    def write(self, handle: int, data: bytes, timeout: float = 2.0) -> str | None:
        """ATT_WRITE_REQ. The remote answers, so the status is meaningful."""
        params = BLEGattcWriteParams(
            write_op=BLEGattWriteOperation.write_req,
            flags=BLEGattExecWriteFlag.prepared_cancel,
            handle=handle, data=bytearray(data), offset=0,
        )
        return self._issue(params, handle, timeout,
                           f"write_req {data.hex()} ({len(data)} bytes)")

    def write_cmd(self, handle: int, data: bytes) -> str | None:
        """ATT_WRITE_CMD. No response is defined, so there is nothing to wait on."""
        if self.conn_handle is None:
            return "link down"
        params = BLEGattcWriteParams(
            write_op=BLEGattWriteOperation.write_cmd,
            flags=BLEGattExecWriteFlag.prepared_cancel,
            handle=handle, data=bytearray(data), offset=0,
        )
        self.vsay(1, f"write_cmd {hname(handle)} <- {data.hex()} "
                     f"({len(data)} bytes)")
        try:
            self.driver.ble_gattc_write(self.conn_handle, params)
        except Exception as exc:
            return f"{type(exc).__name__}: {exc}"
        return None

    def prepare(self, handle: int, data: bytes, offset: int,
                timeout: float = 2.0) -> str | None:
        """One ATT_PREPARE_WRITE_REQ. The remote queues it until execute."""
        params = BLEGattcWriteParams(
            write_op=BLEGattWriteOperation.prepare_write_req,
            flags=BLEGattExecWriteFlag.prepared_write,
            handle=handle, data=bytearray(data), offset=offset,
        )
        return self._issue(params, handle, timeout,
                           f"prepare at offset {offset}, {len(data)} bytes")

    def execute(self, handle: int, timeout: float = 3.0) -> str | None:
        """ATT_EXECUTE_WRITE_REQ. The remote joins the queue and applies it."""
        params = BLEGattcWriteParams(
            write_op=BLEGattWriteOperation.execute_write_req,
            flags=BLEGattExecWriteFlag.prepared_write,
            handle=handle, data=bytearray(b""), offset=0,
        )
        return self._issue(params, handle, timeout, "execute")

    def read(self, handle: int, timeout: float = 3.0,
             offset: int = 0) -> tuple[bytes | None, str | None]:
        if self.conn_handle is None:
            return None, "link down"
        try:
            self.driver.ble_gattc_read(self.conn_handle, handle, offset)
        except Exception as exc:
            return None, type(exc).__name__
        deadline = time.time() + timeout
        while time.time() < deadline:
            try:
                event, value = self.events.get(timeout=0.2)
            except Empty:
                continue
            if event == "read_rsp" and value[0] == handle:
                if "success" not in value[1].lower():
                    return None, value[1].split(".")[-1]
                return value[2], None
            if event == "disconnected":
                return None, "disconnected"
        return None, "timeout"

    def exchange_mtu(self, mtu: int) -> None:
        if not mtu or self.conn_handle is None:
            return
        try:
            self.driver.ble_gattc_exchange_mtu_req(self.conn_handle, mtu)
            self.wait("mtu", 3)
        except Exception as exc:
            self.say(f"MTU request failed: {type(exc).__name__}: {exc}")

    def liveness(self, label: str = "liveness") -> bool:
        """Read Device Name. A running remote answers; a stopped one cannot.

        The link stays up until the 6 s supervision timeout expires, so a read
        is the only prompt way to tell a live peer from a stopped one.
        """
        print("")
        print(f"--- {label} ---")
        if self.conn_handle is None:
            print("  link already down: the remote stopped or terminated")
            return False
        data, err = self.read(H_NAME)
        if data is None:
            print(f"  read 0x0003 failed ({err}): the remote is not answering")
            return False
        print(f"  read 0x0003 = {data.hex()} "
              f"({data.decode('ascii', 'replace')}): the remote is alive")
        return True

    def settle(self, seconds: float) -> None:
        """Wait past the supervision timeout and report how the link ended."""
        deadline = time.time() + seconds
        while time.time() < deadline and self.conn_handle is not None:
            time.sleep(0.1)
        if self.conn_handle is None:
            print(f"  link down within {seconds:.0f}s")
        else:
            print(f"  link still present after {seconds:.0f}s")

    def connect(self, timeout: float, spoof: str | None) -> bool:
        if spoof:
            octets = [int(x, 16) for x in spoof.split(":")]
            self.driver.ble_gap_addr_set(BLEGapAddr(BLEGapAddr.Types.public, octets))
            self.vsay(1, f"own address set to {spoof} (public)")
        self.vsay(1, f"scanning for {TARGET}, interval 100ms window 100ms, "
                     f"up to {timeout:.0f}s")
        self.driver.ble_gap_scan_start(
            scan_params=BLEGapScanParams(interval_ms=100, window_ms=100,
                                         timeout_s=int(timeout))
        )
        deadline = time.time() + timeout
        while time.time() < deadline and self.peer is None:
            time.sleep(0.05)
        try:
            self.driver.ble_gap_scan_stop()
        except Exception:
            pass
        if self.peer is None:
            return False
        time.sleep(CONNECT_SETTLE_S)
        self.vsay(1, f"connecting: interval {CONNECT_MIN_INTERVAL_MS}-"
                     f"{CONNECT_MAX_INTERVAL_MS}ms latency {CONNECT_LATENCY} "
                     f"timeout {CONNECT_TIMEOUT_MS}ms tag={CFG_TAG}")
        self.driver.ble_gap_connect(
            address=self.peer,
            scan_params=BLEGapScanParams(interval_ms=100, window_ms=100, timeout_s=10),
            conn_params=BLEGapConnParams(
                min_conn_interval_ms=CONNECT_MIN_INTERVAL_MS,
                max_conn_interval_ms=CONNECT_MAX_INTERVAL_MS,
                conn_sup_timeout_ms=CONNECT_TIMEOUT_MS,
                slave_latency=CONNECT_LATENCY,
            ),
            tag=CFG_TAG,
        )
        if self.wait("connected", 15) is None:
            return False
        self.t0 = time.time()
        self.say("connected; 5.0 s to encrypt")
        return True

    def secure(self, keys: dict | None, timeout: float = 6.0) -> bool:
        """Bring the link up to encryption, which the remote requires.

        It terminates a link that has not encrypted within about 5 s. With a
        stored bond the dongle restores it; otherwise it pairs, which is
        ERF3M90H-F1.
        """
        if keys:
            return self.encrypt_stored(keys, timeout)
        return self.encrypt(timeout)

    def encrypt_stored(self, keys: dict, timeout: float = 6.0) -> bool:
        """Restore a bond from a saved keyset, with no pairing."""
        from pc_ble_driver_py.ble_driver import BLEGapMasterId, BLEGapEncInfo
        # to_c() feeds these to util.list_to_uint8_array, and from_c() produces
        # lists, so lists are what these fields must hold. bytes silently
        # converts wrong.
        master_id = BLEGapMasterId(ediv=int(keys["ediv"]),
                                   rand=list(keys["rand"]))
        enc_info = BLEGapEncInfo(ltk=list(keys["ltk"]),
                                 auth=int(keys["auth"]),
                                 lesc=int(keys["lesc"]),
                                 ltk_len=int(keys["ltk_len"]))
        self.vsay(1, f"ble_gap_encrypt with the stored bond, "
                     f"ediv=0x{keys['ediv']:04x} ltk_len={keys['ltk_len']}")
        try:
            self.driver.ble_gap_encrypt(self.conn_handle, master_id, enc_info,
                                        bool(keys["lesc"]))
        except Exception as exc:
            print(f"  ble_gap_encrypt failed: {type(exc).__name__}: {exc}")
            return False
        deadline = time.time() + timeout
        while time.time() < deadline:
            try:
                event, value = self.events.get(timeout=0.2)
            except Empty:
                continue
            if event == "conn_sec":
                self.say(f"encrypted from the stored bond: {value}")
                return True
            if event == "disconnected":
                print(f"  the remote dropped the link: {value}")
                print("  the stored key is stale; run again without --keys")
                return False
            self.vsay(2, f"encrypt_stored() discarded {event}")
        print("  encryption did not complete within "
              f"{timeout:.0f}s using the stored bond")
        return False

    def encrypt(self, timeout: float = 6.0) -> bool:
        dist = BLEGapSecKDist(enc=True, id=True, sign=False, link=False)
        params = BLEGapSecParams(
            bond=True, mitm=False, lesc=False, keypress=False,
            io_caps=BLEGapIOCaps.none, oob=False,
            min_key_size=7, max_key_size=16,
            kdist_own=dist, kdist_peer=dist,
        )
        self.vsay(1, "SMP pairing_req: bond=1 mitm=0 lesc=0 io_caps=none "
                     "(Just Works), keys 7-16")
        self.driver.ble_gap_authenticate(self.conn_handle, params)
        deadline = time.time() + timeout
        replied = False
        while time.time() < deadline:
            try:
                event, value = self.events.get(timeout=0.2)
            except Empty:
                continue
            if event == "sec_params_request" and not replied:
                replied = True
                self.vsay(1, "sec_params_reply(success, sec_params=None) as central")
                # As central, sec_params must be None here.
                self.driver.ble_gap_sec_params_reply(
                    self.conn_handle, BLEGapSecStatus.success,
                    sec_params=None, keyset=None,
                )
            elif event == "conn_sec":
                self.say(f"encrypted: {value}")
            elif event == "auth_status":
                bonded, status = value
                self.say(f"auth_status bonded={bonded} status={status}")
                return bool(bonded)
            elif event == "disconnected":
                return False
            else:
                self.vsay(2, f"encrypt() discarded {event}")
        self.vsay(1, f"no auth_status within {timeout}s")
        return False


def _addr(gap_addr: BLEGapAddr) -> str:
    return ":".join(f"{b:02X}" for b in gap_addr.addr)


def base_args(description: str) -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        description=description,
        formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--port", default="<SERIAL_PORT>",
                    help="serial port of the nRF52840 dongle")
    ap.add_argument("--target", required=True,
                    help="the remote's Bluetooth address")
    ap.add_argument("--as", dest="spoof", default=None,
                    help="the address of the host the remote is bonded to, "
                         "which the remote publishes in its advertising "
                         "payload. Omit it when the remote is bonded to the "
                         "dongle itself, which leaves the dongle on its own "
                         "address")
    ap.add_argument("--keys", default=None,
                    help="a keyset saved at pairing time. With it the "
                         "dongle restores the bond. Without it the script "
                         "pairs, which is ERF3M90H-F1")
    ap.add_argument("--scan-timeout", type=float, default=60)
    ap.add_argument("-v", "--verbose", action="count", default=0)
    return ap


import json  # noqa: E402
import pathlib  # noqa: E402
import struct  # noqa: E402

# Image header fields, read from the image rather than assumed.
OFF_BOOT_MAGIC = 0x08      # 4 B, "KNLT" on the shipping image
OFF_OTA_CONSTANT = 0x14    # 2 B, the value an update header must carry
OFF_BIN_VERSION = 0x16     # 2 B, minor then major, as 07 01 for 1.07. The
                           # updater never reads this, but the image carries it
                           # right after the OTA constant, and the same pair
                           # appears in the descriptor past the image end. A
                           # boot path that installs only a newer build would
                           # read it here.
OFF_CHECKSUM = 0x04        # 4 B, the word FUN_0000DCE8 compares after activate
CHECKSUM_BIAS = 0x3FC      # the constant FUN_0000D9B4 adds
OFF_IMAGE_LENGTH = 0x18    # 4 B, the length activate reads back from the bank

BOOT_MAGIC = b"KNLT"

# Checks the firmware applies, read from 0x00DB50 and 0x00DA24.
MAX_SIZE_UNITS = 0x3FF + 1     # DAT_0000DBC4 bounds (units - 1)
UNIT_BYTES = 128
MAX_IMAGE_BYTES = 0x20000      # PTR_DAT_0000DAB4 is 0x1FFFF, compared to len - 1
SPAN_BYTES = 0x2E000           # 0x2E000 minus the bank offset

BLOCK_BYTES = 16
BANK_BASE = 0x040000

# Opcodes. 5C is the vendor prefix every value starts with.
OP_HEADER = 0xF0
OP_BLOCK = 0xF1
OP_ACTIVATE = 0x84
OP_BLOCK_REPLY = 0xF0   # a stored-block acknowledgement
OP_VERSION = 0x82
OP_STATUS = 0x83

REPLIES = {
    0xF0: "block stored",
    0xF2: ("refused: either the length in the bank is out of range, or the "
           "deferred check found the checksum at 0x04 does not match the sum "
           "the firmware computes over the staged image"),
    0xF5: "deferred check passed, stage 1",
    0xF6: "deferred check passed, stage 2: the bank is accepted",
    0xF3: "header refused: the image does not fit the bank",
    0xF4: "header refused: the constant is wrong",
    0xF7: "status",
    0xF8: "header accepted, bank erased, session open",
    0xF9: "version",
    0xFB: "busy: another session holds the interface",
}

# Block 0 is stored with byte 8 forced to 0xFF, which breaks the boot magic at
# image offset 8 so a half-finished upload cannot start. See 0x00DABC.
FORCED_BYTE_INDEX = 8

H_SOFTWARE_REVISION = 0x0018
H_FIRMWARE_REVISION = 0x0014


def banner(text: str) -> None:
    print("")
    print(f"=== {text} ===")


class Installer(Remote):
    def __init__(self, *a, **kw) -> None:
        super().__init__(*a, **kw)
        self.replies: list[bytes] = []

    def on_gattc_evt_hvx(self, ble_driver, conn_handle, status, error_handle,
                         attr_handle, hvx_type, data):
        payload = bytes(data)
        self.notifications.append((attr_handle, payload))
        if len(payload) > 1 and payload[0] == 0x5C:
            self.replies.append(payload)
            self.vsay(1, f"reply {payload.hex()} "
                         f"({REPLIES.get(payload[1], 'unknown')})")
        else:
            self.vsay(2, f"notify {hname(attr_handle)} {payload.hex()}")

    def subscribe(self) -> None:
        print("")
        print("--- subscribing to the vendor report CCCDs ---")
        for cccd, name in ((0x0045, "HID.report0xFB.vendor"),
                           (0x0049, "HID.report0x5D.vendor")):
            err = self.write(cccd, bytes([0x01, 0x00]))
            print(f"  0x{cccd:04x} -> {name:24s} {err or 'subscribed'}")

    def collect(self, timeout: float = 1.0) -> bytes | None:
        """Return the next unread 5C reply, without writing anything.

        The verdict after activate arrives on a firmware timer rather than as
        an answer to a request, so it has to be waited for, not asked for.
        """
        deadline = time.time() + timeout
        while time.time() < deadline and self.conn_handle is not None:
            if len(self.replies) > self.read_mark:
                reply = self.replies[self.read_mark]
                self.read_mark += 1
                return reply
            time.sleep(0.01)
        return None

    def ask(self, data: bytes, want: int | None = None,
            timeout: float = 2.0) -> bytes | None:
        """Write to 0x4F and wait for the next 5C reply."""
        mark = len(self.replies)
        self.read_mark = mark + 1
        err = self.write(H_HID_OUT_5F, data)
        if err:
            print(f"  write {data.hex()} refused: {err}")
            return None
        deadline = time.time() + timeout
        while time.time() < deadline and self.conn_handle is not None:
            if len(self.replies) > mark:
                reply = self.replies[mark]
                if want is None or reply[1] == want:
                    return reply
                print(f"  unexpected reply {reply.hex()}: "
                      f"{REPLIES.get(reply[1], 'unknown')}")
                return reply
            time.sleep(0.01)
        return None

    def send_block(self, index: int, chunk: bytes) -> str | None:
        value = bytes([0x5C, OP_BLOCK]) + struct.pack("<H", index) + chunk
        return self.write(H_HID_OUT_5F, value, timeout=3.0)

    def send_block_cmd(self, index: int, chunk: bytes) -> str | None:
        value = bytes([0x5C, OP_BLOCK]) + struct.pack("<H", index) + chunk
        return self.write_cmd(H_HID_OUT_5F, value)

    def running_version(self) -> dict:
        out = {}
        for label, handle in (("software revision", H_SOFTWARE_REVISION),
                              ("firmware revision", H_FIRMWARE_REVISION)):
            data, err = self.read(handle)
            out[label] = (data.decode("ascii", "replace").rstrip("\x00")
                          if data is not None else f"unreadable ({err})")
        reply = self.ask(bytes([0x5C, OP_VERSION, 0x00]), want=0xF9)
        out["update interface"] = (
            reply[2:].decode("ascii", "replace").rstrip("\x00")
            if reply and reply[1] == 0xF9 else "no reply")
        return out


def build_image(path: str, set_version: str | None,
                old_version: bytes,
                binary_version: str | None = None,
                ) -> tuple[bytes, list[int], str | None]:
    """Read the base image, trim it to its own length word, and patch it."""
    raw = pathlib.Path(path).read_bytes()
    if len(raw) < 0x20:
        return b"", [], "the file is too short to hold an image header"
    length = struct.unpack_from("<I", raw, OFF_IMAGE_LENGTH)[0]
    if not 0 < length <= len(raw):
        return b"", [], (f"the length word at 0x{OFF_IMAGE_LENGTH:02x} is "
                         f"{length}, which the file of {len(raw)} bytes cannot hold")
    image = bytearray(raw[:length])
    patched = []
    if set_version:
        new = set_version.encode("ascii")
        if len(new) != len(old_version):
            return b"", [], (f"--set-version must be {len(old_version)} characters "
                             f"to match {old_version.decode()}, not {len(new)}")
        start = 0
        while True:
            at = image.find(old_version, start)
            if at == -1:
                break
            image[at:at + len(new)] = new
            patched.append(at)
            start = at + len(new)
        if not patched:
            return b"", [], (f"{old_version.decode()} does not appear in the "
                             "image, so there is nothing to patch")
    if binary_version:
        try:
            major_text, minor_text = binary_version.split(".")
            major, minor = int(major_text), int(minor_text)
        except ValueError:
            return b"", [], ("--set-binary-version wants major.minor, "
                             f"such as 1.08, not {binary_version!r}")
        if not (0 <= major <= 255 and 0 <= minor <= 255):
            return b"", [], "--set-binary-version fields must each fit in a byte"
        image[OFF_BIN_VERSION] = minor
        image[OFF_BIN_VERSION + 1] = major
        patched.append(OFF_BIN_VERSION)
    # FUN_0000D9B4 sums every byte of the staged image over the length it reads
    # from the bank, subtracts the four bytes at 0x04..0x07, and adds 0x3FC.
    # FUN_0000DCE8 compares that against the word stored at 0x04. Because the
    # four bytes are subtracted, they cancel, so the word that satisfies the
    # check is the sum of the image with 0x04..0x07 taken as zero, plus 0x3FC.
    # Any edit to the image changes that sum, so this has to come last.
    scratch = bytearray(image)
    scratch[OFF_CHECKSUM:OFF_CHECKSUM + 4] = b"\x00\x00\x00\x00"
    # The sum is taken over the bank as it actually sits in flash, and the block
    # handler forces byte 8 to 0xFF there. Summing the file instead leaves the
    # result short by 0xFF - 0x4B = 180, which is the exact gap between this
    # calculation and the word the factory image stores.
    scratch[FORCED_BYTE_INDEX] = 0xFF
    checksum = (sum(scratch) + CHECKSUM_BIAS) & 0xFFFFFFFF
    struct.pack_into("<I", image, OFF_CHECKSUM, checksum)
    patched.append(OFF_CHECKSUM)
    return bytes(image), patched, None


def main() -> int:
    global TARGET, VERBOSE
    ap = base_args(__doc__)
    ap.add_argument("--image", required=True,
                    help="a copy of the firmware image of the remote")
    ap.add_argument("--set-version", default="V9.99",
                    help="replace every copy of --old-version with this, same "
                         "length. Empty uploads the image unchanged")
    ap.add_argument("--old-version", default="V1.07",
                    help="the version token to replace")
    ap.add_argument("--confirm-install", action="store_true",
                    help="required to write anything. Without it the script "
                         "runs the preflight, prints the plan and stops")
    ap.add_argument("--no-activate", action="store_true",
                    help="upload every block but do not set the boot flag")
    ap.add_argument("--verdict-wait", type=float, default=20.0,
                    help="how long to wait after activate for the deferred "
                         "checksum verdict, 5C F5 and 5C F6 on success or "
                         "5C F2 on a mismatch")
    ap.add_argument("--block-retries", type=int, default=5,
                    help="how many times to resend a block whose write fails. "
                         "The dongle's RPC link drops under a long transfer, "
                         "and the firmware expects the same index again")
    ap.add_argument("--set-binary-version", default=None, metavar="MAJOR.MINOR",
                    help="rewrite the binary version at 0x16, minor then major. "
                         "--set-version only changes the printable strings, so "
                         "without this the image keeps the binary version "
                         "of the installed firmware")
    ap.add_argument("--blocks", type=int, default=0,
                    help="how many blocks to send. 0, the default, means every block. To write nothing at all, leave off --confirm-install")
    ap.add_argument("--write-cmd", action="store_true",
                    help="send blocks as Write Commands. Faster, but a lost "
                         "block is not retransmitted and breaks the sequence")
    ap.add_argument("--progress", type=int, default=256,
                    help="print a line every this many blocks")
    ap.add_argument("--reconnect-wait", type=float, default=25.0,
                    help="seconds to wait for the remote to advertise again "
                         "after activate")
    args = ap.parse_args()

    TARGET = args.target.upper()
    VERBOSE = args.verbose

    banner("the image")
    image, patched, err = build_image(args.image, args.set_version or None,
                                      args.old_version.encode("ascii"),
                                      args.set_binary_version)
    if err:
        print(f"  {err}")
        return 1

    constant = image[OFF_OTA_CONSTANT:OFF_OTA_CONSTANT + 2]
    magic = image[OFF_BOOT_MAGIC:OFF_BOOT_MAGIC + 4]
    units = (len(image) + UNIT_BYTES - 1) // UNIT_BYTES
    blocks = (len(image) + BLOCK_BYTES - 1) // BLOCK_BYTES
    planned = min(args.blocks, blocks) if args.blocks else blocks

    print(f"  file              {args.image}")
    print(f"  length word       {len(image)} bytes, from 0x{OFF_IMAGE_LENGTH:02x}")
    print(f"  boot magic        {magic.hex(' ')} "
          f"({'KNLT, as shipped' if magic == BOOT_MAGIC else 'not KNLT'})")
    print(f"  header constant   {constant.hex(' ')}, from 0x{OFF_OTA_CONSTANT:02x}")
    print(f"  size field        {units} units of {UNIT_BYTES} B")
    print(f"  blocks            {blocks} of {BLOCK_BYTES} B"
          + (f", sending {planned}" if planned != blocks else ""))
    if patched:
        print(f"  patched           {args.old_version} -> {args.set_version} at "
              + ", ".join(f"0x{p:06X}" for p in patched))
    else:
        print("  patched           nothing, the image goes up unchanged")

    refuse = []
    if units > MAX_SIZE_UNITS:
        refuse.append(f"the size field {units} is above the firmware's cap of "
                      f"{MAX_SIZE_UNITS}, so the header gets 5C F3")
    if units * UNIT_BYTES > SPAN_BYTES:
        refuse.append(f"{units * UNIT_BYTES} bytes is more than the "
                      f"{SPAN_BYTES} the bank holds, so the header gets 5C F3")
    if len(image) > MAX_IMAGE_BYTES:
        refuse.append(f"the length {len(image)} is above {MAX_IMAGE_BYTES}, so "
                      "activate gets 5C F2")
    if refuse:
        print("")
        for line in refuse:
            print(f"  the firmware will refuse this: {line}")
        return 1
    print("  bounds            within every check the firmware applies")

    remote = Installer(args.port)
    try:
        remote.open()
    except Exception as exc:
        print("")
        print(f"  could not open {args.port}: {type(exc).__name__}: {exc}")
        print("  Check the port, and that the dongle runs the pc-ble-driver "
              "connectivity firmware.")
        return 1
    stored = 0
    activated = False
    keys = None
    if args.keys:
        try:
            keys = json.loads(pathlib.Path(args.keys).read_text(encoding="utf-8"))
        except Exception as exc:
            print(f"could not read {args.keys}: {type(exc).__name__}: {exc}")
            return 1
        for want in ("ediv", "rand", "ltk", "ltk_len", "auth", "lesc"):
            if want not in keys:
                print(f"{args.keys} has no '{want}' field")
                return 1
        print(f"  bond              restoring from {args.keys}, "
              f"ediv=0x{keys['ediv']:04x}")

    after: dict = {}
    try:
        if not remote.connect(args.scan_timeout, args.spoof):
            print("the remote never advertised")
            return 1
        if not remote.secure(keys):
            return 1
        remote.subscribe()

        banner("preflight")
        before = remote.running_version()
        for label, value in before.items():
            print(f"  {label:18s} {value}")
        status = remote.ask(bytes([0x5C, OP_STATUS, 0x00]), want=0xF7)
        if status is None:
            print("  battery            no answer to 5C 83")
        else:
            ok = len(status) > 2 and status[2] != 0
            print(f"  battery            {status.hex()}, "
                  + ("above the threshold" if ok else
                     "BELOW the threshold the firmware checks at 0x00DC04"))
            if not ok:
                print("")
                print("  The firmware reports a low battery. Change the cells "
                      "before uploading.")
                return 1

        if not args.confirm_install:
            banner("stopping: this was a dry run")
            print("  Nothing was written. The preflight above ran, and the "
                  "image passes every bound the firmware checks.")
            print(f"  Pass --confirm-install to erase the bank at "
                  f"0x{BANK_BASE:06X} and upload {planned} blocks.")
            return 0

        banner(f"step 1: header, 5C F0 with the constant {constant.hex(' ')}")
        header = (bytes([0x5C, OP_HEADER]) + constant + bytes(4)
                  + struct.pack("<H", units))
        print(f"  sending {header.hex()} ({len(header)} bytes)")
        reply = remote.ask(header, want=0xF8, timeout=5.0)
        if reply is None:
            print("  no reply. The remote did not accept the header.")
            return 2
        print(f"  reply {reply.hex()}: {REPLIES.get(reply[1], 'unknown')}")
        if reply[1] != 0xF8:
            return 2

        banner(f"step 2: {planned} blocks of {BLOCK_BYTES} bytes")
        print(f"  Block 0 is stored with byte {FORCED_BYTE_INDEX} forced to 0xFF, "
              "which breaks the boot")
        print("  magic until activate runs. That is the firmware's own "
              "interlock, not an error.")
        print("")
        start = time.time()
        retried = 0
        for index in range(planned):
            chunk = image[index * BLOCK_BYTES:(index + 1) * BLOCK_BYTES]
            chunk = chunk.ljust(BLOCK_BYTES, b"\xFF")
            # The dongle's RPC link drops under a sustained transfer, which is
            # a host-side fault and not the remote refusing a block. The block
            # counter only advances on a stored block, so resending the same
            # index is what the firmware expects after a failure.
            for attempt in range(args.block_retries + 1):
                if args.write_cmd:
                    err = remote.send_block_cmd(index, chunk)
                else:
                    err = remote.send_block(index, chunk)
                if err is None:
                    break
                if attempt < args.block_retries:
                    retried += 1
                    remote.vsay(1, f"block {index} attempt {attempt + 1} failed "
                                   f"({err}); resending the same index")
                    time.sleep(0.2)
            if err:
                print(f"  block {index} failed after "
                      f"{args.block_retries + 1} attempts: {err}")
                print(f"  {stored} blocks were stored. The bank holds a partial "
                      "image, which cannot boot.")
                return 2
            stored += 1
            if args.progress and (stored % args.progress == 0
                                  or stored == planned):
                done = time.time() - start
                rate = stored / done if done else 0
                left = (planned - stored) / rate if rate else 0
                print(f"  {stored:5d}/{planned} blocks  "
                      f"{stored * BLOCK_BYTES:7d} B  "
                      f"{rate:5.1f} blocks/s  {left / 60:4.1f} min left")
            if remote.conn_handle is None:
                print(f"  the link dropped after {stored} blocks. The upload "
                      "cannot resume: the index the firmware expects is in SRAM "
                      "and cannot be read, so start again from the header.")
                return 2

        if stored != blocks:
            if retried:
                print(f"  {retried} block writes were retried.")
            banner("stopping: a partial image was uploaded on purpose")
            print(f"  {stored} of {blocks} blocks are in the bank. It cannot "
                  "boot, and activate is not sent.")
            return 0

        if args.no_activate:
            banner("stopping before activate, as asked")
            print(f"  All {stored} blocks are in the bank at 0x{BANK_BASE:06X}. "
                  "The boot flag is untouched, so the remote keeps running the "
                  "image it has.")
            return 0

        banner("step 3: activate, 5C 84")
        print("  This sets the persistent boot flag. The next start selects the "
              "uploaded image.")
        # The last blocks are still being acknowledged when activate goes out,
        # so a 5C F0 arriving here is a block reply and not the answer to 5C 84.
        # Treating one as the answer reports a success that was never observed.
        deadline = time.time() + 5.0
        reply = None
        while time.time() < deadline:
            candidate = remote.ask(bytes([0x5C, OP_ACTIVATE, 0x00]),
                                   timeout=max(0.5, deadline - time.time()))
            if candidate is None:
                break
            if len(candidate) > 1 and candidate[1] == OP_BLOCK_REPLY:
                index = int.from_bytes(candidate[2:4], "little")
                remote.vsay(1, f"discarding a late block reply for index "
                               f"{index}; it is not the activate answer")
                continue
            reply = candidate
            break
        if reply is None:
            print("  no immediate reply to 5C 84, which is expected: the verdict "
                  "is deferred.")
            activated = True
        elif reply[1] == 0xF2:
            print(f"  reply {reply.hex()}: {REPLIES[0xF2]}")
            return 2
        else:
            print(f"  reply {reply.hex()}: {REPLIES.get(reply[1], 'unknown')}")
            activated = True

        # FUN_0000DCE8 runs on a timer after activate. It checksums the bank and
        # answers 5C F5 then 5C F6 when the stored word at 0x04 matches, or
        # 5C F2 when it does not. Disconnecting before it fires loses the
        # verdict.
        banner(f"step 3b: waiting {args.verdict_wait:.0f}s for the deferred check")
        verdict = None
        end = time.time() + args.verdict_wait
        while time.time() < end:
            note = remote.collect(timeout=min(1.0, max(0.1, end - time.time())))
            if not note:
                continue
            print(f"  {note.hex()}: {REPLIES.get(note[1], 'unknown')}")
            if note[1] in (0xF5, 0xF6):
                verdict = "accepted"
            elif note[1] == 0xF2:
                verdict = "refused"
                break
        if verdict == "refused":
            print("  The bank was refused. The checksum at 0x04 did not match "
                  "what the firmware computed over the staged image.")
            return 2
        if verdict == "accepted":
            print("  The remote accepted the bank and restarts into it.")
        else:
            print("  No verdict arrived. It is possible that the check did "
                  "not run.")
        if False:
            activated = True
    finally:
        remote.close()

    if not activated:
        return 2

    banner("step 4: let it restart, then read the version back")
    print(f"  waiting up to {args.reconnect_wait:.0f}s for the remote to "
          "advertise again")
    again = Installer(args.port)
    try:
        again.open()
    except Exception as exc:
        print(f"  could not reopen {args.port}: {type(exc).__name__}: {exc}")
        return 3
    try:
        if not again.connect(args.reconnect_wait, args.spoof):
            print("")
            print("  The remote did not advertise. It is either asleep, or the "
                  "uploaded image does not run.")
            print("  Press a key on the remote and run this script again with "
                  "the same command without --confirm-install to read the "
                  "version without writing anything. --blocks 0 means every "
                  "block, not none.")
            return 3
        if not again.secure(keys):
            return 3
        again.subscribe()
        after = again.running_version()
        for label, value in after.items():
            print(f"  {label:18s} {value}")
    finally:
        again.close()

    banner("result")
    changed = [k for k in after if before.get(k) != after.get(k)]
    for label in after:
        mark = "changed" if label in changed else "same"
        print(f"  {label:18s} {before.get(label)} -> {after[label]}  ({mark})")
    print("")
    if changed:
        print(f"  The remote is running an image this script supplied. "
              f"{len(patched)} bytes of it were changed before upload, and "
              "nothing signed or verified the result.")
        print("  The image was installed through handle 0x4F and the remote "
              "started it.")
        return 0
    print("  The remote answers, but every version string reads as it did "
          "before. Either the boot ROM kept the old bank, or the patch did not "
          "land where the running firmware reads it.")
    return 3


if __name__ == "__main__":
    sys.exit(main())
