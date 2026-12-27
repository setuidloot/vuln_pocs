# ERF3M90H remote stops when a write overflows a 24-byte stack buffer

| Field | Value |
|---|---|
| Internal ID | ERF3M90H-F5 |
| CVE | Not assigned |
| Vendor ID | None |
| Vendor | Hisense |
| Product | ERF3M90H voice remote |
| Type | Remote control |
| Platforms | Telink TC32 |
| Models | ERF3M90H |
| Affected versions | firmware revision V1.2, software revision V1.07 |
| Fixed versions | None known |
| CWE | CWE-121 |
| CVSS v3.1 | 6.5 MEDIUM `CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H` |
| CVSS v4.0 | 7.1 HIGH `CVSS:4.0/AV:A/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:H/SC:N/SI:N/SA:N` |
| Credit | Matthew McCord (blacksheep@mccord.ai) |
| Advisory | None |

## Summary

The Hisense ERF3M90H voice remote copies a received Bluetooth Low Energy (LE) write into a 24-byte stack buffer and does not check its length. Four attributes have this defect. A write of 25 bytes changes the saved return address, and the remote stops. An attacker in Bluetooth range does not have to pair with the remote to stop it, and can repeat the write.

## Affected products

The defect is in the firmware of the ERF3M90H remote. It is confirmed on a remote with firmware revision V1.2 and software revision V1.07.

The status of other firmware versions and other Hisense remotes is not known.

## Vulnerability details

The remote puts each write to these attributes in an internal queue:

| Attribute | Handle |
|---|---|
| Voice command characteristic | `0x1F` |
| Human interface device (HID) report `0x5E` | `0x4C` |
| HID report `0x5F` | `0x4F` |
| Characteristic of a vendor service | `0x53` |

The dispatcher at `0x00C40C` reads one record from the queue through the functions at `0x00BFAC` and `0x001BCC`. The function at `0x001B24` copies the record into a 24-byte buffer on the stack. The copy uses the length of the write and does not compare it with the size of the buffer.

A record starts with a 2-byte handle and a 2-byte length. The value of the write follows, so each byte of the value has a fixed location:

| Bytes of the value | Location |
|---|---|
| 0 to 19 | The last 20 bytes of the buffer |
| 20 to 23 | The saved register `r4` |
| 24 to 27 | The saved return address |

The dispatcher returns with the instruction `tpop {r4, pc}` at `0x00C460`. This instruction loads the saved return address into the program counter. This step is confirmed in the firmware code and not on a remote. The stack frame has no cookie, and the memory map of the firmware is fixed.

The four attributes declare a length of 20 bytes. For other attributes, the remote compares the length of a write with the declared length. It rejects a longer write with the error `Invalid Attribute Value Length`. The write callback of the four attributes skips this check. Their permissions do not require authentication or encryption.

A device can send the value with three methods:

- A Write Request. This method needs an Attribute Protocol (ATT) maximum transmission unit (MTU) above 23 bytes.
- A Write Command. This method also needs an ATT MTU above 23 bytes, and the remote sends no reply.
- Prepare Write requests with 18 bytes each, and then an Execute Write request. This method operates with the default ATT MTU of 23 bytes.

## Attack requirements

- The attacker is in Bluetooth range of the remote.
- The remote is paired with a host.
- The attacker uses a Bluetooth LE adapter with an address that the attacker can change.
- The attacker reads the address of the remote and the address of the host from an advertising packet.

The attacker needs no key, no account and no physical access. The remote does not have to be in pairing mode, and the user does nothing. An idle remote accepts a connection in about 5 s.

The attack is not confirmed with a TV in range. A TV that connects to the remote first can keep the attacker from the link.

## Impact

A write of 24 bytes changes the saved register, and the remote continues to operate. A write of 25 bytes changes the return address, and the remote stops. It does not answer requests, and the link ends at the supervision timeout of 6 s.

The remote keeps its pairing and operates again after the stop. The attacker can repeat the write.

A write of 28 bytes sets all four bytes at the position of the return address. The result depends on the value of these bytes:

| Value of bytes 24 to 27 | Result on a remote |
|---|---|
| `0xDEADBEEF` | The remote stops, the link ends after about 6 s, and the remote advertises again |
| `0x0000D9FD` | The remote stops, the link ends after about 6 s, and the remote advertises again |
| `0x00000001` | The remote continues to operate and the link stays |

These results show that the firmware uses the four bytes as an address. They do not show that the value becomes the program counter. Code execution is not confirmed, and the scores do not include it.

## CVSS rationale

### CVSS v3.1

- `AV:A`: The attacker must be in Bluetooth range of the remote.
- `AC:L`: The attacker uses a fixed sequence, and the remote sends the necessary address in its advertising packets.
- `PR:N`: The remote accepts the write on an unencrypted link, from a device that has no key and has not paired.
- `UI:N`: An idle remote accepts the connection and the write without an action from the user.
- `S:U`: The defect and its effects are in the remote.
- `C:N`: The attack returns no data to the attacker. Code execution is not confirmed.
- `I:N`: The confirmed effect is a stopped remote that keeps its pairing. Code execution is not confirmed.
- `A:H`: The remote stops and the link ends. The attacker can repeat the write.

### CVSS v4.0

- `AV:A`: The attacker must be in Bluetooth range of the remote.
- `AC:L`: The attacker defeats no protection, because the attributes do not require authentication and the stack has no cookie.
- `AT:N`: An idle remote accepts the connection in its usual state. The score does not include a TV that connects first.
- `PR:N`: The remote accepts the write on an unencrypted link, from a device that has no key and has not paired.
- `UI:N`: An idle remote accepts the connection and the write without an action from the user.
- `VC:N`: The attack returns no data to the attacker. Code execution is not confirmed.
- `VI:N`: The confirmed effect is a stopped remote that keeps its pairing. Code execution is not confirmed.
- `VA:H`: The remote stops and the link ends. The attacker can repeat the write.
- `SC:N`: The attack does not read data from the TV.
- `SI:N`: The attack does not change data on the TV.
- `SA:N`: The attack does not stop the TV.

## Proof of concept

`poc/queued_write_overflow.py` connects to the remote with the address of the paired host and does not pair. It writes 24 bytes to handle `0x1F` and reads the device name, and the remote answers. The script then writes 25 bytes and reads the device name again, and the remote does not answer.

Each byte of the value is `A5`. The PoC stops the remote, and it does not show code execution.

### Requirements

- A Windows, Linux or macOS host with an x86-64 build of Python 3.7 to 3.10. On macOS, use the Python from python.org.
- An nRF52840 USB dongle.
- The Python package: `pip install --only-binary :all: -r poc/requirements.txt`.
- A Bluetooth LE scanner that shows the raw advertising data.

The option `--only-binary :all:` selects packages that do not need a compiler.

The `pc-ble-driver-py` package contains the firmware for the dongle. The file is `hex/sd_api_v5/connectivity_4.1.4_usb_with_s132_5.1.0_dfu_pkg.zip`, in the directory of the `pc_ble_driver_py` module.

### Usage

1. Program the dongle with the connectivity firmware.
2. Scan for the remote and record its address as `<REMOTE_BD_ADDR>`.
3. In the advertising data, find the manufacturer-specific field that starts with `0D 00`.
4. Read the 6 bytes after `0D 00` and keep their order. This is `<HOST_BD_ADDR>`.
5. Turn off the paired host, or move it out of range.
6. Run `python poc/queued_write_overflow.py --port <SERIAL_PORT> --target <REMOTE_BD_ADDR> --as <HOST_BD_ADDR>`.

Write each address in the format `00:11:22:33:44:55`. The script uses the host address as a public address.

These options select the other handles and methods:

- `--handle 0x4C`, `--handle 0x4F` or `--handle 0x53` selects a different attribute.
- `--path write-cmd` sends each value as a Write Command.
- `--path prepared --mtu 0` sends each value with Prepare Write requests at the default MTU.
- `--overflow-bytes 28 --lr <VALUE>` writes a 32-bit value at bytes 24 to 27. The result then shows how the link ended and if the remote advertised again.

### Expected result

- The script prints `connected; 5.0 s to encrypt`, and then a line that contains `ATT MTU =`.
- After the first write, the script prints `write-req: accepted` and a line that ends with `the remote is alive`.
- After the second write, the script prints `write-req: timeout` and a line that ends with `the remote is not answering`.
- The link ends after about 6 s, and the script prints `disconnected by peer: BLEHci.connection_timeout`.
- The result shows `remote answers` for 24 bytes and `remote stopped` for 25 bytes. The script exits with status 0.

If the remote answers after the two writes, the script exits with status 3.

## Mitigation

No fixed firmware and no workaround are known.

The vendor can correct the remote firmware:

- Give the size of the buffer to the copy at `0x001B24`, and reject a longer record.
- Compare the length of a write with the declared length before the write callback. Include the value that an Execute Write request makes.
- Make the declared length of each attribute agree with the size of its storage.
- Compile the firmware with stack protection.
- Require an encrypted link with an authenticated key for the four attributes.

## References

- https://cwe.mitre.org/data/definitions/121.html
- https://github.com/NordicSemiconductor/pc-ble-driver-py
