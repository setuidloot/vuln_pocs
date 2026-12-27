# ERF3M90H remote returns memory outside its attribute table for handle 0

| Field | Value |
|---|---|
| Internal ID | ERF3M90H-F6 |
| CVE | Not assigned |
| Vendor ID | None |
| Vendor | Hisense |
| Product | ERF3M90H voice remote |
| Type | Remote control |
| Platforms | Telink TC32 |
| Models | ERF3M90H |
| Affected versions | firmware revision V1.2, software revision V1.07 |
| Fixed versions | None known |
| CWE | CWE-125 |
| CVSS v3.1 | 4.3 MEDIUM `CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N` |
| CVSS v4.0 | 5.3 MEDIUM `CVSS:4.0/AV:A/AC:L/AT:N/PR:N/UI:N/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N` |
| Credit | Matthew McCord (blacksheep@mccord.ai) |
| Advisory | None |

## Summary

The Hisense ERF3M90H voice remote reads only the low byte of each handle in a Bluetooth Low Energy (LE) Find Information request. A request for handle `0x0100` becomes a request for handle 0, which is not an attribute. The remote answers with two bytes of its memory. An attacker in Bluetooth range does not have to pair with the remote to read these bytes, but cannot select the address.

## Affected products

The defect is in the firmware of the ERF3M90H remote. It is confirmed on a remote with firmware revision V1.2 and software revision V1.07.

The status of other firmware versions and other Hisense remotes is not known.

## Vulnerability details

A Find Information request of the Attribute Protocol (ATT) has the opcode `0x04`, a start handle and an end handle. Each handle has 16 bits, and handle 0 is not valid.

The handler at `0x011086` reads only the low byte of each handle. The start handles `0x0100`, `0x0200` and `0xFF00` become 0. The iterator at `0x010B40` limits the end handle to the number of attributes, which is 83. It does not reject a start handle of 0.

The attribute table starts at `0x01AB10`, and each entry has 24 bytes. Handle 0 selects the 24 bytes before the table, at `0x01AAF8`. These bytes are the header of the table. The header contains the number of attributes, and all its other fields are zero.

The response builder at `0x0110A8` uses the header as an attribute. It returns handle 0 and two bytes in the UUID field. The remote has no attribute with this UUID, and the value is not constant:

- Without a write between the requests, the value stays the same on one connection.
- On different connections, the value is different. Examples are `0x2901`, `0x0201` and `0x0254`.
- After a write to handle `0x1F`, the value is `0x0000`.

Other discovery requests return only the entries that match a UUID, so they do not return handle 0. For example, a Read By Type request with the same handles gives the error `Attribute Not Found`.

## Attack requirements

- The attacker is in Bluetooth range of the remote.
- The remote is paired with a host.
- The attacker uses a Bluetooth LE adapter with an address that the attacker can change.
- The attacker reads the address of the remote and the address of the host from an advertising packet.

The attacker needs no key, no account and no physical access. The remote does not have to be in pairing mode. The remote advertises for about 7.7 s after a key press, and it is silent between key presses. It also advertises immediately after a restart. The attacker waits for a key press in the usual operation of the TV and connects in this time.

The scores assume that the attacker connects before the paired TV. This assumption is not tested.

The attack is not confirmed with a TV in range. A TV that connects to the remote first can keep the attacker from the link.

## Impact

The attacker receives two bytes of memory that are not an attribute of the remote. The contents of these bytes are not known. The attacker cannot select the address, and a second request on the same connection returns the same two bytes.

The request does not change data on the remote. The remote operates correctly before and after the request.

## CVSS rationale

### CVSS v3.1

- `AV:A`: The attacker must be in Bluetooth range of the remote.
- `AC:L`: The attacker uses a fixed sequence, and the remote sends the necessary address in its advertising packets.
- `PR:N`: The remote answers the request on an unencrypted link, from a device that has no key and has not paired.
- `UI:N`: The attacker waits for a key press in the usual operation of the TV. The attacker does not cause the key press, and the user does no other action.
- `S:U`: The defect and its effects are in the remote.
- `C:L`: The attacker receives two bytes of memory and cannot select the address. The bytes are not identified as secret data.
- `I:N`: The request does not change data on the remote.
- `A:N`: The remote operates correctly before and after the request.

### CVSS v4.0

- `AV:A`: The attacker must be in Bluetooth range of the remote.
- `AC:L`: The attacker defeats no protection, because the request does not require authentication.
- `AT:N`: The remote advertises after each key press and after a restart. The score assumes that the attacker connects before the paired TV, which is not tested.
- `PR:N`: The remote answers the request on an unencrypted link, from a device that has no key and has not paired.
- `UI:N`: The attacker waits for a key press in the usual operation of the TV. The attacker does not cause the key press, and the user does no other action.
- `VC:L`: The attacker receives two bytes of memory and cannot select the address. The bytes are not identified as secret data.
- `VI:N`: The request does not change data on the remote.
- `VA:N`: The remote operates correctly before and after the request.
- `SC:N`: The attack does not read data from the TV.
- `SI:N`: The attack does not change data on the TV.
- `SA:N`: The attack does not stop the TV.

## Proof of concept

`poc/find_information_handle_zero.py` connects to the remote with the address of the paired host and does not pair. It sends a Find Information request for handle `0x0100`. It prints the two bytes that the remote returns for handle 0. The script then writes `41414141` to handle `0x1F` and sends the request again. It reads the device name to show that the remote operates correctly.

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
6. Run `python poc/find_information_handle_zero.py --port <SERIAL_PORT> --target <REMOTE_BD_ADDR> --as <HOST_BD_ADDR>`.
7. Run the same command again to get the first value on a second connection.

Write each address in the format `00:11:22:33:44:55`. The script uses the host address as a public address. If the script does not find the remote, press a key on the remote and run the script again.

Use `--stir=` to skip the write between the two requests. The two values are then the same.

### Expected result

- The script prints `connected; 5.0 s to encrypt`.
- For each request, the script prints a line that ends with `1 entries`.
- The next line shows handle 0 and the two bytes, for example `handle 0x0000  two bytes 0x2901`.
- After the write, the script prints `write_req: accepted`, and the second request returns `0x0000`.
- The script prints a line that ends with `the remote is alive`.
- The result shows the two values for `first probe` and `second probe`. The script exits with status 0.

The first value is different on different connections. If the remote returns no entry for handle 0, the script exits with status 3.

## Mitigation

No fixed firmware and no workaround are known.

The vendor can correct the remote firmware:

- Read the start handle and the end handle as 16-bit values.
- Reject handle 0 with the error `Invalid Handle`.
- Keep the header of the table out of the handle range.
- Check the UUID length and the UUID pointer of an entry before the response builder uses them.
- Use the same range checks in all the discovery handlers.

## References

- https://cwe.mitre.org/data/definitions/125.html
- https://github.com/NordicSemiconductor/pc-ble-driver-py
