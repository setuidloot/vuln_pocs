# ERF3M90H remote erases its pairing records after an unauthenticated one-byte write

| Field | Value |
|---|---|
| Internal ID | ERF3M90H-F4 |
| CVE | Not assigned |
| Vendor ID | None |
| Vendor | Hisense |
| Product | ERF3M90H voice remote |
| Type | Remote control |
| Platforms | Telink TC32 |
| Models | ERF3M90H |
| Affected versions | firmware revision V1.2, software revision V1.07 |
| Fixed versions | None known |
| CWE | CWE-306 |
| CVSS v3.1 | 6.5 MEDIUM `CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H` |
| CVSS v4.0 | 7.1 HIGH `CVSS:4.0/AV:A/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:H/SC:N/SI:N/SA:N` |
| Credit | Matthew McCord (blacksheep@mccord.ai) |
| Advisory | None |

## Summary

The Hisense ERF3M90H voice remote has an undocumented Bluetooth Low Energy (LE) attribute that erases all its pairing records. The remote accepts the one-byte command from a device that is not paired. An attacker in Bluetooth range can stop the Bluetooth functions of the remote. The functions do not return until the user starts the pairing mode with a key combination and pairs the remote again.

## Affected products

The defect is in the firmware of the ERF3M90H remote. It is confirmed on a remote with firmware revision V1.2 and software revision V1.07.

The status of other firmware versions and other Hisense remotes is not known.

## Vulnerability details

The remote has a vendor service with the UUID `3a692a06-0000-1000-8000-00805f587e61`. The attribute at handle `0x53` accepts commands for this service. Its permissions do not require authentication or encryption.

When a device writes the byte `01` to handle `0x53`, the remote does these operations:

- The write handler at `0x00A40C` starts the function at `0x00B884`.
- The function erases the four pairing records and writes the change to the non-volatile record store at `0x06E000`.
- The remote replies with a success status and closes the link after about 15 ms.

The change stays after a power cycle. The remote then has no paired host, and it does not advertise. A key press does not start the advertising again.

The address of the device is the only check. When a device connects, the remote looks for its address in the pairing records. If no record has the address, the remote closes the link after about 145 ms. A Bluetooth address is not a secret, and the remote sends the address of the paired host in its advertising packets.

## Attack requirements

- The attacker is in Bluetooth range of the remote.
- The remote is paired with a host.
- The attacker uses a Bluetooth LE adapter with an address that the attacker can change.
- The attacker reads the address of the remote and the address of the host from an advertising packet.

The attacker needs no key, no account and no physical access. The remote does not have to be in pairing mode. The remote advertises for about 7.7 s after a key press, and it is silent between key presses. It also advertises immediately after a restart. The attacker waits for a key press in the usual operation of the TV and connects in this time.

The scores assume that the attacker connects before the paired TV. This assumption is not tested.

The attack is not confirmed with a TV in range. A TV that connects to the remote first can keep the attacker from the link.

## Impact

After the write, the paired host cannot connect to the remote. The voice function and the other Bluetooth functions stop. The infrared control of the TV continues.

The user must hold a key combination to start the pairing mode, and then pair the remote with the host again. The remote gives no indication that the records are erased.

The remote sets no limit on the number of writes. An attacker who stays in range can erase each new pairing.

## CVSS rationale

### CVSS v3.1

- `AV:A`: The attacker must be in Bluetooth range of the remote.
- `AC:L`: The attacker uses a fixed sequence, and the remote sends the necessary address in its advertising packets.
- `PR:N`: The remote accepts the write on an unencrypted link, from a device that has no key and has not paired.
- `UI:N`: The attacker waits for a key press in the usual operation of the TV. The attacker does not cause the key press, and the user does no other action.
- `S:U`: The defect and its effects are in the remote.
- `C:N`: The write returns no data to the attacker.
- `I:N`: The attacker does not control the new content of the records. The availability metric includes the loss of the records.
- `A:H`: All Bluetooth operation stops until the user starts the pairing mode and pairs the remote again.

### CVSS v4.0

- `AV:A`: The attacker must be in Bluetooth range of the remote.
- `AC:L`: The attacker defeats no protection, because the attribute does not require authentication.
- `AT:N`: The remote advertises after each key press and after a restart. The score assumes that the attacker connects before the paired TV, which is not tested.
- `PR:N`: The remote accepts the write on an unencrypted link, from a device that has no key and has not paired.
- `UI:N`: The attacker waits for a key press in the usual operation of the TV. The attacker does not cause the key press, and the user does no other action.
- `VC:N`: The write returns no data to the attacker.
- `VI:N`: The attacker does not control the new content of the records. The availability metric includes the loss of the records.
- `VA:H`: All Bluetooth operation stops until the user starts the pairing mode and pairs the remote again.
- `SC:N`: The attack does not read data from the TV.
- `SI:N`: The attack does not change data on the TV.
- `SA:N`: The attack does not stop the TV.

## Proof of concept

`poc/bond_erase.py` connects to the remote with the address of the paired host and does not pair. It reads the device name to show that the remote answers, and then writes `01` to handle `0x53`. The script then scans for the remote again. An erased remote does not advertise, so the second scan finds no remote.

### Requirements

- A Windows, Linux or macOS host with an x86-64 build of Python 3.7 to 3.10. On macOS, use the Python from python.org.
- An nRF52840 USB dongle.
- The Python package: `pip install --only-binary :all: -r poc/requirements.txt`.
- A Bluetooth LE scanner that shows the raw advertising data.

The option `--only-binary :all:` selects packages that do not need a compiler.

The `pc-ble-driver-py` package contains the firmware for the dongle. The file is `hex/sd_api_v5/connectivity_4.1.4_usb_with_s132_5.1.0_dfu_pkg.zip`, in the directory of the `pc_ble_driver_py` module.

### Usage

The PoC erases the pairing records, and it cannot restore them. After the test, hold the pairing key combination and pair the remote with the host again.

1. Program the dongle with the connectivity firmware.
2. Scan for the remote and record its address as `<REMOTE_BD_ADDR>`.
3. In the advertising data, find the manufacturer-specific field that starts with `0D 00`.
4. Read the 6 bytes after `0D 00` and keep their order. This is `<HOST_BD_ADDR>`.
5. Turn off the paired host, or move it out of range.
6. Run `python poc/bond_erase.py --port <SERIAL_PORT> --target <REMOTE_BD_ADDR> --as <HOST_BD_ADDR> --confirm-bond-erase`.
7. When the script prints `Press a key on the remote now`, press a key on the remote.
8. Wait until the script stops. The second scan takes 60 s.

Write each address in the format `00:11:22:33:44:55`. The script uses the host address as a public address. If the script does not find the remote, press a key on the remote and run the script again. Without `--confirm-bond-erase`, the script prints a warning and stops. Use `--scan-timeout` to change the scan time.

### Expected result

- The script prints `connected; 5.0 s to encrypt`.
- The script prints `read 0x0003 = 536d6172745243 (SmartRC): the remote is alive`.
- The script prints `write_req: accepted`, and then a line that contains `disconnected by peer`.
- After the second scan, the script prints a line that starts with `no advertisement in 60 s after an accepted write`.
- The script exits with status 0.

If the remote still has the record of the host, the script exits with status 3. Status 2 shows that the remote did not answer before the write. Status 1 shows that the run gave no result.

### Verification only

This step is for verification only. The attack does not need it.

The key press in step 7 shows the difference between an erased remote and an idle remote. A paired remote that is idle stops its advertising, and a key press starts it again. An erased remote does not advertise after a key press.

## Mitigation

No fixed firmware is known. A user can hold the pairing key combination and pair the remote with the host again. This does not prevent a second attack.

The vendor can correct the remote firmware:

- Require an encrypted link with an authenticated key for the attribute at handle `0x53`.
- Erase the pairing records only after a local action, for example a key combination on the remote.
- Remove the vendor service from retail remotes if the product does not use it.
- If the command must stay, require a second write that contains a value from the remote.
- Use a light on the remote to show that it has no paired host.

## References

- https://cwe.mitre.org/data/definitions/306.html
- https://github.com/NordicSemiconductor/pc-ble-driver-py
