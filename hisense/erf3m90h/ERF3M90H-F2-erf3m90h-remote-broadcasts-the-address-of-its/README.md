# ERF3M90H remote broadcasts the address of its paired host

| Field | Value |
|---|---|
| Internal ID | ERF3M90H-F2 |
| CVE | Not assigned |
| Vendor ID | None |
| Vendor | Hisense |
| Product | ERF3M90H voice remote |
| Type | Remote control |
| Platforms | Telink TC32 |
| Models | ERF3M90H |
| Affected versions | firmware revision V1.2, software revision V1.07 |
| Fixed versions | None known |
| CWE | CWE-200 |
| CVSS v3.1 | 4.3 MEDIUM `CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N` |
| CVSS v4.0 | 5.3 MEDIUM `CVSS:4.0/AV:A/AC:L/AT:N/PR:N/UI:N/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N` |
| Credit | Matthew McCord (blacksheep@mccord.ai) |
| Advisory | None |

## Summary

The Hisense ERF3M90H voice remote puts the Bluetooth address of its paired host in its advertising packets. The packets are not encrypted. A receiver in Bluetooth range reads the address and does not connect to the remote or pair with it.

## Affected products

The defect is in the firmware of the ERF3M90H remote. It is confirmed on a remote with firmware revision V1.2 and software revision V1.07.

The status of other firmware versions and other Hisense remotes is not known.

## Vulnerability details

The remote keeps the address of its paired host in its bonding record. While the remote has no connection, it sends advertising packets on the Bluetooth Low Energy (LE) channels 37, 38 and 39. These packets contain the address in 2 places.

The first place is the manufacturer-specific field of an `ADV_IND` packet. The field has this content:

| Bytes | Meaning |
|---|---|
| `0D 00` | Company identifier `0x000D` |
| 6 bytes | Address of the paired host, in the order in which an address is written |
| `45 52 46 33 4D 39 30` | The text `ERF3M90` |

The second place is the `InitA` field of an `ADV_DIRECT_IND` packet. This field contains the same address in the usual Bluetooth byte order, which is the opposite order.

The remote also sends a second `ADV_IND` payload. Its manufacturer-specific field contains only the text `ERF3M90ADV` and no address.

A host does not need the address in the `ADV_IND` packet to find its remote. The host scans for the remote and knows the address of the remote from the pairing.

## Attack requirements

- The attacker is in Bluetooth range of the remote.
- The remote is paired with a host.
- The attacker uses a Bluetooth LE receiver that shows advertising packets.

The attacker needs no key, no account and no physical access. The attacker does not transmit. The remote does not have to be in pairing mode. The remote sends the packets for about 7.7 s after a key press, and it is silent between key presses. The attacker waits for a key press in the usual operation of the TV.

## Impact

The attacker reads one identifier: the Bluetooth address of the host that the remote is paired with. The attacker does not read user data.

The address does not change, so it identifies the same remote and the same host at a later time. A change of the address shows that the remote has a new pairing.

The remote accepts a new pairing from a device that uses this address. ERF3M90H-F1 is the description of that defect. The packet gives the attacker the value that the attack in ERF3M90H-F1 needs.

Reception does not change data on the remote and does not stop the remote.

## CVSS rationale

### CVSS v3.1

- `AV:A`: The attacker must be in Bluetooth range of the remote.
- `AC:L`: One advertising packet contains the full address.
- `PR:N`: The receiver does not connect and does not pair.
- `UI:N`: The attacker waits for a key press in the usual operation of the TV. The attacker does not cause the key press, and the user does no other action.
- `S:U`: The defect and its effect are in the remote.
- `C:L`: The packet discloses one identifier and no user data.
- `I:N`: Reception does not change data on the remote.
- `A:N`: Reception does not stop the remote.

### CVSS v4.0

- `AV:A`: The attacker must be in Bluetooth range of the remote.
- `AC:L`: The attacker defeats no protection, because the packets are not encrypted.
- `AT:N`: The remote sends the packets after each key press. The attacker only receives, so a TV that connects does not prevent the attack.
- `PR:N`: The receiver does not connect and does not pair.
- `UI:N`: The attacker waits for a key press in the usual operation of the TV. The attacker does not cause the key press, and the user does no other action.
- `VC:L`: The packet discloses one identifier and no user data.
- `VI:N`: Reception does not change data on the remote.
- `VA:N`: Reception does not stop the remote.
- `SC:N`: The attack does not read data from the TV.
- `SI:N`: The attack does not change data on the TV.
- `SA:N`: The attack does not stop the TV.

## Proof of concept

`poc/host_address_disclosure.py` listens for the advertising packets of ERF3M90H remotes and prints the address of the paired host. It does not transmit to the remote, and it takes no address as input.

The script has 2 modes. The `sniffer` mode reads the `ADV_IND` and the `ADV_DIRECT_IND` packets. The `connectivity` mode reads only the `ADV_IND` packets.

### Requirements

- An nRF52840 USB dongle.
- For the `sniffer` mode: the nRF Sniffer for Bluetooth LE firmware on the dongle.
- For the `sniffer` mode: Python 3.7 or later with `pip install pyserial`.
- For the `connectivity` mode: an x86-64 build of Python 3.7 to 3.10 with `pip install --only-binary :all: -r poc/requirements.txt`.

In the `connectivity` mode, the dongle uses the connectivity firmware. The `pc-ble-driver-py` package contains it. The file is `hex/sd_api_v5/connectivity_4.1.4_usb_with_s132_5.1.0_dfu_pkg.zip`, in the directory of the `pc_ble_driver_py` module.

### Usage

1. Program the dongle with the firmware for the mode.
2. Put the paired remote in range of the dongle.
3. Run `python poc/host_address_disclosure.py --port <SERIAL_PORT>`.
4. For the `connectivity` mode, add `--mode connectivity` to the command.

The script listens for 60 s. Use `--seconds` to change this time. Use `--target <REMOTE_BD_ADDR>` to show only one remote.

If the script receives no packet, press a key on the remote and run the script again.

### Expected result

- For the first packet with an address, the script prints a line that ends with `publishes` and the host address.
- In the `sniffer` mode, the script also prints a line with `ADV_DIRECT_IND` that ends with `names` and the same address.
- The result shows the address of the remote and a line `paired host` for each source.
- The script exits with status 0.

Status 3 means that the script received no packet with a host address.

## Mitigation

No fixed firmware and no workaround are known.

The vendor can correct the remote firmware:

- Remove the host address from the manufacturer-specific field.
- Use resolvable private addresses, so that only the paired host can identify the remote and its peer.
- Put only the service UUID and the appearance in the advertising data.

## References

- https://cwe.mitre.org/data/definitions/200.html
- https://www.nordicsemi.com/Products/Development-tools/nRF-Sniffer-for-Bluetooth-LE
- https://github.com/NordicSemiconductor/pc-ble-driver-py
