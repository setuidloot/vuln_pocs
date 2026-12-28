# ERF3M90H remote accepts a new pairing key from a spoofed host address

| Field | Value |
|---|---|
| Internal ID | ERF3M90H-F1 |
| CVE | Not assigned |
| Vendor ID | None |
| Vendor | Hisense |
| Product | ERF3M90H voice remote |
| Type | Remote control |
| Platforms | Telink TC32 |
| Models | ERF3M90H |
| Affected versions | firmware revision V1.2, software revision V1.07 |
| Fixed versions | None known |
| CWE | CWE-287 |
| CVSS v3.1 | 8.1 HIGH `CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:H` |
| CVSS v4.0 | 7.2 HIGH `CVSS:4.0/AV:A/AC:L/AT:N/PR:N/UI:N/VC:H/VI:N/VA:H/SC:N/SI:N/SA:N` |
| Credit | Matthew McCord (blacksheep@mccord.ai) |
| Advisory | None |

## Summary

The Hisense ERF3M90H voice remote accepts a new Bluetooth Low Energy (LE) pairing from any device that uses the address of the paired TV. It does not check that the device has the existing long-term key. The new key replaces the key of the TV. An attacker in Bluetooth range gets a trusted link to the remote, which gives room audio and key presses, and the TV loses its link.

## Affected products

The defect is in the firmware of the ERF3M90H remote. It is confirmed on a remote with firmware revision V1.2 and software revision V1.07.

The status of other firmware versions and other Hisense remotes is not known.

## Vulnerability details

The paired host is usually a TV. The remote stores one record for each paired host in flash, at `0x074000`. A record contains the address and the 16-byte long-term key of the host.

When a device connects, the remote looks for its address in these records:

- If no record has the address, the remote closes the link after about 145 ms.
- If a record has the address, the remote keeps the link open and accepts a pairing request.

The address is the only check. A Bluetooth address is not a secret, and an attacker can set it on many adapters. The remote also sends the address of the paired host in its advertising packets, in the manufacturer-specific field.

The handler for the pairing request is at `0x015E86`. It does not ask the device to encrypt the link with the existing key. It does not check that the remote is in pairing mode. The remote replies with these pairing parameters:

| Parameter | Value | Effect |
|---|---|---|
| `bond` | 1 | The remote stores the new key |
| `mitm` | 0 | The remote does not authenticate the peer |
| `lesc` | 0 | The remote uses LE legacy pairing |
| `io_caps` | none | The remote uses the Just Works method, without a confirmation from the user |

The remote then writes the new key to the record of the paired host. The new key stays after a disconnection, and the remote refuses the previous key. The remote gives no light or sound when it stores the key.

## Attack requirements

- The attacker is in Bluetooth range of the remote.
- The remote is paired with a host.
- The attacker uses a Bluetooth LE adapter with an address that the attacker can change.
- The attacker reads the address of the remote and the address of the host from an advertising packet.

The attacker needs no key, no account and no physical access. The remote does not have to be in pairing mode. The remote advertises for about 7.7 s after a key press, and it is silent between key presses. It also advertises immediately after a restart. The attacker waits for a key press in the usual operation of the TV and connects in this time.

The scores assume that the attacker connects before the paired TV. This assumption is not tested.

The attack is not confirmed with a TV in range. A TV that connects to the remote first can keep the attacker from the link.

## Impact

The new key gives the attacker an encrypted link. The remote sends its notifications on this link, and the attacker receives these data:

- Sound near the remote. The attacker starts the microphone with a command.
- Each key that the user presses.

The attacker can disconnect, connect again and encrypt the link with the stored key.

The remote refuses the previous key and closes the link. The host cannot use the remote through Bluetooth until the user pairs them again. The reaction of a TV to the refused key is not known.

The attack changes the stored key only. It does not change the firmware or the settings of the remote.

## CVSS rationale

### CVSS v3.1

- `AV:A`: The attacker must be in Bluetooth range of the remote.
- `AC:L`: The attacker uses a fixed sequence, and the remote sends the necessary address in its advertising packets.
- `PR:N`: The attacker starts with no key and no account.
- `UI:N`: The attacker waits for a key press in the usual operation of the TV. The attacker does not cause the key press, and the user does no other action.
- `S:U`: The defect and its effects are in the remote.
- `C:H`: The attacker receives room audio and each key press.
- `I:N`: The attack does not change the firmware or the settings. The availability metric includes the loss of the stored key.
- `A:H`: The paired host cannot use the remote through Bluetooth until the user pairs them again.

### CVSS v4.0

- `AV:A`: The attacker must be in Bluetooth range of the remote.
- `AC:L`: The attacker defeats no protection, because the remote does not ask for the existing key.
- `AT:N`: The remote advertises after each key press and after a restart. The score assumes that the attacker connects before the paired TV, which is not tested.
- `PR:N`: The attacker starts with no key and no account.
- `UI:N`: The attacker waits for a key press in the usual operation of the TV. The attacker does not cause the key press, and the user does no other action.
- `VC:H`: The attacker receives room audio and each key press.
- `VI:N`: The attack does not change the firmware or the settings. The availability metric includes the loss of the stored key.
- `VA:H`: The paired host cannot use the remote through Bluetooth until the user pairs them again.
- `SC:N`: The attack does not read data from the TV.
- `SI:N`: The attack does not change data on the TV.
- `SA:N`: The attack does not stop the TV.

## Proof of concept

`poc/voice_capture.py` connects to the remote with the address of the paired host and completes a Just Works pairing. It does not use the existing key. The script then starts the microphone and writes the audio to a WAV file. The remote sends audio only on an encrypted link, so the audio shows that the remote trusts the new key.

The PoC shows the new pairing and the audio. It does not test the previous key, and it does not record key presses.

### Requirements

- A Windows, Linux or macOS host with an x86-64 build of Python 3.7 to 3.10. On macOS, use the Python from python.org.
- An nRF52840 USB dongle.
- The Python package: `pip install --only-binary :all: -r poc/requirements.txt`.
- A Bluetooth LE scanner that shows the raw advertising data.

The option `--only-binary :all:` selects packages that do not need a compiler.

The `pc-ble-driver-py` package contains the firmware for the dongle. The file is `hex/sd_api_v5/connectivity_4.1.4_usb_with_s132_5.1.0_dfu_pkg.zip`, in the directory of the `pc_ble_driver_py` module.

### Usage

The PoC replaces the key of the paired host. After the test, pair the remote with the host again.

1. Program the dongle with the connectivity firmware.
2. Scan for the remote and record its address as `<REMOTE_BD_ADDR>`.
3. In the advertising data, find the manufacturer-specific field that starts with `0D 00`.
4. Read the 6 bytes after `0D 00` and keep their order. This is `<HOST_BD_ADDR>`.
5. Turn off the paired host, or move it out of range.
6. Run `python poc/voice_capture.py --port <SERIAL_PORT> --target <REMOTE_BD_ADDR> --as <HOST_BD_ADDR> --wav voice.wav`.
7. Speak near the remote for 15 s.

Write each address in the format `00:11:22:33:44:55`. The script uses the host address as a public address. If the script does not find the remote, press a key on the remote and run the script again. Use `--listen` to change the capture time.

### Expected result

- The script prints `connected; 5.0 s to encrypt`, and then a line that starts with `encrypted:`.
- The script prints `auth_status bonded=1`. The remote now has the key of the attacker.
- The script prints `MIC_OPEN: accepted` and lines that start with `audio frame`.
- The file `voice.wav` contains the sound near the remote.

The blue light on the remote flashes during the capture. If the pairing does not complete, the script prints `encryption failed` and exits with status 1.

## Mitigation

No fixed firmware is known. A user can pair the remote with the TV again, which replaces the key of the attacker. This does not prevent a second attack.

The vendor can correct the remote firmware:

- When a device uses a stored address, start encryption with the stored key. If the device does not have the key, close the link and keep the record.
- Accept a pairing request only in a pairing mode that the user starts with a button.
- Use LE Secure Connections with an authenticated method, for example out-of-band data through the infrared channel.
- Remove the host address from the advertising packets.

## References

- https://cwe.mitre.org/data/definitions/287.html
- https://github.com/NordicSemiconductor/pc-ble-driver-py
