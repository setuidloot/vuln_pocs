# ERF3M90H remote starts its microphone without an authenticated key

| Field | Value |
|---|---|
| Internal ID | ERF3M90H-F7 |
| CVE | Not assigned |
| Vendor ID | None |
| Vendor | Hisense |
| Product | ERF3M90H voice remote |
| Type | Remote control |
| Platforms | Telink TC32 |
| Models | ERF3M90H |
| Affected versions | firmware revision V1.2, software revision V1.07 |
| Fixed versions | None known |
| CWE | CWE-862 |
| CVSS v3.1 | 6.5 MEDIUM `CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N` |
| CVSS v4.0 | 7.1 HIGH `CVSS:4.0/AV:A/AC:L/AT:N/PR:N/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N` |
| Credit | Matthew McCord (blacksheep@mccord.ai) |
| Advisory | None |

## Summary

The Hisense ERF3M90H voice remote does not require an authenticated key for its Bluetooth Low Energy (LE) attributes. A device that completes an unauthenticated pairing can start the microphone with one write. An attacker in Bluetooth range can record the sound near the remote. The attacker can also receive each key that the user presses.

## Affected products

The defect is in the firmware of the ERF3M90H remote. It is confirmed on a remote with firmware revision V1.2 and software revision V1.07.

The status of other firmware versions and other Hisense remotes is not known.

## Vulnerability details

The attribute table is at `0x01AB10` in flash and has 83 entries. Each entry has a permission byte. The value is `0x01` or `0x03` in all the entries, and these values set no authentication requirement.

The remote sends notifications only on an encrypted link. It does not check how the device got the key. Just Works pairing gives a key without authentication, and the remote accepts that key for the microphone and for the key presses.

The command parser at `0x0095A8` accepts three commands that start the microphone:

| Attribute | Handle | Command |
|---|---|---|
| Voice command characteristic | `0x1F` | `0C` |
| Voice command characteristic | `0x1F` | `0E` |
| Human interface device (HID) report `0x5E` | `0x4C` | `5A 01` |

The third command uses a different service. The Report Reference descriptor declares report `0x5E` as an output, but the HID report map declares it as an input only. A change to the voice service alone does not remove this command.

For each command, the remote sends the sound as notifications on handle `0x21`. Each notification has 160 bytes of 4-bit IMA ADPCM audio.

A capture stops after 20 s. A device can stop the microphone and start it again before this limit, and the remote sets no limit on the number of captures.

The remote also starts the microphone when the user presses the voice key. It sends that audio to a device that enabled the notifications, and the device does not send a command.

## Attack requirements

- The attacker is in Bluetooth range of the remote.
- The remote is paired with a host.
- The attacker uses a Bluetooth LE adapter with an address that the attacker can change.
- The attacker reads the address of the remote and the address of the host from an advertising packet.

The remote accepts a Just Works pairing from a device that uses the address of the paired host. It does not ask for the existing key. The attacker needs no key, no account and no physical access.

The remote does not have to be in pairing mode. The remote advertises for about 7.7 s after a key press, and it is silent between key presses. It also advertises immediately after a restart. The attacker waits for a key press in the usual operation of the TV and connects in this time.

The scores assume that the attacker connects before the paired TV. This assumption is not tested.

The attack is not confirmed with a TV in range. A TV that connects to the remote first can keep the attacker from the link.

## Impact

The attacker receives these data:

- Sound near the remote. A continuous capture of 300 s is confirmed, and speech in the audio is clear.
- Each key that the user presses, if the attacker enables the notifications of the HID input reports.

A blue light on the remote flashes during a capture. A person who looks at the remote can see that the microphone is on. The light does not show that a device receives the key presses.

The capture does not change data on the remote, and the remote operates correctly during and after the capture. The pairing is a different operation, and it replaces the key of the paired host.

## CVSS rationale

### CVSS v3.1

- `AV:A`: The attacker must be in Bluetooth range of the remote.
- `AC:L`: The attacker uses a fixed sequence, and the remote sends the necessary address in its advertising packets.
- `PR:N`: The attacker starts with no key. The remote accepts a Just Works pairing from a device that uses the address of the paired host.
- `UI:N`: The attacker waits for a key press in the usual operation of the TV. The attacker does not cause the key press, and the user does no other action.
- `S:U`: The defect and its effects are in the remote.
- `C:H`: The attacker receives room audio and each key press.
- `I:N`: The capture does not change data on the remote.
- `A:N`: The remote operates correctly during and after the capture. The score does not include the replaced key.

### CVSS v4.0

- `AV:A`: The attacker must be in Bluetooth range of the remote.
- `AC:L`: The attacker defeats no protection, because the attributes do not require an authenticated key.
- `AT:N`: The remote advertises after each key press and after a restart. The score assumes that the attacker connects before the paired TV, which is not tested.
- `PR:N`: The attacker starts with no key. The remote accepts a Just Works pairing from a device that uses the address of the paired host.
- `UI:N`: The attacker waits for a key press in the usual operation of the TV. The attacker does not cause the key press, and the user does no other action.
- `VC:H`: The attacker receives room audio and each key press.
- `VI:N`: The capture does not change data on the remote.
- `VA:N`: The remote operates correctly during and after the capture. The score does not include the replaced key.
- `SC:N`: The attack does not read data from the TV.
- `SI:N`: The attack does not change data on the TV.
- `SA:N`: The attack does not stop the TV.

## Proof of concept

`poc/voice_capture.py` connects to the remote with the address of the paired host and completes a Just Works pairing. It enables the audio notifications and writes `0C` to handle `0x1F`. The script decodes the audio and writes it to a WAV file.

The PoC uses the `0C` command only. It does not send `0E` or `5A 01`, and it does not record key presses.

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

Write each address in the format `00:11:22:33:44:55`. The script uses the host address as a public address. If the script does not find the remote, press a key on the remote and run the script again. Use `--listen` to change the capture time. For a long capture, the script stops and starts the microphone each 17 s.

### Expected result

- The script prints `connected; 5.0 s to encrypt`, and then a line that starts with `encrypted:`.
- The script prints `auth_status bonded=1`.
- The script prints `MIC_OPEN: accepted` and lines that start with `audio frame`.
- The script prints the number of samples and the file name `voice.wav`. The file contains the sound near the remote.

The blue light on the remote flashes during the capture. If the pairing does not complete, the script prints `encryption failed` and exits with status 1.

## Mitigation

No fixed firmware is known. A user can look for the blue light, which flashes when the microphone is on.

The vendor can correct the remote firmware:

- Require an authenticated key for each attribute that starts the microphone. Include the HID report at handle `0x4C`.
- Require an authenticated key before the remote enables audio or key press notifications.
- Remove the start command from the HID report if the product does not use it.
- Do not use the 20 s limit as a protection, because a device can start a new capture.
- Keep the blue light, and connect it to the microphone power in hardware.

## References

- https://cwe.mitre.org/data/definitions/862.html
- https://github.com/NordicSemiconductor/pc-ble-driver-py
