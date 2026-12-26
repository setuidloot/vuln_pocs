# ERF3M90H remote accepts a firmware image without a signature check

| Field | Value |
|---|---|
| Internal ID | ERF3M90H-F3 |
| CVE | Not assigned |
| Vendor ID | None |
| Vendor | Hisense |
| Product | ERF3M90H voice remote |
| Type | Remote control |
| Platforms | Telink TC32 |
| Models | ERF3M90H |
| Affected versions | firmware revision V1.2, software revision V1.07 |
| Fixed versions | None known |
| CWE | CWE-347 |
| CVSS v3.1 | 8.8 HIGH `CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H` |
| CVSS v4.0 | 8.7 HIGH `CVSS:4.0/AV:A/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N` |
| Credit | Matthew McCord (blacksheep@mccord.ai) |
| Advisory | None |

## Summary

The Hisense ERF3M90H voice remote has a firmware update interface on Bluetooth Low Energy (LE). The remote does not check a signature or a digest of the image. An attacker in Bluetooth range uploads a changed image to the update bank of the remote. The upload is confirmed on a remote. The start of the uploaded image is not tested.

## Affected products

The defect is in the firmware of the ERF3M90H remote. It is confirmed on a remote with firmware revision V1.2 and software revision V1.07.

The status of other firmware versions and other Hisense remotes is not known.

## Vulnerability details

The update interface uses the attribute with handle `0x4F`. Each command starts with the byte `5C`. The remote sends each reply as a notification.

| Command | Function | Reply |
|---|---|---|
| `5C 82 00` | Version query | `5C F9` and the version text |
| `5C 83 00` | Status query | `5C F7` |
| `5C F0` | Header: a constant of 2 bytes, 4 bytes that are not used, and the size | `5C F8` |
| `5C F1` | Block: an index of 16 bits and 16 bytes of data | `5C F0` |
| `5C 84` | Activation | None |

The header handler at `0x00DB50` compares the 2 bytes with a constant. The constant is the same in each copy of the firmware, at offset `0x14` of the image. If the constant is wrong, the reply is `5C F4`. The handler also checks the size, which is in units of 128 bytes. It then erases the update bank at `0x040000`.

The block handler at `0x00DABC` writes each block to the update bank. It writes byte 8 of block 0 as `0xFF`, so an incomplete image has no valid start mark.

The activation handler at `0x00DA24` reads the image length from the update bank and checks its range. It then sets the start flag in the non-volatile memory.

No handler checks a signature, a digest or a checksum of the image. All the checks use a constant or a value that the sender supplies.

A remote accepts a changed image of 112887 bytes. The changed image has the version text `V9.99`. The remote accepts the header and stores all 7056 blocks, and it sends the reply `5C F0` for each block.

## Attack requirements

- The attacker is in Bluetooth range of the remote.
- The remote is paired with a host.
- The attacker uses a Bluetooth LE adapter with an address that the attacker can change.
- The attacker reads the address of the remote and the address of the host from an advertising packet.

The attacker needs no key, no account and no physical access. The remote does not have to be in pairing mode, and the user does nothing. An idle remote accepts a connection in about 5 s.

The attack is not confirmed with a TV in range. A TV that connects to the remote first can keep the attacker from the link.

The attacker also needs a copy of the firmware image of the remote, or the 2 bytes of the constant.

## Impact

The attacker replaces the content of the update bank with an image that the attacker selects. This result is confirmed.

The effect of the activation is not tested. The firmware code sets the start flag and does not check the image. If the boot ROM starts the uploaded image, the attacker controls the remote. The code of the attacker then controls the microphone, the keys, the infrared transmitter and the radio. It can also stop all functions of the remote.

The impact metrics of the score use this assumption.

## CVSS rationale

### CVSS v3.1

- `AV:A`: The attacker must be in Bluetooth range of the remote.
- `AC:L`: The attacker uses a fixed sequence, and the remote sends the necessary address in its advertising packets.
- `PR:N`: The attacker needs no key. The remote accepts a new pairing from a device that uses the host address.
- `UI:N`: An idle remote accepts the connection and the commands without an action from the user.
- `S:U`: The defect and its effects are in the remote.
- `C:H`: Replacement firmware controls the microphone and the keys. This assumes that the boot ROM starts the uploaded image.
- `I:H`: The remote writes the image to flash memory and sets the start flag without a signature check.
- `A:H`: Replacement firmware can stop each function of the remote. This assumes that the boot ROM starts the uploaded image.

### CVSS v4.0

- `AV:A`: The attacker must be in Bluetooth range of the remote.
- `AC:L`: The attacker defeats no protection, because the image has no signature.
- `AT:N`: An idle remote accepts the connection in its usual state. The score does not include a TV that connects first.
- `PR:N`: The attacker needs no key. The remote accepts a new pairing from a device that uses the host address.
- `UI:N`: An idle remote accepts the connection and the commands without an action from the user.
- `VC:H`: Replacement firmware controls the microphone and the keys. This assumes that the boot ROM starts the uploaded image.
- `VI:H`: The remote writes the image to flash memory and sets the start flag without a signature check.
- `VA:H`: Replacement firmware can stop each function of the remote. This assumes that the boot ROM starts the uploaded image.
- `SC:N`: The attack does not read data from the TV.
- `SI:N`: The attack does not change data on the TV.
- `SA:N`: The attack does not stop the TV.

## Proof of concept

The directory `poc/` contains 2 scripts. Each script connects to the remote with the address of the paired host.

- `ota_unsigned_update.py` sends a version query and a header with a wrong constant. It does not pair, and it does not change the remote.
- `firmware_unsigned_install.py` pairs with the remote and uploads a firmware image. Before the upload, it changes the version text in the image from `V1.07` to `V9.99`.

### Requirements

- A Windows, Linux or macOS host with an x86-64 build of Python 3.7 to 3.10. On macOS, use the Python from python.org.
- An nRF52840 USB dongle.
- The Python package: `pip install --only-binary :all: -r poc/requirements.txt`.
- A Bluetooth LE scanner that shows the raw advertising data.

The option `--only-binary :all:` selects packages that do not need a compiler.

The `pc-ble-driver-py` package contains the firmware for the dongle. The file is `hex/sd_api_v5/connectivity_4.1.4_usb_with_s132_5.1.0_dfu_pkg.zip`, in the directory of the `pc_ble_driver_py` module.
- For `firmware_unsigned_install.py`: a copy of the firmware image of the remote, as the file `<IMAGE>`. This repository does not contain the image.

### Usage

1. Program the dongle with the connectivity firmware.
2. Scan for the remote and record its address as `<REMOTE_BD_ADDR>`.
3. In the advertising data, find the manufacturer-specific field that starts with `0D 00`.
4. Read the 6 bytes after `0D 00` and keep their order. This is `<HOST_BD_ADDR>`.
5. Turn off the paired host, or move it out of range.
6. Run `python poc/ota_unsigned_update.py --port <SERIAL_PORT> --target <REMOTE_BD_ADDR> --as <HOST_BD_ADDR>`.
7. Run `python poc/firmware_unsigned_install.py --port <SERIAL_PORT> --target <REMOTE_BD_ADDR> --as <HOST_BD_ADDR> --image <IMAGE>`.
8. Run the command of step 7 again with `--confirm-install --no-activate`.

Write each address in the format `00:11:22:33:44:55`. The script uses the host address as a public address.

Step 7 pairs with the remote and writes no image. The pairing replaces the key of the host, so the host must pair with the remote again. Step 8 erases the update bank and uploads all blocks. It does not set the start flag, and the remote continues to use its installed firmware.

Caution: without `--no-activate`, the script sends the activation command. The result of this command is not tested. If the remote cannot start the uploaded image, only a flash programmer can repair the remote.

### Expected result

For step 6:

- The version query gets a reply that starts with `5cf9`.
- The header with a wrong constant gets a reply that starts with `5cf4`.
- The result shows `version query     answered` and `wrong constant    refused`. The script exits with status 0.

For step 7:

- The script prints the software revision, the firmware revision and the version of the update interface.
- The script prints `stopping: this was a dry run` and exits with status 0.

For step 8:

- The script prints a reply that ends with `header accepted, bank erased, session open`.
- The script prints a progress line for each 256 blocks.
- The script prints `stopping before activate, as asked` and exits with status 0.

## Mitigation

No fixed firmware and no workaround are known.

The vendor can correct the remote firmware:

- Sign each firmware image, and check the signature before the remote sets the start flag.
- Keep the public key in memory that an update cannot change.
- Require an authenticated key before the remote accepts a command on the update interface.
- Refuse an image with a version that is older than the installed version.

## References

- https://cwe.mitre.org/data/definitions/347.html
- https://github.com/NordicSemiconductor/pc-ble-driver-py
