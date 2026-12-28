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

The Hisense ERF3M90H voice remote has a firmware update interface on Bluetooth Low Energy (LE). The remote does not check a signature or a digest of the image. Its only check is a sum of the image bytes, which the sender calculates. An attacker in Bluetooth range uploads a changed image, and the remote starts it. This result is confirmed on a remote.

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
| `5C 84` | Activation | `5C F5` and `5C F6`, or `5C F2` |

The header handler at `0x00DB50` compares the 2 bytes with a constant. The constant is the same in each copy of the firmware, at offset `0x14` of the image. If the constant is wrong, the reply is `5C F4`. The handler also checks the size, which is in units of 128 bytes. It then erases the update bank at `0x040000`.

The block handler at `0x00DABC` writes each block to the update bank. It writes byte 8 of block 0 as `0xFF`, so an incomplete image has no valid start mark.

The activation handler at `0x00DA24` reads the image length from the update bank and checks its range. If the length is out of range, the reply is `5C F2`.

A check then runs on a timer. The function at `0x00D9B4` adds all bytes of the image in the update bank. It subtracts the 4 bytes at offset `0x04` and adds the constant `0x3FC`. The function at `0x00DCE8` compares the result with the word at offset `0x04`.

If the values are equal, the remote sends `5C F5` and `5C F6`. It then restarts and starts the uploaded image. If the values are not equal, the remote sends `5C F2` and continues to use its installed firmware.

The sum uses no key. A sender calculates the word at offset `0x04` from the image. The sum uses the value `0xFF` for byte 8, because the block handler writes this value.

No handler checks a signature or a digest of the image. All the checks use a constant or a value that the sender supplies.

A remote accepts and starts a changed image of 112887 bytes. The changed image has the version text `V1.08` and the binary version 1.08 at offset `0x16`. The remote stores all 7056 blocks and sends `5C F5` and `5C F6`. It then restarts without a power cycle. Before the update, the software revision and the update interface show `V1.07`. After the restart, they show `V1.08`.

## Attack requirements

- The attacker is in Bluetooth range of the remote.
- The remote is paired with a host.
- The attacker uses a Bluetooth LE adapter with an address that the attacker can change.
- The attacker reads the address of the remote and the address of the host from an advertising packet.

The attacker needs no key, no account and no physical access. The remote does not have to be in pairing mode. The remote advertises for about 7.7 s after a key press, and it is silent between key presses. It also advertises immediately after a restart. The attacker waits for a key press in the usual operation of the TV and connects in this time.

The scores assume that the attacker connects before the paired TV. This assumption is not tested.

The attack is not confirmed with a TV in range. A TV that connects to the remote first can keep the attacker from the link.

The attacker also needs a copy of the firmware image of the remote, or the 2 bytes of the constant.

## Impact

The attacker replaces the firmware of the remote with an image that the attacker selects, and the remote starts the image. This result is confirmed with an image that has changed version data.

Firmware from the attacker controls the microphone, the keys, the infrared transmitter and the radio. It can also stop all functions of the remote.

## CVSS rationale

### CVSS v3.1

- `AV:A`: The attacker must be in Bluetooth range of the remote.
- `AC:L`: The attacker uses a fixed sequence, and the remote sends the necessary address in its advertising packets.
- `PR:N`: The attacker needs no key. The remote accepts a new pairing from a device that uses the host address.
- `UI:N`: The attacker waits for a key press in the usual operation of the TV. The attacker does not cause the key press, and the user does no other action.
- `S:U`: The defect and its effects are in the remote.
- `C:H`: Replacement firmware controls the microphone and the keys.
- `I:H`: The remote writes the image to flash memory and starts it without a signature check.
- `A:H`: Replacement firmware can stop each function of the remote.

### CVSS v4.0

- `AV:A`: The attacker must be in Bluetooth range of the remote.
- `AC:L`: The attacker defeats no protection, because the image has no signature.
- `AT:N`: The remote advertises after each key press and after a restart. The score assumes that the attacker connects before the paired TV, which is not tested.
- `PR:N`: The attacker needs no key. The remote accepts a new pairing from a device that uses the host address.
- `UI:N`: The attacker waits for a key press in the usual operation of the TV. The attacker does not cause the key press, and the user does no other action.
- `VC:H`: Replacement firmware controls the microphone and the keys.
- `VI:H`: The remote writes the image to flash memory and starts it without a signature check.
- `VA:H`: Replacement firmware can stop each function of the remote.
- `SC:N`: The attack does not read data from the TV.
- `SI:N`: The attack does not change data on the TV.
- `SA:N`: The attack does not stop the TV.

## Proof of concept

The directory `poc/` contains 2 scripts. Each script connects to the remote with the address of the paired host.

- `ota_unsigned_update.py` sends a version query and a header with a wrong constant. It does not pair, and it does not change the remote.
- `firmware_unsigned_install.py` pairs with the remote, uploads a firmware image and sends the activation command. Before the upload, it changes the version data in the image and calculates the word at offset `0x04`.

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
7. Run `python poc/firmware_unsigned_install.py --port <SERIAL_PORT> --target <REMOTE_BD_ADDR> --as <HOST_BD_ADDR> --image <IMAGE> --set-version V1.08 --set-binary-version 1.08`.
8. Run the command of step 7 again with `--confirm-install --no-activate`.
9. Run the command of step 7 again with `--confirm-install`.

Write each address in the format `00:11:22:33:44:55`. The script uses the host address as a public address. If the script does not find the remote, press a key on the remote and run the script again.

Step 7 pairs with the remote and writes no image. The pairing replaces the key of the host, so the host must pair with the remote again. Step 8 erases the update bank and uploads all blocks. It does not send the activation command, and the remote continues to use its installed firmware. Step 9 uploads all blocks again and sends the activation command.

The option `--old-version` gives the version text in the image, if it is not `V1.07`.

A long transfer can cause write errors on the dongle. The script sends a block again after an error.

Caution: step 9 replaces the firmware of the remote. If the uploaded image does not operate, only a flash programmer can repair the remote.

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

For step 9:

- After the last block, the script prints 2 lines that contain `deferred check passed`.
- The script prints `The remote accepted the bank and restarts into it.`
- The script connects again and prints the versions. The result shows `(changed)` for the software revision and the update interface.
- The script prints `The remote is running an image this script supplied.` and exits with status 0.

If the remote refuses the image, the script prints a reply that starts with `5cf2` and exits with status 2. If the versions do not change, the script exits with status 3.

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
