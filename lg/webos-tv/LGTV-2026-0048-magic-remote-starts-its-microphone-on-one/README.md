# Magic Remote starts its microphone on one unauthenticated Bluetooth write

| Field | Value |
|---|---|
| Internal ID | LGTV-2026-0048 |
| CVE | Not assigned |
| Vendor ID | None |
| Vendor | LG Electronics |
| Product | webOS TV |
| Type | Remote control |
| Platforms | k8hp / W22H |
| Models | MR22N, MR15RA |
| Affected versions | 10.2.2-61, 10.3.1-3001 |
| Fixed versions | None known |
| CWE | CWE-306, CWE-862, CWE-1299 |
| CVSS v3.1 | 5.6 MEDIUM `CVSS:3.1/AV:A/AC:H/PR:N/UI:R/S:C/C:H/I:N/A:N` |
| CVSS v4.0 | 5.9 MEDIUM `CVSS:4.0/AV:A/AC:L/AT:P/PR:N/UI:P/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N` |
| Credit | setuidloot |
| Advisory | None |

## Summary

The LG Magic Remote starts its microphone when a Bluetooth Low Energy (LE) host writes 1 byte to HID report `0xF9`. The report requires no pairing, authentication or encryption. An attacker in Bluetooth range uses the public address of the paired TV, connects to the remote and receives room audio. The TV must be off or out of range, and the user must press 1 button on the remote.

## Affected products

The defect is in the firmware of the Magic Remote. LG ships this firmware in the TV firmware, in `/usr/share/mrcu`. The model numbers in the table are remotes. The versions are TV firmware versions.

The defect is confirmed on remotes MR22N and MR15RA with a TV on platform k8hp, firmware 33.22.95 (webOS 10.2.2-61). TV firmware 33.31.61 (webOS 10.3.1-3001) contains remote firmware with the defect. The status of other remotes and TV platforms is not known.

## Vulnerability details

The remote is a Bluetooth LE HID device. It has a vendor feature report with ID `0xF9`. The attribute permissions of this report are `0x11`, which permits read and write. The permissions contain no authentication flag and no encryption flag, so the remote accepts a write from each host that connects.

The first byte of the write is a command:

| Byte | Action |
|---|---|
| `0x03` | Start the microphone capture |
| `0x04` | Stop the microphone capture |
| `0x05` | Restart the 1500 ms link watchdog |

After `0x03`, the remote sends audio as notifications of HID report `0xFE`. Each notification has 123 bytes and contains 2 mSBC frames of 57 bytes. The ATT MTU must be 158 bytes or more, or the remote cuts the frames. The MR22N rejects the write that enables notifications, and sends the notifications without it.

A remote that is paired with a TV sends directed advertisements to that TV. Each advertisement contains the public Bluetooth address of the TV. The remote accepts a connection from a host that uses this address, and does not ask for the key from the pairing.

## Attack requirements

- The attacker is in Bluetooth range of the remote.
- The remote accepts 1 LE link at a time, and this link is free. The link is free when the TV is off or out of range.
- The attacker knows the public Bluetooth addresses of the remote and the TV. An LE sniffer reads both from a directed advertisement.
- The user presses a button on the remote. The remote then advertises and the attacker connects.

The attacker needs no pairing, no key and no physical access. The remote runs its original firmware.

## Impact

The attacker records sound near the remote. The attacker sends `0x05` to keep the link open, and starts a capture at any time without a second button press. An MR15RA keeps this link open for 164 s or more.

The remote turns on its indicator LED during a capture. The LED can go off while the capture continues. With `0x05` only, the LED stays off.

The attack does not change data and does not stop the remote or the TV.

## CVSS rationale

### CVSS v3.1

- `AV:A`: The attacker must be in Bluetooth range of the remote.
- `AC:H`: The LE link of the remote must be free, and the attacker must know the TV address.
- `PR:N`: The remote requires no pairing, key or account for the write.
- `UI:R`: The user must press a button to make the remote advertise.
- `S:C`: The defect is in the remote firmware. The attacker gets the speech of people in the room, which the remote firmware does not control.
- `C:H`: The attacker receives the microphone audio and selects when the capture starts.
- `I:N`: The attack does not change data on the remote or the TV.
- `A:N`: The attack does not stop the remote or the TV.

### CVSS v4.0

- `AV:A`: The attacker must be in Bluetooth range of the remote.
- `AC:L`: The attacker defeats no protection, because the report has no authentication or encryption requirement.
- `AT:P`: The LE link of the remote must be free, and the attacker must know the TV address.
- `PR:N`: The remote requires no pairing, key or account for the write.
- `UI:P`: The user presses a button during normal use of the remote.
- `VC:H`: The attacker receives the microphone audio of the remote and selects when the capture starts.
- `VI:N`: The attack does not change data on the remote.
- `VA:N`: The attack does not stop the remote.
- `SC:N`: All the audio comes from the remote. The attack does not read data from the TV.
- `SI:N`: The attack does not change data on the TV.
- `SA:N`: The attack does not stop the TV.

## Proof of concept

`poc/magic_remote_mic.py` connects to the remote through a raw Bluetooth L2CAP socket. It does not pair and does not use a stored key. The `discover` phase reads the report handles from the remote and saves them. The `capture` phase starts the microphone, receives the audio, checks each mSBC frame and stops the microphone.

The PoC receives valid mSBC frames from an MR22N that has no pairing with the attacker host. The same commands on an MR15RA give audio that decodes to speech. Decoded MR22N audio is not confirmed. The PoC result does not cover a TV that is on.

### Requirements

- A Linux attacker host with Python 3.8 or later and root access. The PoC uses only the standard library.
- BlueZ with the `bluetoothctl` and `hciconfig` commands. `bluetoothctl` must support `devices Bonded`. The `--btmon` option also needs `btmon`.
- A Bluetooth LE adapter with a public address that you can change.
- An attacker host that has no pairing with the remote. The PoC stops if it finds one.
- An LE sniffer, unless you know the 2 Bluetooth addresses.

### Usage

1. Turn off the TV that is paired with the remote.
2. Start the LE sniffer and press a button on the remote.
3. Read the address of the remote and the address of the TV from the `ADV_DIRECT_IND` packet.
4. Set the public address of the adapter to `<TV_BD_ADDR>`.
5. Run `sudo python3 poc/magic_remote_mic.py discover --remote <REMOTE_BD_ADDR> --source <TV_BD_ADDR>`.
6. Press a button on the remote in less than 60 s.
7. Run `sudo python3 poc/magic_remote_mic.py capture --remote <REMOTE_BD_ADDR> --source <TV_BD_ADDR> --raw-msbc audio.sbc`.
8. Press a button on the remote in less than 60 s, and then speak near it.
9. If FFmpeg is installed, run `ffmpeg -f sbc -i audio.sbc audio.wav` to decode the audio.

The procedure for step 4 depends on the adapter. Some adapters accept `btmgmt public-addr <TV_BD_ADDR>`. Adapters with the Realtek RTL8761B chip read the address from their firmware configuration file.

Use `--adapter` if the adapter is not `hci0`. Use `--seconds` to change the capture time (default 8 s). Use `--btmon <file>` to save the Bluetooth traffic.

### Expected result

- `discover` prints the handles of reports `0xF9` and `0xFE`, and writes them to `0048-profile.json`. On the MR22N, the value handles are 30 (`0x001E`) and 39 (`0x0027`).
- `capture` prints a JSON result and writes it to `0048-result.json`. The value of `valid_msbc_frames` is more than 0, and `bad_frames_or_packets` is empty.
- On the MR22N, `cccd_write` contains an ATT error. The audio arrives without this write.
- With `--btmon`, the saved traffic contains no pairing and no encryption change.

The PoC exits with an error if it receives no valid frame or if a packet has an incorrect format.

## Mitigation

No fixed firmware is known. A user can remove the batteries from the remote when the TV is off.

The vendor can correct the remote firmware:

- Require an encrypted link with the key from the pairing for each write to report `0xF9`.
- Control the indicator LED from the microphone power supply, so that the LED is on during each capture.

## References

- https://cwe.mitre.org/data/definitions/306.html
- https://cwe.mitre.org/data/definitions/862.html
- https://cwe.mitre.org/data/definitions/1299.html
