# Voice model updater runs a server-supplied version string in a root shell

| Field | Value |
|---|---|
| Internal ID | LGTV-2026-0002 |
| CVE | Not assigned |
| Vendor ID | None |
| Vendor | LG Electronics |
| Product | webOS TV |
| Type | Smart TV |
| Platforms | o20 / W20O, o20n / W21O, W22O, k8hp / W22H, o22n / W23O, o22n3 / W24G+W25G, W26O |
| Models | OLED65C4PUA, OLED65C5PUA, OLED77B2AUA |
| Affected versions | 5.6.2-21, 6.5.3-47, 8.3.0-29, 8.3.1-3607, 10.3.1-3001, 11.2.0-3512, 11.2.0-3519, 11.2.0-3703, 11.2.0-3711 |
| Fixed versions | None known |
| CWE | CWE-78, CWE-88 |
| CVSS v3.1 | 8.1 HIGH `CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H` |
| CVSS v4.0 | 9.2 CRITICAL `CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N` |
| Credit | setuidloot |
| Advisory | None |

## Summary

The voice model updater in webOS TV puts a version string from a server response into a shell command. It does not check the full string or escape it, and it runs the command as root. An attacker who answers DNS for the TV, or who is on the network path, supplies the string. The TV checks for a voice model update when it connects to the internet, and the attacker's command runs during that check.

## Affected products

LG webOS TV, from webOS TV 5.6.2 to webOS TV 11.2.0. The platforms and versions are in the table. The 2017 to 2019 platforms (m16p / W17H, o18 / W18O and m16p3 / W19H) do not contain this updater.

These programs contain the defect:

| webOS TV version | Programs in `/usr/sbin` |
|---|---|
| 5.6.2, 6.5.3, 8.3.0, 8.3.1 | `voiceinput` |
| 10.3.1, 11.2.0 | `trigger_alexa`, `trigger_thinq`, `voiceinput_preprocessor` |

The defect is confirmed in the binaries of each listed version. Command execution on a TV is not confirmed.

## Vulnerability details

The updater gets voice models from the LG Smart Device Platform (SDP) servers. It sends an `app/appResource` request. The response contains an `appId`, a `version` and a `fileURL` for each voice module.

The updater compares `appId` with the IDs of its own modules and ignores other values. It then compares `version` with the installed version. This check uses `strtol`, which reads the digits at the start of a number and ignores the text after them. The value `2147483646.2147483646.2147483646; <command>; echo ` is a newer version for this check.

`CUpdater::getFileFromServer` then makes a directory path below `/tmp/voiceinput/`. The path contains the module ID and the full version string. The function puts the path into a command for `system()` without quotation marks. The shell reads each `;` as the end of a command and runs the attacker's text.

### Before webOS TV 11.2.0

The function deletes the old directory first:

```
system("rm -rf " + destPath);
```

This call is before the download and before the decryption, so the attacker needs no key and no voice model. In firmware 33.31.61, `voiceinput_preprocessor` calls `system()` at `0x69832`. It calls `downloadFile` at `0x69960` and `decryptFile` at `0x699d4`.

### webOS TV 11.2.0

The function deletes the directory with a library call. It then downloads and decrypts the file, and gives the path to a different shell command:

```
system("unzip -o <zip> -d " + destPath);
```

In firmware 43.21.73, `voiceinput_preprocessor` makes this call at `0x7303c`. The call runs only if the download and the decryption are successful. `decryptFile` uses `openssl aes-128-cbc` with the SDP common key. The attacker's command runs even if `unzip` rejects the file.

This version also compares the version string with the regular expression `(\d+)\.\d+\.\d+`. The expression has no anchors, so it accepts text after the 3 numbers. `downloadFile` accepts an `http://` address.

The unit file `voiceinput.service` has no `User=` line. On webOS TV 10.3.1 and 11.2.0, `ls-hubd` starts the 3 programs, and its unit file also has no `User=` line. The command runs with uid 0.

## Attack requirements

The attacker must answer DNS for the TV or be on the network path between the TV and the SDP servers. The attacker must hold this position when the TV does a cold start and connects to the internet.

The attacker must also send SDP responses that the TV accepts. LGTV-2026-0001 in this repository lets the attacker do this with a self-signed certificate. The PoC sends all other SDP requests to the real servers.

These conditions apply to the TV:

- The voice recognition function is on, and the TV supports it for the selected language.
- The TV has no stored date for a last update check, or the date of the TV is later than the stored date. The updater does a maximum of one check each day. LGTV-2026-0001 needs a TV with no set clock, so this condition can prevent the check.

On webOS TV 11.2.0, the attacker must also have the SDP common key. This repository does not contain the key.

The attacker needs no account and no credentials on the TV. The attack needs no user action, because the connection to the internet starts the check. A wake word can also start the check, but it is not necessary.

## Impact

The attacker runs shell commands as root on the TV. Root can read and change all data on the TV, and can stop each service.

## CVSS rationale

### CVSS v3.1

- `AV:N`: The attacker sends the version string in a response to a request that the TV makes to the internet.
- `AC:H`: The attacker must get a DNS or on-path position and hold it when the TV does the update check. On webOS TV 11.2.0, the attacker must also have the SDP common key.
- `PR:N`: The attacker needs no account or credentials on the TV.
- `UI:N`: The TV does the update check when it connects to the internet, without a user action.
- `S:U`: The impact is on the TV that runs the updater.
- `C:H`: The command runs as root and can read all data on the TV.
- `I:H`: The command runs as root and can change all data on the TV.
- `A:H`: The command runs as root and can stop each service on the TV.

### CVSS v4.0

- `AV:N`: The attacker sends the version string in a response to a request that the TV makes to the internet.
- `AC:L`: The attacker defeats no protection in the updater. The version check accepts text after the numbers.
- `AT:P`: The attacker must have a DNS or on-path position when the TV does the update check. On webOS TV 11.2.0, the SDP common key is one more precondition.
- `PR:N`: The attacker needs no account or credentials on the TV.
- `UI:N`: The TV does the update check when it connects to the internet, without a user action.
- `VC:H`: The command runs as root and can read all data on the TV.
- `VI:H`: The command runs as root and can change all data on the TV.
- `VA:H`: The command runs as root and can stop each service on the TV.
- `SC:N`: The attack does not expose data on a system other than the TV.
- `SI:N`: The attack does not change data on a system other than the TV.
- `SA:N`: The attack does not stop a service on a system other than the TV.

## Proof of concept

`poc/voice_update_responder.py` is a TLS server for the SDP host names. It answers the voice update request with a version string that contains a command. It sends all other requests to the real SDP servers and removes the time values from the responses. The default command is a DNS lookup of `voice-probe.example`.

The self-test and the crafted response are confirmed on the attacker host. The PoC does not have a confirmed result on a TV.

### Requirements

- An attacker host that answers DNS for the target TV, or that is on its network path.
- Python 3.8 or later. The PoC uses only the standard library.
- The `openssl` command. If you give `--cert` and `--key`, the server does not need it.
- The `nslookup` command and network access from the attacker host to the real SDP servers. The PoC gets their addresses from `--upstream-dns` (default `8.8.8.8`).
- Permission to listen on TCP port 443 on the attacker host.
- A DNS resolver with a query log.
- For webOS TV 11.2.0 only: a file that contains the SDP common key, and a free TCP port 8080.

### Usage

1. Run `python3 poc/voice_update_responder.py --self-test` to check the PoC offline.
2. On the target TV, turn on voice recognition.
3. Set the DNS of the target TV to a resolver that you control.
4. In that resolver, point `nextlgsdp.com`, `lgtvsdp.com` and `lgappstv.com` to `<ATTACKER_IP>`.
5. For a version before 11.2.0, run `sudo python3 poc/voice_update_responder.py --port 443`.
6. For version 11.2.0, run `sudo python3 poc/voice_update_responder.py --port 443 --key-file <KEY_FILE> --payload-host <ATTACKER_IP>`.
7. Disconnect the target TV from mains power.
8. Connect the target TV to mains power and turn it on.
9. Read the PoC log and the query log of the resolver.
10. Stop the PoC with Ctrl+C.

With dnsmasq, step 4 is one line for each name, for example `address=/nextlgsdp.com/<ATTACKER_IP>`.

To run a different command, add `--command '<COMMAND>'`. The TV does not show the output of the command. Use a command with a result that you can see on the network.

### Expected result

- The PoC log shows `[inj ] voice appResource version injected`. The TV made the update request, and the PoC sent the crafted version.
- On webOS TV 11.2.0, the log also shows a `[pay ]` line with `fetched` when the TV downloads the file.
- The resolver log shows a query for `voice-probe.example` from the IP address of the target TV. The command on the TV sends this query.

If the log shows no `[inj ]` line, the TV did not do the update check. Make sure that the TV meets the conditions in Attack requirements.

The PoC writes the same lines to `events.log` in the `--out` directory (default `voice-out`).

## Mitigation

No fixed version is known.

The vendor can replace each `system()` call with a library call or an argument list that uses no shell. The updater must also compare the full version string with an anchored pattern that permits only digits and dots. A signature on the update response lets the TV verify the version and the file address. A service account without root access decreases the impact.

Users can connect the TV to networks and routers that they trust. Users who do not use the network functions of the TV can disconnect it from the network.

## References

- https://cwe.mitre.org/data/definitions/78.html
- https://cwe.mitre.org/data/definitions/88.html
