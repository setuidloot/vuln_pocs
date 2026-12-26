# securitymanager does not limit attempts on AccessUSB service codes

| Field | Value |
|---|---|
| Internal ID | LGTV-2026-0041 |
| CVE | Not assigned |
| Vendor ID | None |
| Vendor | LG Electronics |
| Product | webOS TV |
| Type | Smart TV |
| Platforms | o20 / W20O, o20n / W21O, k8hp / W22H, o22n / W23O, o22n3 / W24G+W25G |
| Models | OLED77B2AUA (tested) |
| Affected versions | 10.2.2-61, 5.6.2-21, 6.5.3-47, 8.3.1-3607, 10.3.1-3001, 11.2.0-3703 |
| Fixed versions | None known |
| CWE | CWE-307, CWE-204 |
| CVSS v3.1 | 3.3 LOW `CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N` |
| CVSS v4.0 | 4.8 MEDIUM `CVSS:4.0/AV:L/AC:L/AT:N/PR:L/UI:N/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N` |
| Credit | setuidloot |
| Advisory | None |

## Summary

The `securitymanager` service of LG webOS TV checks 4 service codes of the AccessUSB function. Each code has 4 characters. The service keeps a counter of attempts and a lockout time, but the code check does not read them. A local application sends all 10,000 codes of 4 digits and finds the code of a mode in some seconds.

## Affected products

LG webOS TV, from webOS TV 5.6.2 to webOS TV 11.2.0. The platforms and versions are in the table.

The PoC result is confirmed on model OLED77B2AUA, chassis k8hp, firmware 33.22.95 (webOS 10.2.2-61). For the other builds, the code check is confirmed in the firmware.

webOS TV 3.9.3, 4.4.3 and 4.10.2 do not contain the code check and are not affected.

## Vulnerability details

The luna method `com.webos.service.sm/accessusb/requestAuthentication` is in `/usr/sbin/securitymanager`. The handler is `_SM_AUMHNDL_reqAuth`. A request with the parameters `mode` and `password` goes through `SM_AUMIF_ReqPw` to the function `SM_ACCESSUSB_ReqPw`.

`SM_ACCESSUSB_ReqPw` accepts a password of 4 characters. It compares a SHA-256 hash of the password with a constant in the binary for the mode. The modes are `factory`, `usblog`, `bno` and `safe`. LGTV-2026-0014 gives the details of the hash.

The service has the functions `SM_ACCESSUSB_GetLeftCount` and `SM_ACCESSUSB_GetLeftTime`. They give the number of attempts that remain and the lockout time that remains. The method `accessusb/getStatus` can report these values.

The path from the handler to the comparison does not call the two functions. A wrong code gets the reply `ERR.204 InvalidPassword`, and the next request gets a new comparison. The number of wrong codes has no effect.

The program `/usr/sbin/terminalmanager` stops after 5 wrong codes. This limit is in that program only. A caller on the luna bus does not use that program.

`SM_ACCESSUSB_ReqPw` compares the mode name only for the length of the text from the caller. An empty mode or a mode of 1 character matches a real mode. This comparison is confirmed in the firmware and is not tested on a TV.

The method is in the access group `private`. An installed web application has this group.

## Attack requirements

The attacker must run code on the TV as a process without root access. The process must register a luna name that has the `private` group. The attacker needs no copy of the firmware, no AccessUSB device and no user action.

The method is on the local luna bus, so an attacker on the network cannot call it.

## Impact

The attacker gets the service code of each mode, and the service confirms each code. The codes are the same on all TVs that have the code check. If the vendor changes the codes, the attacker finds the new codes with the same search.

An accepted code does not change the state of the service. The status values `isAttached` and `isAuthenticated` stay `false`. The attack does not change data on the TV and does not stop the TV.

## CVSS rationale

### CVSS v3.1

- `AV:L`: The attacker calls a method on the local luna bus.
- `AC:L`: The search is a fixed sequence of requests. No limit and no delay stops it.
- `PR:L`: The attacker runs code as a local application without root access.
- `UI:N`: The attack needs no action from a user.
- `S:U`: The effect stays in the `securitymanager` service.
- `C:L`: The attacker learns the service codes. The codes do not give access to user data.
- `I:N`: An accepted code does not change data or the state of the service.
- `A:N`: The requests do not stop the service or the TV.

### CVSS v4.0

- `AV:L`: The attacker calls a method on the local luna bus.
- `AC:L`: The attacker defeats no protection. The code check does not read the counter of attempts.
- `AT:N`: The attack works in the default configuration, without an AccessUSB device.
- `PR:L`: The attacker runs code as a local application without root access.
- `UI:N`: The attack needs no action from a user.
- `VC:L`: The attacker learns the service codes. The codes do not give access to user data.
- `VI:N`: An accepted code does not change data or the state of the service.
- `VA:N`: The requests do not stop the service or the TV.
- `SC:N`: The attack does not read data from a different system.
- `SI:N`: The attack does not change data on a different system.
- `SA:N`: The attack does not stop a different system.

## Proof of concept

The script `poc/bruteforce.py` runs on the target TV as a process without root access. It sends the codes `0000` to `9999` for one mode, in random sequence, until the service accepts a code. It then sends 50 wrong codes and the accepted code again.

The script does not print the code unless the operator uses `--show-code`.

### Requirements

- A command shell on the target TV. The shell does not need root access.
- The interpreter `/usr/bin/python3.10` on the target TV. The firmware of webOS TV 10.x contains it.

The script uses only the standard library and the libraries of the TV.

The shell is only a method to start the PoC. An attacker uses an installed application and does not need a shell.

### Usage

1. Copy `poc/bruteforce.py` to `/tmp` on the target TV.
2. Open a shell on the target TV as an account without root access.
3. Run `/usr/bin/python3.10 /tmp/bruteforce.py --mode safe`.

The other values of `--mode` are `factory`, `usblog` and `bno`.

### Expected result

- The `control` line shows `Denied method call`. The TV refuses a name that has no access group.
- The `status before` line shows `"isAttached":false,"isAuthenticated":false`.
- The `rejected` line shows the number of wrong codes and the time. All wrong codes get the reply `InvalidPassword`.
- The `accepted code` line shows `****`.
- The next line shows `accepted: 0` for the 50 wrong codes and `ACCEPTED` for the code.
- The `status after` line is the same as the `status before` line.
- The output shows `PASS`, and the exit status is 0.

On the tested TV, the script found the `safe` code after 3739 wrong codes in 1.6 seconds. A full search of one mode takes about 5 seconds.

Exit status 1 means that the test failed. Exit status 2 means that the TV did not refuse the control name.

### Verification only

This step is for verification only. The attack does not need it.

A root shell can also start `bruteforce.py`. The script then sends all calls from a child process with the user ID 505 and no capabilities. The lines `control` and `app` show the user ID and the capabilities of this process.

## Mitigation

No fixed version is known.

The vendor can read the counter of attempts and the lockout time before each comparison. The vendor can decrease the counter after each wrong code and keep it through a restart of the service. The vendor can also correct the hash of the codes, as LGTV-2026-0014 describes.

Users can install only applications that they trust.

## References

- https://cwe.mitre.org/data/definitions/307.html
- https://cwe.mitre.org/data/definitions/204.html
