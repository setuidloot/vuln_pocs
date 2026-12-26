# securitymanager checks service codes against fixed unsalted SHA-256 hashes

| Field | Value |
|---|---|
| Internal ID | LGTV-2026-0014 |
| CVE | Not assigned |
| Vendor ID | None |
| Vendor | LG Electronics |
| Product | webOS TV |
| Type | Smart TV |
| Platforms | o20 / W20O, o20n / W21O, k8hp / W22H, o22n / W23O, o22n3 / W24G+W25G, M23 / 43UH5Q-E |
| Models | OLED77B2AUA (tested), 43UH5Q-E (tested) |
| Affected versions | 10.2.2-61, 5.6.2-21, 6.5.3-47, 8.3.1-3607, 10.3.1-3001, 11.2.0-3703, 03.36.13 |
| Fixed versions | None known |
| CWE | CWE-798, CWE-916 |
| CVSS v3.1 | 3.3 LOW `CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N` |
| CVSS v4.0 | 4.8 MEDIUM `CVSS:4.0/AV:L/AC:L/AT:N/PR:L/UI:N/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N` |
| Credit | setuidloot |
| Advisory | None |

## Summary

The `securitymanager` service of LG webOS TV checks 4 service codes of the AccessUSB function. Each code has 4 characters. The service compares an unsalted SHA-256 hash of the code with a constant in the binary. The constants are the same on all TVs that have the binary. A person who has a copy of the firmware finds all 4 codes in less than 1 second. A local application then sends a code, and the service accepts it without an AccessUSB device.

## Affected products

LG webOS TV, from webOS TV 5.6.2 to webOS TV 11.2.0, and webOS Signage firmware 03.36.13. The platforms and versions are in the table.

The PoC result is confirmed on model OLED77B2AUA, chassis k8hp, firmware 33.22.95 (webOS 10.2.2-61). It is also confirmed on the webOS Signage model 43UH5Q-E, firmware 03.36.13. For the other builds, the comparison and the constants are confirmed in the firmware.

webOS TV 3.9.3, 4.4.3 and 4.10.2 do not contain the comparison and are not affected.

## Vulnerability details

The luna method `com.webos.service.sm/accessusb/requestAuthentication` is in `/usr/sbin/securitymanager`. A request with the parameters `mode` and `password` goes to the function `SM_ACCESSUSB_ReqPw`. A request without `mode` goes to a different path, which opens the AccessUSB device.

`SM_ACCESSUSB_ReqPw` accepts a password of 4 characters. It calculates the SHA-256 hash of the text `13`, the password and the text `24`. It compares the result with one of 4 constants in the binary. There is one constant for each of the modes `factory`, `usblog`, `bno` and `safe`.

The hash has no salt and no input that is specific to the TV. The 4 codes are the same on all TVs that have the comparison. A search of all codes of 4 digits needs less than 1 second.

The comparison does not read the attach state of the AccessUSB device, and it does not read the counter of attempts.

The method is in the access group `private`. An installed web application has this group.

The Settings application sends the mode `safe` from its Master Password dialog. If the reply is `true`, the application sets the parental control PIN to the default value of the region. This function is confirmed in the firmware and is not tested on a TV.

## Attack requirements

The attacker needs a copy of `securitymanager` from a firmware image or from a TV. The search for the codes does not use a TV.

To send a code, the attacker must run code on the TV as a process without root access. The process must register a luna name that has the `private` group. The attacker needs no AccessUSB device and no user action.

The method is on the local luna bus, so an attacker on the network cannot call it.

## Impact

The attacker gets the 4 service codes, and the service confirms each code. The codes are the same on all TVs that have the comparison, and the vendor cannot change them on one TV only.

An accepted code does not change the state of the service. The status values `isAttached` and `isAuthenticated` stay `false`. The attack does not change data on the TV and does not stop the TV.

The score does not include the Master Password dialog of the Settings application.

## CVSS rationale

### CVSS v3.1

- `AV:L`: The attacker calls a method on the local luna bus.
- `AC:L`: The search and the request are fixed sequences. Each request gives the same result.
- `PR:L`: The attacker runs code as a local application without root access.
- `UI:N`: The attack needs no action from a user.
- `S:U`: The effect stays in the `securitymanager` service.
- `C:L`: The attacker learns the service codes. The codes do not give access to user data.
- `I:N`: An accepted code does not change data or the state of the service.
- `A:N`: The requests do not stop the service or the TV.

### CVSS v4.0

- `AV:L`: The attacker calls a method on the local luna bus.
- `AC:L`: The attacker defeats no protection. The hash has no salt and no input from the TV.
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

The directory `poc/` contains 2 scripts.

- `recover_codes.py` runs on a computer. It reads the 4 constants from a `securitymanager` binary and finds the 4 codes.
- `check_codes.py` runs on the target TV as a process without root access. It sends each code for each mode, which is 16 requests, and reads the status after each request.

The scripts do not print the codes unless the operator uses `--show`.

### Requirements

- A computer with Python 3.
- The file `usr/sbin/securitymanager` from the firmware of an affected version, as `<SECURITYMANAGER>`.
- A command shell on the target TV. The shell does not need root access.
- The interpreter `/usr/bin/python3.10` on the target TV. The firmware of webOS TV 10.x and webOS Signage 03.36.13 contains it.

The scripts use only the standard library and the libraries of the TV.

The shell is only a method to start the PoC. An attacker uses an installed application and does not need a shell.

### Usage

1. On the computer, run `python3 poc/recover_codes.py <SECURITYMANAGER> --out codes.txt`.
2. Copy `poc/check_codes.py` and `codes.txt` to `/tmp` on the target TV.
3. Open a shell on the target TV as an account without root access.
4. Run `/usr/bin/python3.10 /tmp/check_codes.py /tmp/codes.txt`.
5. Delete `codes.txt` on the TV and on the computer.

### Expected result

- `recover_codes.py` prints one line for each mode with a masked code. The last line starts with `RESULT  : 4 of 4 codes recovered offline`.
- The `control` line of `check_codes.py` shows `Denied method call`. The TV refuses a name that has no access group.
- The `baseline status` line shows `"isAttached":false`.
- For each mode, 1 line shows `ACCEPTED` and 3 lines show `rejected`. All status values stay `false`.
- The output shows `PASS`, and the exit status is 0.

Exit status 1 means that the test failed. Exit status 2 means that a requirement is missing or that the result is not clear.

### Verification only

This step is for verification only. The attack does not need it.

A root shell can also start `check_codes.py`. The script then sends all calls from a child process with the user ID 505 and no capabilities. The lines `control` and `app` show the user ID and the capabilities of this process.

## Mitigation

No fixed version is known.

The vendor can calculate each service code from a secret that is specific to the TV. The vendor can also replace the fixed codes with a challenge that only a key of the vendor can answer. A salted hash that needs much calculation time is necessary if the TV keeps a value for the comparison.

Users can install only applications that they trust.

## References

- https://cwe.mitre.org/data/definitions/798.html
- https://cwe.mitre.org/data/definitions/916.html
