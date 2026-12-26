# `verifyAppSigning` ignores media files and file names in signed applications

| Field | Value |
|---|---|
| Internal ID | LGTV-2026-0065 |
| CVE | Not assigned |
| Vendor ID | None |
| Vendor | LG Electronics |
| Product | webOS TV |
| Type | Smart TV |
| Platforms | o18 / W18O, m16p3 / W19H, o20 / W20O, o20n / W21O, k8hp / W22H, o22n / W23O, o22n3 / W24G+W25G, M23 / 43UH5Q-E |
| Models | OLED77B2AUA (tested), 43UH5Q-E (tested) |
| Affected versions | 4.4.3-22, 4.10.2-31, 5.6.2-21, 6.5.3-47, 8.3.1-3607, 10.2.2-61, 10.3.1-3001, 11.2.0-3703, 03.36.13 |
| Fixed versions | None known |
| CWE | CWE-345, CWE-347 |
| CVSS v3.1 | 5.5 MEDIUM `CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:N/I:H/A:N` |
| CVSS v4.0 | 6.8 MEDIUM `CVSS:4.0/AV:L/AC:L/AT:N/PR:L/UI:N/VC:N/VI:H/VA:N/SC:N/SI:N/SA:N` |
| Credit | setuidloot |
| Advisory | None |

## Summary

The service `com.webos.service.sm` signs application directories and checks these signatures. The signature includes only the content of some files. It does not include files with 8 media extensions, and it does not include file names or the directory path. An attacker can add unsigned content to a signed directory, and `verifyAppSigning` still accepts it.

## Affected products

LG webOS TV, from webOS TV 4.4.3 to webOS TV 11.2.0, and LG webOS Signage 03.36.13. The platforms and versions are in the table. webOS TV 3.9.3 does not contain the functions and is not affected.

The PoC result is confirmed on these products:

- model OLED77B2AUA, chassis k8hp, firmware 33.22.95 (webOS 10.2.2-61)
- model 43UH5Q-E, board M23, webOS Signage firmware 03.36.13

For the other builds, the functions are confirmed in the firmware. The list of extensions is confirmed only on the tested products.

## Vulnerability details

`/usr/sbin/securitymanager` provides the luna methods `signApp` and `verifyAppSigning`. The 2 methods use the same digest of the application directory. The file `appsigning.sig` contains the signature of this digest.

The function `_SM_APPSIGNING_Hash_Dir` makes the digest. It sends only the content of each file to `EVP_DigestUpdate`. These properties are not part of the digest:

- the name of each file
- the size and the number of files
- the path of the directory

The function `_SM_APPSIGNING_CheckFile` selects the files for the digest. It refuses files with these extensions: `.png`, `.gif`, `.tif`, `.jpg`, `.wav`, `.avi`, `.mp4` and `.mp3`. It also refuses `appsigning.sig` and `gdb`.

The check uses only the name of the file. A file with the name `payload.png` can contain any data, and the service does not read it. No error and no log entry tells the caller that the directory contains unsigned files.

## Attack requirements

The attacker must run code on the TV as a process without root access. The process must have write access to a signed application directory. The attack needs no key and no user action.

To call `verifyAppSigning`, the PoC registers a luna name that has the `private` group. The role of the platform Python interpreter lets a process without root access register such a name.

## Impact

The attacker can do these changes to a signed directory, and the signature stays correct:

- Add or replace a file that has one of the 8 extensions.
- Change the name of a signed file.
- Move the directory to a different path.

A component that uses `verifyAppSigning` accepts the changed directory as an application that did not change. The attacker cannot change the content of a file that is part of the digest.

The PoC does not show that a component runs code from a file with one of these extensions.

## CVSS rationale

### CVSS v3.1

- `AV:L`: The attacker calls the method from a process on the TV.
- `AC:L`: The attacker adds a file with one of the 8 extensions. The attack has no special condition.
- `PR:L`: The attacker must run a process on the TV. The process does not need root access.
- `UI:N`: The attack needs no user action.
- `S:U`: The same service makes the digest and accepts the signature.
- `C:N`: The attack does not read data.
- `I:H`: The signature check accepts content that no key signed. The size and the data of this content have no limit in the check.
- `A:N`: The attack does not stop the service.

### CVSS v4.0

- `AV:L`: The attacker calls the method from a process on the TV.
- `AC:L`: The attacker defeats no protection.
- `AT:N`: The digest ignores these files. The attack has no special condition.
- `PR:L`: The attacker must run a process on the TV. The process does not need root access.
- `UI:N`: The attack needs no user action.
- `VC:N`: The attack does not read data.
- `VI:H`: The signature check accepts content that no key signed. The size and the data of this content have no limit in the check.
- `VA:N`: The attack does not stop the service.
- `SC:N`: The attack does not read data from a system other than the TV.
- `SI:N`: The attack does not change data on a system other than the TV.
- `SA:N`: The attack does not stop a service on a system other than the TV.

## Proof of concept

`poc/digest_exclusion.py` runs on the target TV as a process without root access. It makes a test directory and gets a signature for it. It then adds 8 unsigned files, changes a file name and moves the directory. After each change, it calls `verifyAppSigning`.

### Requirements

- A command shell on the target TV. The shell does not need root access.
- `/usr/bin/python3.10` on the target TV. The firmware for webOS TV 10.x contains it.

The PoC uses only the standard library and the libraries of the TV.

The shell is only a method to start the PoC. An attacker uses a process that already runs on the TV and does not need a shell.

### Usage

1. Copy `poc/digest_exclusion.py` to `/tmp` on the target TV.
2. Open a shell on the target TV as an account without root access.
3. Run `/usr/bin/python3.10 /tmp/digest_exclusion.py`.
4. To keep the test directory, run the command again with `--keep`.

If you start the PoC as root, it sends each call from a process with the user ID 505.

### Expected result

- `0 control` shows `Denied method call`. The TV refuses a name that has no access group.
- `4 baseline` shows `ACCEPTED` for the signed directory.
- The `5 control` lines show `refused` for a changed `index.js` and for a new `extra.js`.
- Each `6 attack` line shows `ACCEPTED` after the PoC adds a file of 4096 bytes.
- The `7 names` lines show `ACCEPTED` after the new file name and after the move.
- The output shows `PASS`, and the exit status is 0.

Exit status 1 means that the test failed. Exit status 2 means that the result is not clear.

### Verification only

This step is for verification only. The attack does not need it.

Only root can read `appsigning.sig`. To compare the bytes of the signature, start the PoC as root with `--verify`. The PoC signs the directory again after it adds the 8 files, and the signature does not change. It then adds a `.js` file and signs again, and the signature changes.

## Mitigation

No fixed version is known.

The vendor can make the digest from a list with the name, size and content of each file. The verifier can then refuse a directory that contains a file that is not in the list.

Users can install only applications that they trust.

## References

- https://cwe.mitre.org/data/definitions/345.html
- https://cwe.mitre.org/data/definitions/347.html
