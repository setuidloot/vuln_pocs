# `crypto/decryptFile` deletes the input file as root by default

| Field | Value |
|---|---|
| Internal ID | LGTV-2026-0063 |
| CVE | Not assigned |
| Vendor ID | None |
| Vendor | LG Electronics |
| Product | webOS TV |
| Type | Smart TV |
| Platforms | m16p3 / W19H, o20 / W20O, o20n / W21O, k8hp / W22H, o22n / W23O, o22n3 / W24G+W25G, M23 / 43UH5Q-E |
| Models | OLED77B2AUA (tested), 43UH5Q-E (tested) |
| Affected versions | 4.10.2-31, 5.6.2-21, 6.5.3-47, 8.3.1-3607, 10.2.2-61, 10.3.1-3001, 11.2.0-3703, 03.36.13 |
| Fixed versions | None known |
| CWE | CWE-843, CWE-73 |
| CVSS v3.1 | 5.5 MEDIUM `CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:N/I:H/A:N` |
| CVSS v4.0 | 6.8 MEDIUM `CVSS:4.0/AV:L/AC:L/AT:N/PR:L/UI:N/VC:N/VI:H/VA:N/SC:N/SI:N/SA:N` |
| Credit | setuidloot |
| Advisory | None |

## Summary

The luna method `crypto/decryptFile` of the service `com.webos.service.sm` deletes its input file as root. Only the value 2 in the field `removeEncryptedFile` keeps the file. The values `false` and `true`, and a missing field, all delete it. A process without root access can delete a file that it cannot read or change.

## Affected products

LG webOS TV, from webOS TV 4.10.2 to webOS TV 11.2.0, and LG webOS Signage 03.36.13. The platforms and versions are in the table.

The PoC result is confirmed on these products:

- model OLED77B2AUA, chassis k8hp, firmware 33.22.95 (webOS 10.2.2-61)
- model 43UH5Q-E, board M23, webOS Signage firmware 03.36.13

For the other builds, the method and the field are confirmed in the firmware.

## Vulnerability details

`/usr/sbin/securitymanager` runs as root and provides the luna service `com.webos.service.sm`. The method `crypto/decryptFile` decrypts `encryptedFilePath` with the AES-256-CBC key and IV from the caller. After a correct decryption, it runs this check:

```
if (removeEncryptedFile == 2 || remove(encryptedFilePath) != -1)
```

The service reads `removeEncryptedFile` as an integer. If the value is not 2, the service calls `remove()` on the input file. A caller that sends `false` to keep the file deletes it.

The method does not compare the path with the access rights of the caller. The path must be a regular file, and it must be shorter than 512 bytes.

The input file does not have to be a file that the caller encrypted. A decryption is correct when the padding of the last block is correct. With a random key, this occurs in about 1 of 256 calls. If the padding is not correct, the method returns `ERR.004` and keeps the file. An attacker can send calls with random keys until the service deletes the file.

The method is in the luna group `all`. The client permission files give this group to `com.webos.rm.client.*`. The role of the platform Python interpreter lets a process without root access register such a name.

## Attack requirements

The attacker must run code on the TV as a process without root access. The process must register a luna name that has the `all` group. The platform Python interpreter can do this.

The size of the target file must be a multiple of 16 bytes. The attacker needs no read access and no write access to the file. The attack needs no user action.

## Impact

The attacker deletes a regular file as root. The file can belong to a different user, and the attacker does not need access to it. The files of the TV and the files of other applications are possible targets.

The attack does not return the content of the file to the attacker. The PoC deletes only test files. It does not show that a deleted file stops a service.

## CVSS rationale

### CVSS v3.1

- `AV:L`: The attacker calls the method from a process on the TV.
- `AC:L`: The attacker repeats the call until the padding is correct. A few hundred calls are sufficient.
- `PR:L`: The attacker must run a process on the TV. The process does not need root access.
- `UI:N`: The attack needs no user action.
- `S:U`: The service that has the defect also deletes the file.
- `C:N`: The attacker does not read the content of the file.
- `I:H`: The attacker deletes files as root, and these files include files that the attacker cannot read or change.
- `A:N`: The PoC does not stop a service.

### CVSS v4.0

- `AV:L`: The attacker calls the method from a process on the TV.
- `AC:L`: The attacker defeats no protection.
- `AT:N`: The method is available at all times. The attack has no special condition.
- `PR:L`: The attacker must run a process on the TV. The process does not need root access.
- `UI:N`: The attack needs no user action.
- `VC:N`: The attacker does not read the content of the file.
- `VI:H`: The attacker deletes files as root, and these files include files that the attacker cannot read or change.
- `VA:N`: The PoC does not stop a service.
- `SC:N`: The attack does not read data from a system other than the TV.
- `SI:N`: The attack does not change data on a system other than the TV.
- `SA:N`: The attack does not stop a service on a system other than the TV.

## Proof of concept

`poc/decryptfile_remove_optout.py` runs on the target TV as a process without root access. It encrypts its own text and sends the file to `crypto/decryptFile` with 3 different values of `removeEncryptedFile`. With `--foreign-target`, it deletes a file that the process cannot read or delete.

### Requirements

- A command shell on the target TV. The shell does not need root access.
- `/usr/bin/python3.10` on the target TV. The firmware for webOS TV 10.x contains it.

The PoC uses only the standard library and the libraries of the TV.

The shell is only a method to start the PoC. An attacker uses a process that already runs on the TV and does not need a shell.

### Usage

1. Copy `poc/decryptfile_remove_optout.py` to `/tmp` on the target TV.
2. Open a shell on the target TV as an account without root access.
3. Run `/usr/bin/python3.10 /tmp/decryptfile_remove_optout.py`.
4. To delete a file of a different user, run the command again with `--foreign-target <PATH>`.

The PoC cannot restore `<PATH>`. Use a test file.

### Expected result

- `0 control` shows `Denied method call`. The TV refuses a name that has no access group.
- `1 keep` sends the value 2, and the input file stays.
- `2 false` and `3 absent` return `true`, and the input file is gone.
- With `--foreign-target`, the output shows the number of calls and the result `DELETED`.
- The last line starts with `PASS`, and the exit status is 0.

Exit status 1 means that the test failed. Exit status 2 means that the result is not clear.

### Verification only

This step is for verification only. The attack does not need it.

To make the test files, start the PoC as root with `--verify`. Root makes 2 files in a directory that only root can change. One file is valid ciphertext. The other file contains 64 random bytes and has the mode 0600. The PoC then sends each call from a process with the user ID 505. The output shows that this process cannot delete the files itself, and that the service deletes them.

## Mitigation

No fixed version is known.

The vendor can read `removeEncryptedFile` as a boolean value and keep the file by default. The vendor can also refuse a path that the caller cannot delete.

Users can install only applications that they trust.

## References

- https://cwe.mitre.org/data/definitions/73.html
- https://cwe.mitre.org/data/definitions/843.html
