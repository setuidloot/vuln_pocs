# `crypto/decryptFile` writes a file as root to any path

| Field | Value |
|---|---|
| Internal ID | LGTV-2026-0062 |
| CVE | Not assigned |
| Vendor ID | None |
| Vendor | LG Electronics |
| Product | webOS TV |
| Type | Smart TV |
| Platforms | m16p3 / W19H, o20 / W20O, o20n / W21O, W22L, W22P, W22O, o22n / W23O, k8hp / W22H, W24H, W23M, W25P, o22n3 / W24G+W25G, W26O |
| Models | OLED77B2AUA (tested) |
| Affected versions | 4.10.2-31, 5.6.2-21, 6.5.3-47, 7.6.0-1901, 7.6.0-1902, 8.3.0-29, 8.3.1-3607, 10.2.2-61, 10.3.1-3001, 10.3.1-3006, 10.3.2-33, 10.3.2-34, 11.2.0-3512, 11.2.0-3519, 11.2.0-3703, 11.2.0-3711, 11.2.0-5608 |
| Fixed versions | None known |
| CWE | CWE-22, CWE-73 |
| CVSS v3.1 | 8.8 HIGH `CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H` |
| CVSS v4.0 | 8.5 HIGH `CVSS:4.0/AV:L/AC:L/AT:N/PR:L/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N` |
| Credit | setuidloot |
| Advisory | None |

## Summary

The webOS TV service `com.webos.service.sm` runs as root and provides the luna method `crypto/decryptFile`. The method writes its output to the path that the caller sends in `decryptedFilePath`. It does not check this path. A process without root access can create or replace a file on the TV and can select its content.

## Affected products

LG webOS TV, from webOS TV 4.10.2 to webOS TV 11.2.0. The platforms and versions are in the table. webOS TV 3.9.3 and 4.4.3 do not contain the method and are not affected.

The PoC result is confirmed on model OLED77B2AUA, chassis k8hp, firmware 33.22.95 (webOS 10.2.2-61). For the other builds, the method and its access group are confirmed in the firmware.

## Vulnerability details

`/usr/sbin/securitymanager` runs as root and provides the luna service `com.webos.service.sm`. The function `SM_CRYPTOHNDL_DecryptFile` handles `crypto/decryptFile`. The caller sends these fields:

- `encryptedFilePath`: the input file
- `encKey` and `IV`: the AES-256-CBC key and IV
- `encSize`: a size value that the method must receive
- `decryptedFilePath`: the output file

The function checks that `encryptedFilePath` is a regular file and that its path is shorter than 512 bytes. It decrypts the file with the key and IV from the caller. It then opens `decryptedFilePath` with `fopen(path, "w")` and copies the plaintext to it.

The function does not limit `decryptedFilePath` to a directory. It does not compare the path with the access rights of the caller. The caller makes the ciphertext, the key and the IV, so the caller selects each byte of the output.

The file `luna-service2.api.json` gives the method to the luna group `all`. The client permission files give this group to `com.webos.rm.client.*` on webOS TV 5.6.2 and later. On webOS TV 5.6.2 and 6.5.3, they also give it to `com.webos.media.client.*`.

The luna role of the platform Python interpreter lets a process register one of these names. The role does not depend on the user ID of the process.

## Attack requirements

The attacker must run code on the TV as a process without root access. The process must register a luna name that has the `all` group. On webOS TV 5.6.2, 6.5.3, 8.3.x, 10.x and 11.2.0, a script that starts with the platform Python interpreter can do this.

The attacker needs no key of the TV, no token and no user action. The method is on the local luna bus, so an attacker on the network cannot call it.

## Impact

The attacker creates or replaces a file as root, with content that the attacker selects. The new file has the owner `root` and the mode 0644. The attack also works in a directory where the attacker has no write access.

If the attacker replaces a script or a service file that root runs, the TV runs the code of the attacker as root. The attacker can then read all files, change all files and stop all services.

The PoC shows that the service creates the file as root. It does not replace a system file, and it does not show code execution.

## CVSS rationale

### CVSS v3.1

- `AV:L`: The attacker calls the method from a process on the TV.
- `AC:L`: One call writes the file. The attack has no special condition.
- `PR:L`: The attacker must run a process on the TV. The process does not need root access.
- `UI:N`: The attack needs no user action.
- `S:C`: The defect is in `securitymanager`. The attacker changes files that belong to other components of the TV.
- `C:H`: A file that root runs gives the attacker code execution as root. The attacker can then read all files.
- `I:H`: The attacker creates or replaces a file at any path that root can write.
- `A:H`: The attacker can replace files that the TV needs to start or to operate.

### CVSS v4.0

- `AV:L`: The attacker calls the method from a process on the TV.
- `AC:L`: The attacker defeats no protection.
- `AT:N`: The method is available at all times. The attack has no special condition.
- `PR:L`: The attacker must run a process on the TV. The process does not need root access.
- `UI:N`: The attack needs no user action.
- `VC:H`: A file that root runs gives the attacker code execution as root. The attacker can then read all files.
- `VI:H`: The attacker creates or replaces a file at any path that root can write.
- `VA:H`: The attacker can replace files that the TV needs to start or to operate.
- `SC:N`: The attack does not read data from a system other than the TV.
- `SI:N`: The attack does not change data on a system other than the TV.
- `SA:N`: The attack does not stop a service on a system other than the TV.

## Proof of concept

`poc/decryptfile_root_write.py` runs on the target TV as a process without root access. It encrypts its own text and calls `crypto/decryptFile` 2 times. The first call uses a luna name that has no access group. The second call uses a name that has the `all` group.

### Requirements

- A command shell on the target TV. The shell does not need root access.
- The platform Python interpreter on the target TV. The firmware contains it.

The PoC uses only the standard library and the libraries of the TV.

The shell is only a method to start the PoC. An attacker uses a process that already runs on the TV and does not need a shell.

### Usage

1. Copy `poc/decryptfile_root_write.py` to `/tmp` on the target TV.
2. Open a shell on the target TV as an account without root access.
3. Find the interpreter for the webOS TV version in this table.

| webOS TV version | Interpreter |
|---|---|
| 11.2.0 | `/usr/bin/python3.12` |
| 10.x | `/usr/bin/python3.10` |
| 8.3.x | `/usr/bin/python3.8` |
| 5.6.2 and 6.5.3 | `/usr/bin/python2.7` |

4. Run the PoC with the full path of the interpreter, for example `/usr/bin/python3.10 /tmp/decryptfile_root_write.py`.
5. To select the output file, run the command again with `--out <PATH>`.

The PoC replaces the content of `<PATH>` and does not remove the file. Use a path that does not exist.

### Expected result

- `ARM C` shows `hub denied : True`. The TV refuses the name that has no access group, and no file appears.
- `ARM B` shows the reply `{"returnValue":true}`. The output file has `"uid": 0` and `"is_plaintext": true`.
- The output shows `[PASS]`, and the exit status is 0.

Exit status 1 means that the test failed. Exit status 2 means that a requirement is missing or that the result is not clear.

### Verification only

This step is for verification only. The attack does not need it.

- To read the output file as root, start the PoC as root with `--verify`. The PoC sends the calls from a process with the user ID 505. Root only reads the results.
- `poc/run_emulated.py` runs the PoC with the `securitymanager` binary of an extracted firmware image. It needs Docker with support for `linux/arm/v7`. The emulated luna bus does not apply access groups, so this test shows only the file write.

To run the second test on a computer:

```
python3 poc/run_emulated.py --image <ROOTFS_DIR>:<BSPPART_DIR>/bsp
```

## Mitigation

No fixed version is known.

The vendor can write the output only to a directory that belongs to the service, and refuse all other paths. The vendor can also remove the `all` group from names that a process without root access can register.

Users can install only applications that they trust.

## References

- https://cwe.mitre.org/data/definitions/22.html
- https://cwe.mitre.org/data/definitions/73.html
