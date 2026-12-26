# `signApp` signs any directory with the platform application key

| Field | Value |
|---|---|
| Internal ID | LGTV-2026-0064 |
| CVE | Not assigned |
| Vendor ID | None |
| Vendor | LG Electronics |
| Product | webOS TV |
| Type | Smart TV |
| Platforms | o18 / W18O, m16p3 / W19H, o20 / W20O, o20n / W21O, k8hp / W22H, o22n / W23O, o22n3 / W24G+W25G, M23 / 43UH5Q-E |
| Models | OLED77B2AUA (tested), 43UH5Q-E (tested) |
| Affected versions | 4.4.3-22, 4.10.2-31, 5.6.2-21, 6.5.3-47, 8.3.1-3607, 10.2.2-61, 10.3.1-3001, 11.2.0-3703, 03.36.13 |
| Fixed versions | None known |
| CWE | CWE-347, CWE-284 |
| CVSS v3.1 | 5.5 MEDIUM `CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:N/I:H/A:N` |
| CVSS v4.0 | 6.8 MEDIUM `CVSS:4.0/AV:L/AC:L/AT:N/PR:L/UI:N/VC:N/VI:H/VA:N/SC:N/SI:N/SA:N` |
| Credit | setuidloot |
| Advisory | None |

## Summary

The luna method `signApp` of the service `com.webos.service.sm` signs each directory that a caller names. It uses the private key of the TV for application signatures. The method does not check who made the directory. A process without root access gets a signature that the platform verifier accepts for its own content.

## Affected products

LG webOS TV, from webOS TV 4.4.3 to webOS TV 11.2.0, and LG webOS Signage 03.36.13. The platforms and versions are in the table. webOS TV 3.9.3 does not contain the method and is not affected.

The PoC result is confirmed on these products:

- model OLED77B2AUA, chassis k8hp, firmware 33.22.95 (webOS 10.2.2-61)
- model 43UH5Q-E, board M23, webOS Signage firmware 03.36.13

For the other builds, the method and its access group are confirmed in the firmware.

## Vulnerability details

`/usr/sbin/securitymanager` runs as root and provides the luna service `com.webos.service.sm`. The method `signApp` accepts one field, `appDirPath`:

```
{"appDirPath": "/tmp/app"}
```

The method checks only that the directory exists. It then does these steps as root:

1. It reads the private key of the TV for application signatures. The function is `DILE_CRYPTO_AppSideLoading_ReadSignKey`, or `nyx_crypto_read_app_side_loading_sign_key` on webOS TV 11.2.0.
2. It makes a SHA-256 digest of the files in the directory and signs it with RSA.
3. It writes the signature to `appsigning.sig` in the directory.

The method does not check the owner, the location or the source of the directory. The method `verifyAppSigning` of the same service then accepts the signature. The application manager `sam` calls `verifyAppSigning` when an application starts.

The method is in the luna group `private`. The client permission files give this group to each name that matches `com.webos.app.webapphost-*`. The caller selects the last part of the name. The role of the platform Python interpreter lets a process without root access register such a name.

## Attack requirements

The attacker must run code on the TV as a process without root access. The process must register a luna name that has the `private` group, for example a name that starts with `com.webos.app.webapphost-`.

The attacker must have a directory on the TV that contains the files to sign. The attack needs no key and no user action.

## Impact

The attacker gets a correct platform signature for files that the attacker makes or changes. A component that uses `verifyAppSigning` cannot tell these files from files that the platform signed.

The attacker does not get the private key. The PoC shows that `verifyAppSigning` accepts the signature. It does not show that the TV installs or starts an application with this signature.

## CVSS rationale

### CVSS v3.1

- `AV:L`: The attacker calls the method from a process on the TV.
- `AC:L`: One call makes the signature. The attack has no special condition.
- `PR:L`: The attacker must run a process on the TV. The process does not need root access.
- `UI:N`: The attack needs no user action.
- `S:U`: The same service makes the signature and accepts it.
- `C:N`: The method does not return the private key or other data.
- `I:H`: The attacker makes a correct signature for any application content. The signature check then gives no protection.
- `A:N`: The call does not stop the service.

### CVSS v4.0

- `AV:L`: The attacker calls the method from a process on the TV.
- `AC:L`: The attacker defeats no protection.
- `AT:N`: The method is available at all times. The attack has no special condition.
- `PR:L`: The attacker must run a process on the TV. The process does not need root access.
- `UI:N`: The attack needs no user action.
- `VC:N`: The method does not return the private key or other data.
- `VI:H`: The attacker makes a correct signature for any application content. The signature check then gives no protection.
- `VA:N`: The call does not stop the service.
- `SC:N`: The attack does not read data from a system other than the TV.
- `SI:N`: The attack does not change data on a system other than the TV.
- `SA:N`: The attack does not stop a service on a system other than the TV.

## Proof of concept

`poc/signapp_webapphost_grant.py` runs on the target TV as a process without root access. It makes 2 directories with the same content and calls `signApp` for each one. The first call uses a luna name that has no access group. The second call uses a name that has the `private` group.

### Requirements

- A command shell on the target TV. The shell does not need root access.
- `/usr/bin/python3.10` on the target TV. The firmware for webOS TV 10.x contains it.

The PoC uses only the standard library and the libraries of the TV.

The shell is only a method to start the PoC. An attacker uses a process that already runs on the TV and does not need a shell.

### Usage

1. Copy `poc/signapp_webapphost_grant.py` to `/tmp` on the target TV.
2. Open a shell on the target TV as an account without root access.
3. Run `/usr/bin/python3.10 /tmp/signapp_webapphost_grant.py`.

If you start the PoC as root, it sends each call from a process with the user ID 505.

### Expected result

- `H control` shows `Denied method call`, and the directory does not change.
- `F attack` shows the reply `true`. The directory contains `appsigning.sig` with 256 bytes, the owner `root` and the mode 0400.
- `verifyAppSigning` returns `true` for directory `F` and `false` for directory `H`.
- The last line starts with `PASS`, and the exit status is 0.

Exit status 1 means that the test failed. Exit status 2 means that the result is not clear.

### Verification only

This step is for verification only. The attack does not need it.

To show the user ID and the process ID of `securitymanager`, add `--verify`. The values are the same before and after the test. They show that a root process wrote the signature and that the service did not restart.

## Mitigation

No fixed version is known.

The vendor can sign only directories that a trusted installer makes, and refuse all other callers. The vendor can also remove `signApp` from the `private` group.

Users can install only applications that they trust.

## References

- https://cwe.mitre.org/data/definitions/284.html
- https://cwe.mitre.org/data/definitions/347.html
