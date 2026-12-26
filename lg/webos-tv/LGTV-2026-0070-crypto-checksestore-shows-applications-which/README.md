# `crypto/checkSeStore` shows applications which secrets the TV holds

| Field | Value |
|---|---|
| Internal ID | LGTV-2026-0070 |
| CVE | Not assigned |
| Vendor ID | None |
| Vendor | LG Electronics |
| Product | webOS TV |
| Type | Smart TV |
| Platforms | o18 / W18O, m16p3 / W19H, o20 / W20O, o20n / W21O, k8hp / W22H, o22n / W23O, o22n3 / W24G+W25G, M23 / 43UH5Q-E |
| Models | OLED77B2AUA (tested), 43UH5Q-E (tested) |
| Affected versions | 4.4.3-22, 4.10.2-31, 5.6.2-21, 6.5.3-47, 8.3.1-3607, 10.2.2-61, 10.3.1-3001, 11.2.0-3703, 03.36.13 |
| Fixed versions | None known |
| CWE | CWE-200, CWE-862 |
| CVSS v3.1 | 3.3 LOW `CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N` |
| CVSS v4.0 | 4.8 MEDIUM `CVSS:4.0/AV:L/AC:L/AT:N/PR:L/UI:N/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N` |
| Credit | setuidloot |
| Advisory | None |

## Summary

The luna method `crypto/checkSeStore` of the service `com.webos.service.sm` gives information about the secure store of the TV. For each slot ID, it returns the status and the size of the secret. For some slots, it also returns a device identifier. The method does not check which application calls it.

## Affected products

LG webOS TV, from webOS TV 4.4.3 to webOS TV 11.2.0, and LG webOS Signage 03.36.13. The platforms and versions are in the table.

The PoC result is confirmed on these products:

- model OLED77B2AUA, chassis k8hp, firmware 33.22.95 (webOS 10.2.2-61)
- model 43UH5Q-E, board M23, webOS Signage firmware 03.36.13

For the other builds, the method and its access group are confirmed in the firmware.

## Vulnerability details

`/usr/sbin/securitymanager` runs as root and provides the luna service `com.webos.service.sm`. The function `SM_CRYPTOHNDL_CheckSeData` handles `crypto/checkSeStore`. The caller sends a list of slot IDs:

```
{"id": ["484C72CB"]}
```

The slot IDs are constants in the table `_g_SeCheckers` of the binary. They are the same on each TV that has the same firmware. The method returns one entry in `keyStatusList` for each slot:

- `isOk` shows if the slot contains a secret.
- `size` is the size of the secret.
- `identifier` is a device identifier. The slots `widevine` and `esn` have this field.

The function does not decide which application can read each slot. The luna group `private` is the only control. The client permission files give this group to each name that matches `com.webos.app.webapphost-*`. The role of the platform Python interpreter lets a process without root access register such a name.

## Attack requirements

The attacker must run code on the TV as a process without root access. The process must register a luna name that has the `private` group, for example a name that starts with `com.webos.app.webapphost-`.

The attack needs no user action. The method is on the local luna bus, so an attacker on the network cannot call it.

## Impact

The attacker reads which slots of the secure store contain a secret, and the size of each secret. From the slots `widevine` and `esn`, the attacker reads a device identifier.

The method does not return the content of a secret. The attacker cannot change the secure store.

## CVSS rationale

### CVSS v3.1

- `AV:L`: The attacker calls the method from a process on the TV.
- `AC:L`: One call returns the information for a slot. The attack has no special condition.
- `PR:L`: The attacker must run a process on the TV. The process does not need root access.
- `UI:N`: The attack needs no user action.
- `S:U`: The service that has the defect also controls the secure store.
- `C:L`: The attacker reads the status and the size of each secret and 2 device identifiers. The method does not return a secret.
- `I:N`: The method only reads values.
- `A:N`: The PoC does not stop the service.

### CVSS v4.0

- `AV:L`: The attacker calls the method from a process on the TV.
- `AC:L`: The attacker defeats no protection.
- `AT:N`: The method is available at all times. The attack has no special condition.
- `PR:L`: The attacker must run a process on the TV. The process does not need root access.
- `UI:N`: The attack needs no user action.
- `VC:L`: The attacker reads the status and the size of each secret and 2 device identifiers. The method does not return a secret.
- `VI:N`: The method only reads values.
- `VA:N`: The PoC does not stop the service.
- `SC:N`: The attack does not read data from a system other than the TV.
- `SI:N`: The attack does not change data on a system other than the TV.
- `SA:N`: The attack does not stop a service on a system other than the TV.

## Proof of concept

`poc/checksestore_oracle.py` runs on the target TV as a process without root access. It sends one slot ID that does not exist and then one or more slot IDs that exist. It shows the status and the size for each slot. If a reply contains an identifier, the PoC shows only its length.

### Requirements

- A command shell on the target TV. The shell does not need root access.
- `/usr/bin/python3.10` on the target TV. The firmware for webOS TV 10.x contains it.

The PoC uses only the standard library and the libraries of the TV.

The shell is only a method to start the PoC. An attacker uses a process that already runs on the TV and does not need a shell.

### Usage

1. Copy `poc/checksestore_oracle.py` to `/tmp` on the target TV.
2. Open a shell on the target TV as an account without root access.
3. Run `/usr/bin/python3.10 /tmp/checksestore_oracle.py`.
4. To read all the slots in the list of the PoC, run the command again with `--all-slots`.

To read other slots, use `--ids <ID>,<ID>`. If you start the PoC as root, it sends each call from a process with the user ID 505.

### Expected result

- `0 control` shows `Denied method call`. The TV refuses a name that has no access group.
- `1 bogus` shows `"isOk": false` and no size.
- `2 slot` shows `"isOk": true` and a size.
- With `--all-slots`, the line `slots present` shows each slot that contains a secret. On model OLED77B2AUA, 19 slots contain a secret.
- The last line starts with `PASS`, and the exit status is 0.

Exit status 1 means that the test failed. Exit status 2 means that the result is not clear.

## Mitigation

No fixed version is known.

The vendor can check the caller before the service reads a slot, and remove the identifier from the reply. The vendor can also remove `crypto/checkSeStore` from the `private` group.

Users can install only applications that they trust.

## References

- https://cwe.mitre.org/data/definitions/200.html
- https://cwe.mitre.org/data/definitions/862.html
