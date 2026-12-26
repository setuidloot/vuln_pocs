# `deviceid/getIDs` returns the MAC address and LGUDID to any application

| Field | Value |
|---|---|
| Internal ID | LGTV-2026-0058 |
| CVE | Not assigned |
| Vendor ID | None |
| Vendor | LG Electronics |
| Product | webOS TV |
| Type | Smart TV |
| Platforms | o18 / W18O, m16p3 / W19H, o20 / W20O, o20n / W21O, k8hp / W22H, o22n / W23O, o22n3 / W24G+W25G |
| Models | OLED77B2AUA (tested) |
| Affected versions | 4.4.3-22, 4.10.2-31, 5.6.2-21, 6.5.3-47, 8.3.1-3607, 10.2.2-61, 10.3.1-3001, 11.2.0-3703 |
| Fixed versions | None known |
| CWE | CWE-200, CWE-862, CWE-668 |
| CVSS v3.1 | 3.3 LOW `CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N` |
| CVSS v4.0 | 4.8 MEDIUM `CVSS:4.0/AV:L/AC:L/AT:N/PR:L/UI:N/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N` |
| Credit | setuidloot |
| Advisory | None |

## Summary

The webOS TV service `com.webos.service.sm` gives the luna method `deviceid/getIDs` to the `public` access group. The method does not check which application calls it. An installed application can read the hardware MAC address and the LGUDID, a persistent identifier of the TV. A reset of the advertising identifier does not change these values.

## Affected products

LG webOS TV, from webOS TV 4.4.3 to webOS TV 11.2.0. The platforms and versions are in the table. On each of these builds, `/usr/sbin/securitymanager` contains the method.

The result is confirmed on model OLED77B2AUA, chassis k8hp, firmware 33.22.95 (webOS 10.2.2-61). For the other builds, the method is confirmed in the binary, and the `public` group is confirmed in the access control files.

## Vulnerability details

`securitymanager` runs as root and provides the luna service `com.webos.service.sm`. The method `getIDs` is in the `deviceid` category of this service.

The file `compat.api.json` puts `com.webos.service.sm/deviceid/getIDs` in the `public` group. An installed application can have this group. On webOS TV 11.2.0, the file `public.api.json` also puts the method in the `deviceinfo.query` group.

The caller sends one identifier type in the `idType` array:

```
{"idType": ["MAC"]}
```

The method returns the value in `idList[0].idValue` and sets `returnValue` to `true`. It accepts one type in each call. For these 2 types, it does not check the identity of the caller:

- `MAC` returns the hardware MAC address of the TV. On the tested TV, this is the address of the `eth0` interface.
- `LGUDID` returns a persistent identifier of the TV as a UUID.

The access group is the only control. The method does not decide which application can read each value.

## Attack requirements

The attacker must run code on the TV as an installed application that has the `public` luna group. The attacker needs no root access, no token and no paired device.

The attack needs no user action after the application starts. The method is on the local luna bus, so an attacker on the network cannot call it.

## Impact

The attacker reads 2 persistent identifiers of the TV. The TV uses the same hardware MAC address on each network that it connects to. A reset of the advertising identifier does not change the MAC address or the LGUDID. Two applications can use these values to find that they run on the same TV.

The attacker cannot change data or stop a service with this method. The identifiers are not credentials. The PoC does not show that they give access to an account or a service.

## CVSS rationale

### CVSS v3.1

- `AV:L`: The attacker calls the method from an application on the TV.
- `AC:L`: One call returns each identifier. The attack has no special condition.
- `PR:L`: The attacker must have an installed application with the `public` group.
- `UI:N`: The attack needs no user action after the application starts.
- `S:U`: The identifiers belong to the TV that runs the service.
- `C:L`: The attacker reads 2 persistent identifiers. The method returns no credentials and no user content.
- `I:N`: The method only reads values.
- `A:N`: The call does not stop the service.

### CVSS v4.0

- `AV:L`: The attacker calls the method from an application on the TV.
- `AC:L`: The attacker defeats no protection.
- `AT:N`: The method is available at all times. The attack has no special condition.
- `PR:L`: The attacker must have an installed application with the `public` group.
- `UI:N`: The attack needs no user action after the application starts.
- `VC:L`: The attacker reads 2 persistent identifiers. The method returns no credentials and no user content.
- `VI:N`: The method only reads values.
- `VA:N`: The call does not stop the service.
- `SC:N`: The attack does not read data from a system other than the TV.
- `SI:N`: The attack does not change data on a system other than the TV.
- `SA:N`: The attack does not stop a service on a system other than the TV.

## Proof of concept

`poc/LGTV-2026-0058-getids-mac-address.py` runs on the target TV as a process without root access. It calls `deviceid/getIDs` on the public luna bus one time for each identifier type. It only reads values.

### Requirements

- A command shell on the target TV. The shell does not need root access.
- `python3` on the target TV. Firmware for webOS TV 8.3.1 and later contains it.
- `/usr/bin/luna-send-pub` on the target TV. The firmware contains it.

The shell is only a method to start the PoC. An attacker uses an installed application and does not need a shell.

### Usage

1. Copy `poc/LGTV-2026-0058-getids-mac-address.py` to `/tmp` on the target TV.
2. Open a shell on the target TV.
3. Run `python3 /tmp/LGTV-2026-0058-getids-mac-address.py`.
4. To show the identifiers, run the command again with `--show-values`.

If you start the PoC as root, it changes to the account `wam` before the first call. To use a different account, add `--as-uid <UID>`.

If the TV does not have `python3`, run this command as an account without root access:

```
luna-send-pub -n 1 -f luna://com.webos.service.sm/deviceid/getIDs '{"idType":["MAC"]}'
```

### Expected result

- The PoC calls a different public service first. The output shows the model name of the TV.
- The PoC sends an identifier type that does not exist. The method refuses it with `ERR.801`.
- The lines for `MAC` and `LGUDID` show `RETURNED to an unprivileged caller`.
- The last line shows `fail=0`, and the exit status is 0.

By default, the PoC shows a part of the SHA-256 value of each identifier and does not show the identifier. Exit status 1 means that a test failed. Exit status 2 means that the first call failed and the PoC stopped.

### Verification only

This step is for verification only. The attack does not need it.

The PoC compares the returned MAC address with `/sys/class/net/eth0/address` and `/sys/class/net/wlan0/address`. If one of them is the same, the output shows `the disclosed value IS the set's network address`.

## Mitigation

No fixed version is known.

The vendor can remove `deviceid/getIDs` from the `public` and `deviceinfo.query` groups. If an application needs a device identifier, the service can return a different value to each application. Two applications then cannot use the value to find that they run on the same TV.

Users can install only applications that they trust.

## References

- https://cwe.mitre.org/data/definitions/200.html
- https://cwe.mitre.org/data/definitions/668.html
- https://cwe.mitre.org/data/definitions/862.html
