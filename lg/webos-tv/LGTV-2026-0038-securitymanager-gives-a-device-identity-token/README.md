# `securitymanager` gives a device identity token to callers in the `public` group

| Field | Value |
|---|---|
| Internal ID | LGTV-2026-0038 |
| CVE | Not assigned |
| Vendor ID | None |
| Vendor | LG Electronics |
| Product | webOS TV |
| Type | Smart TV |
| Platforms | m16p / W17H, o18 / W18O, m16p3 / W19H, o20 / W20O, o20n / W21O, k8hp / W22H, o22n / W23O, o22n3 / W24G+W25G |
| Models | OLED77B2AUA (tested) |
| Affected versions | 3.9.3-6270915, 4.4.3-22, 4.10.2-31, 5.6.2-21, 6.5.3-47, 10.2.2-61, 10.3.1-3001, 8.3.1-3607, 11.2.0-3703 |
| Fixed versions | None known |
| CWE | CWE-200, CWE-862, CWE-532 |
| CVSS v3.1 | 5.5 MEDIUM `CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N` |
| CVSS v4.0 | 6.8 MEDIUM `CVSS:4.0/AV:L/AC:L/AT:N/PR:L/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N` |
| Credit | setuidloot |
| Advisory | None |

## Summary

The `securitymanager` service of webOS TV has a luna method, `/sdi/getAuthToken`, that returns an authentication token for the TV. The service makes the token with the device ID and a private key from the secure store. The method is in the `public` permission group, and the service does not check the caller. An attacker with a low-privilege process on the TV can read the token with one empty request.

## Affected products

LG webOS TV, from webOS TV 3.9.3 to webOS TV 11.2.0. The platforms and versions are in the table. On each of these builds, `securitymanager` contains the method, and `compat.api.json` gives it to the `public` group.

The PoC result is confirmed on model OLED77B2AUA, chassis k8hp, firmware 33.22.95 (webOS 10.2.2-61). The PoC result is not confirmed on the other builds in the table. No fixed version is known.

## Vulnerability details

`/usr/sbin/securitymanager` holds the service name `com.webos.service.sm`. The handler of `/sdi/getAuthToken` calls `SM_SDI_GetSdiToken`. This function uses the private key and the device ID of the TV to make the token. The handler puts the token in the `authToken` field of the reply as Base64 text. It does not examine the identity of the caller.

Only the luna hub controls access to the method. The file `compat.api.json` puts the method in the `public` group. On webOS 10.2.2-61, an application that a developer installs has this group. The method takes no parameters, so an empty request is sufficient.

The token on webOS 10.2.2-61 has 344 Base64 characters. Two requests return the same token.

The service also writes the full token to the system log for each request. On webOS 10.2.2-61, the log file is `/var/log/legacy-log`, and all local users can read it. The PoC does not test this log file.

## Attack requirements

The attacker must run code on the TV as a low-privilege local user. The process must be able to connect to the luna bus with a service name that has the `public` group. It does not need root, a capability or a credential. No user action is necessary.

The PoC runs as a local process that uses a name with only the `public` group. It does not show the attack from an installed application or from the network.

## Impact

The attacker reads the authentication token of the TV. The service makes this token with a secret key of the TV. The token is the same in each reply, so the attacker can also use it to identify the TV.

The method does not change data on the TV and does not stop a service. The PoC does not show which service accepts the token.

## CVSS rationale

### CVSS v3.1

- `AV:L`: The attacker calls the method on the luna bus, from a process on the TV.
- `AC:L`: One empty request returns the token. No special condition is necessary.
- `PR:L`: The attacker needs a low-privilege local process with a name in the `public` group. The PoC uses uid 505 with no capabilities.
- `UI:N`: No user action is necessary.
- `S:U`: The PoC shows an effect only on data that `securitymanager` controls.
- `C:H`: The reply contains the full authentication token, which the service makes with a private key from the secure store.
- `I:N`: The method does not change data on the TV.
- `A:N`: The method does not stop or slow a service on the TV.

### CVSS v4.0

- `AV:L`: The attacker calls the method on the luna bus, from a process on the TV.
- `AC:L`: One empty request returns the token. The attacker defeats no protection.
- `AT:N`: The attack needs no special TV setting or state.
- `PR:L`: The attacker needs a low-privilege local process with a name in the `public` group. The PoC uses uid 505 with no capabilities.
- `UI:N`: No user action is necessary.
- `VC:H`: The reply contains the full authentication token, which the service makes with a private key from the secure store.
- `VI:N`: The method does not change data on the TV.
- `VA:N`: The method does not stop or slow a service on the TV.
- `SC:N`: The PoC does not use the token to read data on a system other than the TV.
- `SI:N`: The PoC does not change data on a system other than the TV.
- `SA:N`: The PoC does not stop a service on a system other than the TV.

## Proof of concept

`poc/getauthtoken.py` sends an empty `getAuthToken` request from a service name that has no permission. Then it sends the same request two times from a name that has only the `public` group. It compares the two tokens.

### Requirements

- A target TV with an affected webOS version and `/usr/bin/python3.10`.
- A shell on the target TV as a local user that can run `/usr/bin/python3.10`. A root shell is not necessary.
- No packages. The PoC uses only the Python standard library and the luna library of the TV.

### Usage

1. Copy `poc/getauthtoken.py` to a directory on the target TV that the local user can read.
2. Run `/usr/bin/python3.10 getauthtoken.py`.
3. To print the full token, add `--show-token`.

The default test name is in `com.webos.app.livedcsjp-*`, which has the `public` group on webOS 10.2.2-61, 10.3.1 and 11.2.0. For a different build, select a name with the `public` group and add `--name <SERVICE_NAME>`.

If the operator starts the PoC as root, each request comes from a child process. The child first changes to uid 505 and gid 505, and then has no capabilities. To use a different user, add `--uid <UID> --gid <GID>`.

### Expected result

- The `control` line shows `Denied method call "getAuthToken" for category "/sdi"`.
- The two `app` lines show `"returnValue": true` and an `authToken` with the same length and the same SHA-256 hash part.
- Each line shows the uid and the effective capabilities of the caller. `CapEff=0000000000000000` means no capabilities.
- The last line starts with `PASS`, and the exit status is 0.

Exit status 1 means that no stable token came back. Exit status 2 means that the hub did not refuse the control name.

## Mitigation

No vendor fix is known. No workaround for users is known.

The vendor can do these steps:

- Remove `/sdi/getAuthToken` from the `public` group and permit only the services that need the token.
- Add a check of the caller to the handler.
- Remove the token from the system log.
- Give the token a short period of validity.

## References

- https://cwe.mitre.org/data/definitions/200.html
- https://cwe.mitre.org/data/definitions/862.html
- https://cwe.mitre.org/data/definitions/532.html
