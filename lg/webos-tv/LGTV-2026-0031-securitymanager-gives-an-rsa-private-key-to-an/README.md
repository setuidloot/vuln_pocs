# `securitymanager` gives an RSA private key to an unprivileged local process

| Field | Value |
|---|---|
| Internal ID | LGTV-2026-0031 |
| CVE | Not assigned |
| Vendor ID | None |
| Vendor | LG Electronics |
| Product | webOS TV |
| Type | Smart TV |
| Platforms | o20 / W20O, o20n / W21O, W22O, k8hp / W22H, o22n / W23O, m23 / W23M, k24 / W24H, o22n3 / W24G+W25G, W25P, W26O |
| Models | OLED77B2AUA (tested) |
| Affected versions | 5.6.2-21, 6.5.3-47, 8.3.0-29, 8.3.1-3607, 10.2.2-61, 10.3.1-3001, 10.3.1-3006, 10.3.2-33, 10.3.2-34, 11.2.0-3512, 11.2.0-3519, 11.2.0-3703, 11.2.0-3711, 11.2.0-5608 |
| Fixed versions | None known |
| CWE | CWE-522 |
| CVSS v3.1 | 5.5 MEDIUM `CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N` |
| CVSS v4.0 | 6.8 MEDIUM `CVSS:4.0/AV:L/AC:L/AT:N/PR:L/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N` |
| Credit | setuidloot |
| Advisory | None |

## Summary

The `securitymanager` service of webOS TV has a luna method, `/crypto/getSSGSSL`, that returns an RSA private key in its reply. The service does not check the caller. The luna hub lets any process with a `com.webos.rm.client.*` service name call the method. A Python interpreter on the TV can register such a name. An attacker with a low-privilege process on the TV can read the full private key.

## Affected products

LG webOS TV, from webOS TV 5.6.2 to webOS TV 11.2.0. The platforms and versions are in the table. On each of these builds, `securitymanager` contains the method, and the permission files give the `all` group to `com.webos.rm.client.*`.

The PoC result is confirmed on model OLED77B2AUA, chassis k8hp, firmware 33.22.95 (webOS 10.2.2-61). The PoC result is not confirmed on the other builds in the table. No fixed version is known.

## Vulnerability details

`/usr/sbin/securitymanager` holds the service name `com.webos.service.sm`. The `/crypto/getSSGSSL` method takes no parameters. Its handler reads a private key from the secure store and copies the PEM text into the reply. The handler does not examine the identity of the caller.

Only the luna hub controls access to the method. No API permission file names `getSSGSSL`, so the hub gives it only to the `all` group. A name in the `public` and `private` groups cannot call it. But the client permission files of the TV give `all` to the name pattern `com.webos.rm.client.*`. On webOS 10.2.2-61, these files are the permission files of `tvrm` and `soundshare`.

The hub uses the service name that the caller registers. The role of the executable file limits the names that a process can register. The role of `/usr/bin/python3.10` has the type `regular` and the allowed name `*`. On webOS 10.2.2-61, all local users can run this file. So an unprivileged process can register a name in `com.webos.rm.client.*` and get the `all` group.

The interpreter is different on the other builds:

- webOS 8.3.0 and 8.3.1 have `/usr/bin/python3.8`, webOS 10.3.1 and 10.3.2 have `/usr/bin/python3.10`, and webOS 11.2.0 has `/usr/bin/python3.12`. Each file has a role with the allowed name `*`.
- webOS 5.6.2 and 6.5.3 have `/usr/bin/python2.7`. Its role permits names in `com.webos.media.client.*`, and this pattern also has the `all` group.

## Attack requirements

The attacker must run code on the TV as a low-privilege local user. The process must be able to start the Python interpreter of the TV and connect to the luna bus. It does not need root, a capability or a credential. No user action is necessary.

The PoC runs as a local process. It does not show the attack from an installed application or from the network.

## Impact

The attacker reads a full RSA private key from the secure store of the TV. The attacker can copy the key and use it on a different system.

The method does not change data on the TV and does not stop a service. The PoC does not show which service accepts the key, or if other TVs have the same key.

## CVSS rationale

### CVSS v3.1

- `AV:L`: The attacker calls the method on the luna bus, from a process on the TV.
- `AC:L`: One empty request returns the key. No special condition is necessary.
- `PR:L`: The attacker needs a low-privilege local process. The PoC uses uid 505 with no capabilities.
- `UI:N`: No user action is necessary.
- `S:U`: The PoC shows an effect only on data that `securitymanager` controls.
- `C:H`: The reply contains the full private key, which is a secret of the secure store.
- `I:N`: The method does not change data on the TV.
- `A:N`: The method does not stop or slow a service on the TV.

### CVSS v4.0

- `AV:L`: The attacker calls the method on the luna bus, from a process on the TV.
- `AC:L`: One empty request returns the key. The attacker defeats no protection.
- `AT:N`: The attack needs no special TV setting or state.
- `PR:L`: The attacker needs a low-privilege local process. The PoC uses uid 505 with no capabilities.
- `UI:N`: No user action is necessary.
- `VC:H`: The reply contains the full private key, which is a secret of the secure store.
- `VI:N`: The method does not change data on the TV.
- `VA:N`: The method does not stop or slow a service on the TV.
- `SC:N`: The PoC does not use the key to read data on a system other than the TV.
- `SI:N`: The PoC does not change data on a system other than the TV.
- `SA:N`: The PoC does not stop a service on a system other than the TV.

## Proof of concept

`poc/getssgssl.py` sends one empty `getSSGSSL` request from each of three service names. The first name has no permission. The second name has the `public` and `private` groups. The third name is in `com.webos.rm.client.*` and receives the key.

### Requirements

- A target TV with an affected webOS version and `/usr/bin/python3.10`.
- A shell on the target TV as a local user that can run `/usr/bin/python3.10`. A root shell is not necessary.
- No packages. The PoC uses only the Python standard library and the luna library of the TV.

### Usage

1. Copy `poc/getssgssl.py` to a directory on the target TV that the local user can read.
2. Run `/usr/bin/python3.10 getssgssl.py`.
3. To print the full key, add `--show-key`.

If the operator starts the PoC as root, each request comes from a child process. The child first changes to uid 505 and gid 505, and then has no capabilities. To use a different user, add `--uid <UID> --gid <GID>`.

### Expected result

- The `control` and `app` lines show `Denied method call "getSSGSSL" for category "/crypto"`.
- The `rmclient` line shows the PEM header of an RSA private key.
- The same line shows the size of the key and a part of its SHA-256 hash.
- Each line shows the uid and the effective capabilities of the caller. `CapEff=0000000000000000` means no capabilities.
- The last line starts with `PASS`, and the exit status is 0.

Exit status 1 means that no key came back. Exit status 2 means that the hub did not refuse the control name.

## Mitigation

No vendor fix is known. No workaround for users is known.

The vendor can keep the private key in the secure store and supply only the operations that use the key. If the method must stay, the vendor can do these steps:

- Add a check of the caller to the `getSSGSSL` handler.
- Remove the `all` group from the `com.webos.rm.client.*` and `com.webos.media.client.*` patterns.
- Replace the allowed name `*` in the roles of the Python interpreters with the exact names that the TV uses.

## References

- https://cwe.mitre.org/data/definitions/522.html
