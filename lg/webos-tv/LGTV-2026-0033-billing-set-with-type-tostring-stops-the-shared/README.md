# `billing/set` with type `toString` stops the shared JavaScript service process

| Field | Value |
|---|---|
| Internal ID | LGTV-2026-0033 |
| CVE | Not assigned |
| Vendor ID | None |
| Vendor | LG Electronics |
| Product | webOS TV |
| Type | Smart TV |
| Platforms | o20n / W21O, k8hp / W22H, o22n / W23O, o22n3 / W24G+W25G |
| Models | OLED77B2AUA (tested) |
| Affected versions | 6.5.3-47, 10.2.2-61, 10.3.1-3001, 8.3.1-3607, 11.2.0-3703 |
| Fixed versions | None known |
| CWE | CWE-754 |
| CVSS v3.1 | 3.3 LOW `CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:N/I:N/A:L` |
| CVSS v4.0 | 4.8 MEDIUM `CVSS:4.0/AV:L/AC:L/AT:N/PR:L/UI:N/VC:N/VI:N/VA:L/SC:N/SI:N/SA:N` |
| Credit | setuidloot |
| Advisory | None |

## Summary

The billing service of webOS TV uses the `type` string of a request as a key of a JavaScript object. It accepts names that the object inherits, for example `toString`. Two `set` requests with this type stop the `node` process that runs the service. The same process runs other webOS services, so an attacker with a low-privilege process on the TV stops them all together.

## Affected products

LG webOS TV, from webOS TV 6.5.3 to webOS TV 11.2.0. The platforms and versions are in the table. On each of these builds, the billing service contains the same lookup, and the permission files give `set` to the `private` group.

The PoC result is confirmed on model OLED77B2AUA, chassis k8hp, firmware 33.22.95 (webOS 10.2.2-61). The PoC result is not confirmed on the other builds in the table. No fixed version is known.

## Vulnerability details

`com.webos.service.billing` is a JavaScript service in `/usr/palm/services/com.webos.service.billing`. The `_getSet` function in `src/serviceMain.js` finds the function for a `set` request with this code:

```
var procFunc = isGet ? procMapGet[args.type] : procMapSet[args.type];
```

`args.type` comes from the caller. `procMapSet` is a plain object, so it inherits the properties of `Object.prototype`. The code checks only that `procFunc` has a value. It does not check that `args.type` is an own property of `procMapSet`.

For an unknown type, the service sends an error reply. For the type `toString`, the lookup returns `Object.prototype.toString`. The service calls this function in place of a billing function and sends no reply. After two such requests, the `node` process stops. The internal cause of the stop is not identified, and the PoC shows only the result.

On webOS 10.2.2-61, the process is `/usr/bin/node` with uid 0. It holds ten service names, which include `com.webos.service.billing`, `com.webos.service.dial`, `com.webos.service.homeconnect`, `com.webos.service.jsserver` and `com.webos.service.secondscreen.gateway`.

The luna hub gives `billing/set` to the `private` group. The hub uses the service name that the caller registers, and names in `com.webos.app.webapphost-*` have this group. On webOS 10.2.2-61, the role of `/usr/bin/python3.10` lets a process register any name, and all local users can run this file. So an unprivileged process can call `set`.

## Attack requirements

The attacker must run code on the TV as a low-privilege local user. The process must be able to connect to the luna bus with a name that has the `private` group. For example, a process that starts `/usr/bin/python3.10` can register such a name. The attacker does not need root, a capability or a credential. No user action is necessary.

The PoC runs as a local process. It does not show the attack from an installed application or from the network.

## Impact

The attacker stops the shared `node` process, which runs as root. All its services go off the luna bus together. On webOS 10.2.2-61, this includes the service for DIAL and the gateway for second-screen devices.

The effect is temporary. A new request to a service starts it again, and `com.webos.service.jsserver` comes back without a request from the PoC. The attacker can send the two requests again to repeat the effect. The attack does not read or change data and does not run code in the process.

## CVSS rationale

### CVSS v3.1

- `AV:L`: The attacker calls the method on the luna bus, from a process on the TV.
- `AC:L`: Two equal requests stop the process. No special condition is necessary.
- `PR:L`: The attacker needs a low-privilege local process with a name in the `private` group. The PoC uses uid 505 with no capabilities.
- `UI:N`: No user action is necessary.
- `S:U`: The attack stops the process that contains the defect and the services in that process.
- `C:N`: The attack does not read data.
- `I:N`: The attack does not change data.
- `A:L`: Some services go off the bus for a short time, and a new request starts them again. The TV continues to operate.

### CVSS v4.0

- `AV:L`: The attacker calls the method on the luna bus, from a process on the TV.
- `AC:L`: Two equal requests stop the process. The attacker defeats no protection.
- `AT:N`: The attack needs no special TV setting or state.
- `PR:L`: The attacker needs a low-privilege local process with a name in the `private` group. The PoC uses uid 505 with no capabilities.
- `UI:N`: No user action is necessary.
- `VC:N`: The attack does not read data.
- `VI:N`: The attack does not change data.
- `VA:L`: Some services go off the bus for a short time, and a new request starts them again. The TV continues to operate.
- `SC:N`: The attack does not read data on a system other than the TV.
- `SI:N`: The attack does not change data on a system other than the TV.
- `SA:N`: The attack does not stop a service on a system other than the TV.

## Proof of concept

`poc/billing_tostring.py` asks the luna hub to report when five service names connect or disconnect. It sends two `set` requests with an unknown type as a control. Then it sends two `set` requests with the type `toString` and shows which names disconnect.

### Requirements

- A target TV with an affected webOS version and `/usr/bin/python3.10`.
- A shell on the target TV as a local user that can run `/usr/bin/python3.10`. A root shell is not necessary.
- No packages. The PoC uses only the Python standard library and the luna library of the TV.

### Usage

1. Copy `poc/billing_tostring.py` to a directory on the target TV that the local user can read.
2. Run `/usr/bin/python3.10 billing_tostring.py`.

If the operator starts the PoC as root, all requests come from a child process. The child first changes to uid 505 and gid 505, and then has no capabilities. To use a different user, add `--uid <UID> --gid <GID>`.

### Expected result

- The request from the first control name shows `Denied method call "set"`.
- The `control` part shows two error replies with `errorCode` `1001` and the line `disconnected: none`.
- The `attack` part shows no reply from the billing service. The hub can send an error reply after the process stops.
- The `attack` part then shows `"connected":false` for the watched names.
- The last line starts with `PASS` and gives the names that disconnected. The exit status is 0.

At the end, the PoC sends one `get` request, which starts the billing service again. Exit status 1 means that no other service disconnected with the billing service, or that an error occurred. Exit status 2 means that a control check failed.

### Verification only

This step is for verification only. The attack does not need it. The operator can run the PoC as root with `--verify`. The PoC then uses `/usr/sbin/ls-monitor` to print the process ID of the billing service before and after the attack. A different process ID shows that the first process stopped.

## Mitigation

No vendor fix is known. No workaround for users is known.

The vendor can do these steps:

- Accept `args.type` only if it is an own property of the object, for example with `Object.prototype.hasOwnProperty.call`. The `get` method needs the same check.
- Send an error reply for each request that has no billing function.
- Run services in different processes, so that a defect in one service does not stop the others.

## References

- https://cwe.mitre.org/data/definitions/754.html
