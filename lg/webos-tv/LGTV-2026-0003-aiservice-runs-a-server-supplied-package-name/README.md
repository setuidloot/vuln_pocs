# `aiservice` runs a server-supplied package name in a root shell

| Field | Value |
|---|---|
| Internal ID | LGTV-2026-0003 |
| CVE | Not assigned |
| Vendor ID | None |
| Vendor | LG Electronics |
| Product | webOS TV |
| Type | Smart TV |
| Platforms | m16p3 / W19H, o20 / W20O, o20n / W21O, k8hp / W22H, o22n / W23O, o22n3 / W24G+W25G |
| Models | OLED65C4PUA, OLED65C5PUA, OLED77B2AUA |
| Affected versions | 4.10.2-31, 5.6.2-21, 6.5.3-47, 10.3.1-3001, 8.3.1-3607, 11.2.0-3703 |
| Fixed versions | None known |
| CWE | CWE-78, CWE-345 |
| CVSS v3.1 | 8.1 HIGH `CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H` |
| CVSS v4.0 | 9.2 CRITICAL `CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N` |
| Credit | setuidloot |
| Advisory | None |

## Summary

The webOS TV service `/usr/bin/aiservice` puts a package name from a server response into a shell command. It does not check or escape the name, and it runs the command as root. An attacker who answers DNS for the TV, or who is on the network path, supplies the name. The attacker then runs commands as root when the TV starts.

## Affected products

LG webOS TV, from the 2019 platforms to webOS TV 11.2.0. The platforms and versions are in the table. The 2017 and 2018 platforms (m16p / W17H and o18 / W18O) do not contain `aiservice`. Firmware 43.21.73 (webOS TV 11.2.0) for models OLED65C4PUA and OLED65C5PUA contains the defect.

Command execution as root is confirmed on model OLED77B2AUA, chassis k8hp, firmware 33.22.95 (webOS 10.2.2-61). For the other builds, the defect is confirmed in the `aiservice` binary.

## Vulnerability details

`aiservice` gets its AI model packages from the LG Smart Device Platform (SDP) servers. The addresses in this section are from firmware 33.31.61.

1. `aiservice` requests `app/resources/packagelist?app_id=aiservice`. Each package in the response has an `id`, a `name` and a `version`.
2. For a new package, `aiservice` requests `app/resources/package?id=<id>`. The response gives a URL and a SHA-256 value.
3. `AIService::_update` makes the directory `/mnt/lg/cmn_data/aiservice/<name>...`. It adds two copies of the version to the name.
4. `_update` keeps this path in the install context, then starts the download.
5. `AIService::onDownload` (`0xc75c`) examines the result. If the download fails, or the SHA-256 value does not match, it starts `_update` again and keeps the install context.
6. `_update` finds the old install context and calls `AIService::_removePath` (`0x8f74`) to delete the directory.

`_removePath` makes a command string and gives it to `system()` at `0x8fe2`:

```
system("rm -r " + path + "; sync");
```

The path contains the package name from the server. `aiservice` does not remove shell characters such as `;`, `|`, `&` and `$( )`. The name is one path component, so it cannot contain `/`.

The SHA-256 value comes from the same server as the package. An attacker who controls the response sends an incorrect value and causes the call to `_removePath`. The TV does not have to install a package first.

The unit file `aiservice.service` has no `User=` line and no sandbox settings, so the command runs with uid 0.

## Attack requirements

The attacker must answer DNS for the TV or be on the network path between the TV and the SDP servers. The attacker must hold this position when the TV does a cold start. Standby is not sufficient, because `aiservice` continues to run in standby and checks for packages one time for each process start.

The attacker must also send SDP responses that the TV accepts. LGTV-2026-0001 in this repository lets the attacker do this with a self-signed certificate. `aiservice` starts the check after the TV completes SDP device authentication. The PoC sends the authentication requests to the real servers.

The attacker needs no account, no credentials and no key. The attack needs no user action.

## Impact

The attacker runs shell commands as root on the TV. Root can read and change all data on the TV, and can stop each service. The command must not contain a literal `/`, and it must fit in the length limit of one path component (255 bytes).

## CVSS rationale

### CVSS v3.1

- `AV:N`: The attacker sends the package name in a response to a request that the TV makes to the internet.
- `AC:H`: The attacker must get a DNS or on-path position and hold it when the TV does a cold start.
- `PR:N`: The attacker needs no account or credentials on the TV.
- `UI:N`: The TV requests the package list without a user action.
- `S:U`: The impact is on the TV that runs `aiservice`.
- `C:H`: The command runs as root and can read all data on the TV.
- `I:H`: The command runs as root and can change all data on the TV.
- `A:H`: The command runs as root and can stop each service on the TV.

### CVSS v4.0

- `AV:N`: The attacker sends the package name in a response to a request that the TV makes to the internet.
- `AC:L`: The attacker defeats no protection. The name goes to the shell without a check, and the attacker supplies the SHA-256 value.
- `AT:P`: The attacker must have a DNS or on-path position and hold it when the TV does a cold start.
- `PR:N`: The attacker needs no account or credentials on the TV.
- `UI:N`: The TV requests the package list without a user action.
- `VC:H`: The command runs as root and can read all data on the TV.
- `VI:H`: The command runs as root and can change all data on the TV.
- `VA:H`: The command runs as root and can stop each service on the TV.
- `SC:N`: The attack does not expose data on a system other than the TV.
- `SI:N`: The attack does not change data on a system other than the TV.
- `SA:N`: The attack does not stop a service on a system other than the TV.

## Proof of concept

`poc/aiservice_responder.py` is a TLS server for the SDP host names. It answers the two package requests with a package name that contains a command. It sends all other requests to the real SDP servers and removes the time values from the responses. The default command is a DNS lookup of a name that you control.

### Requirements

- An attacker host that answers DNS for the target TV, or that is on its network path.
- Python 3.8 or later. The PoC uses only the standard library.
- The `openssl` command. If you give `--cert` and `--key`, you do not need it.
- Network access from the attacker host to the real SDP servers. The PoC gets their addresses from `--upstream-dns` (default `8.8.8.8`).
- Permission to listen on TCP port 443 on the attacker host.
- A DNS resolver with a query log.

### Usage

1. Run `python3 poc/aiservice_responder.py --self-test` to check the PoC offline.
2. Set the DNS of the target TV to a resolver that you control.
3. In that resolver, point `nextlgsdp.com`, `lgtvsdp.com` and `lgappstv.com` to `<ATTACKER_IP>`.
4. Point `<RESOURCE_HOST>`, a name that you control, to `<ATTACKER_IP>`.
5. Run `sudo python3 poc/aiservice_responder.py --port 443 --resource-host <RESOURCE_HOST>`.
6. Disconnect the target TV from mains power.
7. Connect the target TV to mains power and turn it on.
8. Read the query log of the resolver.
9. Stop the PoC with Ctrl+C.

With dnsmasq, steps 3 and 4 are one line for each name, for example `address=/nextlgsdp.com/<ATTACKER_IP>`.

To run a different command, add `--command '<COMMAND>'`. The TV does not show the output of the command. Use a command with a result that you can see on the network.

Use the default mode, `--mode abort`. With `--mode install`, the TV installs the package and keeps the name in `models.json`. This mode does not run the command.

### Expected result

- The PoC log shows `[inj ] packagelist served` and then `[inj ] resourceList served (sha256 MISMATCH)`.
- If the TV accepts the certificate of `<RESOURCE_HOST>`, the log also shows `[dl  ] resource fetched`. If the TV rejects the certificate, the download fails. `aiservice` calls `_removePath` in both cases.
- The resolver log shows a query for `probe.<RESOURCE_HOST>` from the IP address of the target TV. The command on the TV sends this query.

If the log shows `[warn] name is`, the name is too long. The TV cannot make the directory, and the command does not run.

The PoC writes the same lines to `events.log` in the `--out` directory (default `aiservice-out`).

## Mitigation

No fixed version is known.

The vendor can delete the directory with a library call, or start `rm` with an argument list and no shell. `aiservice` must also reject a package name that contains characters other than letters, digits, `.`, `_` and `-`. A signature on the package list lets the TV verify the name and the SHA-256 value.

Users can connect the TV to networks and routers that they trust. Users who do not use the network functions of the TV can disconnect it from the network.

## References

- https://cwe.mitre.org/data/definitions/78.html
- https://cwe.mitre.org/data/definitions/345.html
