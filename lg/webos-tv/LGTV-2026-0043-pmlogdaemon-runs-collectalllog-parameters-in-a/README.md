# `PmLogDaemon` runs `collectAllLog` parameters in a root shell command

| Field | Value |
|---|---|
| Internal ID | LGTV-2026-0043 |
| CVE | Not assigned |
| Vendor ID | LVE-2026-0379 |
| Vendor | LG Electronics |
| Product | webOS TV |
| Type | Smart TV |
| Platforms | o20n / W21O, W22O, o22n / W23O, k8hp / W22H, W24H |
| Models | OLED77B2AUA (tested) |
| Affected versions | 6.5.3-47, 8.3.0-29, 8.3.1-3607, 10.2.2-61, 10.3.1-3001, 10.3.1-3006 |
| Fixed versions | 10.3.2-33 |
| CWE | CWE-78, CWE-862, CWE-732 |
| CVSS v3.1 | 8.8 HIGH `CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H` |
| CVSS v4.0 | 8.5 HIGH `CVSS:4.0/AV:L/AC:L/AT:N/PR:L/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N` |
| Advisory | https://lgsecurity.lge.com/bulletins/tv#updateDetails |

## Summary

`PmLogDaemon` is the log service of webOS TV and runs as root. Its luna method `com.webos.pmlogd/collectAllLog` copies the parameters `targetDir` and `targetFile` into shell commands without escaping. A local process without root privileges can call the method and run any command as root.

## Affected products

| webOS TV version | Firmware | Result |
|---|---|---|
| 6.5.3-47 | 03.53.45 (W21O) | The handler has the defect. |
| 8.3.0-29 | 13.30.85 (W22O) | The handler has the defect. |
| 8.3.1-3607 | 03.31.82 (W23O) | The handler has the defect. |
| 10.2.2-61 | 33.22.95 (k8hp) | The PoC runs a command as root. |
| 10.3.1-3001 | 33.31.61 (W22H) | The handler has the defect. |
| 10.3.1-3006 | 33.31.68 (W24H) | The handler has the defect. |

The PoC result is confirmed on model OLED77B2AUA with firmware 33.22.95. For the other firmware versions, the result comes from static analysis of `/usr/sbin/PmLogDaemon`.

These versions compare both parameters with a character allow-list and are not affected: 7.6.0-1901 (04.60.91), 10.3.2-33 (33.31.75) and 11.2.0-3703 (43.21.73). The webOS TV images from 2017 to 2020 do not contain the method.

## Vulnerability details

The systemd unit `pm-log-daemon.service` starts `/usr/sbin/PmLogDaemon` as root. The daemon registers the luna service `com.webos.pmlogd`.

The `collectAllLog` handler makes an archive of the system logs. It reads the strings `targetDir` and `targetFile` from the JSON request. The handler only tests that the two keys are present. It does not test their content.

The handler then puts the strings into these commands and gives each command to `system()`:

```
rm -rf <targetDir>/var
cp -r /tmp/var/log <targetDir>/var/ ; cp -r /var/spool <targetDir>/var/
cd <targetDir>; tar -zcvf <targetFile>.tar.gz var; rm -rf <targetDir>/var
```

If the archive exists before the call, the handler first runs `rm -rf <targetDir>/<targetFile>.tar.gz`. No command puts quotes around the strings. A `;` in one of the strings ends the command, and the shell runs the text after it as root.

The luna hub permits the call only to a caller with the group `private`. The hub finds the groups of a caller from its registered name. The file `com.webos.app.webapphost.app.json` gives `private` to all names that match `com.webos.app.webapphost-*`.

In webOS TV 8.3 and later affected versions, the role file of the platform Python 3 interpreter has `"type": "regular"` and `"allowedNames": ["*"]`. A process that runs this interpreter can register any name and get the group `private`. The images 8.3.0-29 and 8.3.1-3607 contain `/usr/bin/python3.8`. The 10.2.2 and 10.3.1 versions contain `/usr/bin/python3.10`.

The image 6.5.3-47 contains `/usr/bin/python2.7`. Its role permits names that match `com.webos.media.client.*`. The file `compat.perm.json` gives `private` to the name `com.webos.media.client.python`.

## Attack requirements

The attacker must run code on the TV as a local user without root privileges. The code must be able to start the platform Python interpreter, or it must run in a process that has the group `private`. No user action is necessary.

A caller with only the group `public` cannot use the method, because the hub refuses the call. This is the group of a third-party application.

## Impact

The attacker runs commands as uid 0. With root privileges, the attacker can read and change all files on the TV, replace services, and stop the TV.

## CVSS rationale

### CVSS v3.1

- `AV:L`: The attacker calls a method on the local luna bus from a process on the TV.
- `AC:L`: One request starts the command. The attack has no race and no secret value.
- `PR:L`: The attacker needs a local process without root privileges. The PoC makes the calls as uid 505 with no capabilities.
- `UI:N`: No user action is necessary.
- `S:C`: The input goes to a luna service, but the command runs in a root shell. That shell has access to resources outside the authority of the log service.
- `C:H`: The root command can read all files on the TV.
- `I:H`: The root command can change all writable files and services on the TV.
- `A:H`: The root command can stop services or the TV.

### CVSS v4.0

- `AV:L`: The attacker calls a method on the local luna bus from a process on the TV.
- `AC:L`: The attacker sends one request and defeats no protection.
- `AT:N`: The attack needs no special TV setting or state.
- `PR:L`: The attacker needs a local process without root privileges. The PoC makes the calls as uid 505 with no capabilities.
- `UI:N`: No user action is necessary.
- `VC:H`: The root command can read all files on the TV.
- `VI:H`: The root command can change all writable files and services on the TV.
- `VA:H`: The root command can stop services or the TV.
- `SC:N`: The PoC shows no access to data on other systems.
- `SI:N`: The PoC shows no change to other systems.
- `SA:N`: The PoC does not stop a service on other systems.

## Proof of concept

`poc/collectalllog.py` runs on the TV and makes three luna calls. The first call uses a name without a grant, and the hub must refuse it. The second call uses a `com.webos.app.webapphost-*` name and an empty request to show that this name gets access. The third call injects `id > <MARKER>` and reads the owner and content of the marker file.

### Requirements

- A local account on the target TV. Root privileges are not necessary.
- The platform interpreter `/usr/bin/python3.10`, or `/usr/bin/python3.8` on webOS TV 8.3. Use this path, because the hub finds the role from the path of the executable.
- webOS TV 6.5.3 contains only Python 2.7. The PoC is not confirmed with that interpreter.
- No other packages. The PoC uses the Python standard library and the luna library of the TV.

### Usage

1. Copy `poc/collectalllog.py` to a directory on the target TV that the local account can read.
2. Run `/usr/bin/python3.10 collectalllog.py` to inject through `targetDir`.
3. Run `/usr/bin/python3.10 collectalllog.py --field targetFile` to inject through `targetFile`.

If you start the PoC as root, each call runs in a child process that first changes to uid 505. To use a different account, add `--uid <UID> --gid <GID>`.

### Expected result

- Line `1 control` shows a reply with `Denied method call`.
- Line `2 reach` shows `{"returnValue":false,"errorText":""}`. This reply comes from the handler.
- Line `3 inject` shows a marker with `"owner_uid": 0` and the content `uid=0(root) gid=0(root)`.
- The last line starts with `PASS`, and the exit status is 0.

The reply to the third call is `can create tar file` with `"returnValue":false`. The injected command runs before this reply.

Exit status 1 means that the attack did not work. Exit status 2 means that the test gave no result.

The third call also shows the message "Start download." on the TV. It copies the system logs into a directory `/tmp/poc<hex>`. The marker file and the new directories in `/tmp` belong to root. Remove them as root after the test.

## Mitigation

Install firmware with webOS TV 10.3.2-33 or later if it is available for the model. That version refuses parameters with characters that are not in its allow-list.

In the other versions, the vendor can replace `system()` with a call that passes an argument list. The vendor can also use a fixed output directory and remove `collectAllLog` from the group `private`. The role of the Python interpreter can permit only the names that the platform uses.

No user workaround is known.

## References

- https://lgsecurity.lge.com/bulletins/tv#updateDetails
- https://cwe.mitre.org/data/definitions/78.html
- https://cwe.mitre.org/data/definitions/862.html
- https://cwe.mitre.org/data/definitions/732.html
