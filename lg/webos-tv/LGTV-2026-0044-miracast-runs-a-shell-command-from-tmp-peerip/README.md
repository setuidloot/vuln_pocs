# miracast runs a shell command from /tmp/peerip.txt as root

| Field | Value |
|---|---|
| Internal ID | LGTV-2026-0044 |
| CVE | Not assigned |
| Vendor ID | None |
| Vendor | LG Electronics |
| Product | webOS TV |
| Type | Smart TV |
| Platforms | o18 / W18O, m16p3 / W19H, o20 / W20O, W22O, o22n / W23O, M23 / 43UH5Q-E |
| Models | 43UH5Q-E (tested) |
| Affected versions | 4.4.3-22, 4.10.2-31, 5.6.2-21, 8.3.0-29, 8.3.1-3607, 03.36.13 |
| Fixed versions | None known |
| CWE | CWE-78, CWE-377, CWE-749, CWE-306 |
| CVSS v3.1 | 7.8 HIGH `CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H` |
| CVSS v4.0 | 8.5 HIGH `CVSS:4.0/AV:L/AC:L/AT:N/PR:L/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N` |
| Credit | setuidloot |
| Advisory | None |

## Summary

The `miracast` service of LG webOS TV runs as root and contains a test server. A local process without root access opens the test server with the luna method `com.webos.service.miracast/debug`. The `start` command of the test server reads an address from `/tmp/peerip.txt` and puts it in a shell command. The process writes shell syntax in this file, and the service runs it as root.

## Affected products

LG webOS TV 4.4.3, 4.10.2, 5.6.2, 8.3.0 and 8.3.1, and webOS Signage firmware 03.36.13. The platforms and versions are in the table.

The PoC result is confirmed on the webOS Signage model 43UH5Q-E, firmware 03.36.13. For the webOS TV builds, the defect and the access rules are confirmed in the firmware.

webOS TV 6.5.3, 7.6.0, 10.3.x and 11.2.0 are not affected. On these versions, the method opens the test server, but the `start` command checks the address and runs no shell command.

## Vulnerability details

`/usr/sbin/miracast` is the Wi-Fi Display service. It starts when the TV starts, and it runs as root.

The luna method `com.webos.service.miracast/debug` has a parameter `debugNum`. The method checks only that the value is from 1 to 12. The value 8 starts a thread that listens on TCP port 2000 on all network interfaces. The value 9 closes the port. The method does not require developer mode.

The thread is a Wi-Fi Alliance Sigma test server. It accepts a connection without authentication and reads a command. It knows the commands `start`, `play`, `pause`, `teardown` and `shutdown`.

The `start` command opens the file `/tmp/peerip.txt`. All local users can create files in `/tmp`. The command reads an address from the file with the format `%s` into a field of 16 bytes. It does not check that the text is an IP address. It puts the text between single quotation marks in a `luna-send` command, and it gives the command to `system()`.

An address that contains a single quotation mark ends the quoted text. The shell runs the text after it as a command. For example, the address `x';>/tmp/M123;#` makes the shell create the file `/tmp/M123` as root.

The `debug` method is in the access groups `system.remote`, `miracast.function`, `private` and `all`. It is not in the group `public`. The luna hub gives access groups by the name that a client registers. It finds the names that a client can register from the path of its program.

- On webOS TV 8.3.x and webOS Signage 03.36.13, a script that the platform Python 3 interpreter runs can register all names. The file `com.webos.app.miracast.app.json` gives the group `private` to the names `com.webos.app.miracast-*`.
- On webOS TV 4.4.3, 4.10.2 and 5.6.2, a script that `/usr/bin/python2.7` runs can register the names `com.webos.media.client.*`. The file `com.webos.service.btaudiosnk.perm.json` gives the group `private` to these names.

## Attack requirements

The attacker must run code on the TV as a process without root access. The process starts a script with the platform Python interpreter. The firmware contains the interpreter.

The attacker needs no key of the TV, no token and no user action. The Wi-Fi Display function does not have to be on.

The method is on the local luna bus, and the file is in the local file system. An attacker on the network cannot open the test server or write the file.

## Impact

The attacker runs shell commands as root. The attacker can read and change all data on the TV, and can stop the TV.

While the test server is open, it listens on all network interfaces and accepts its commands without authentication.

## CVSS rationale

### CVSS v3.1

- `AV:L`: The attacker calls a method on the local luna bus and writes a local file.
- `AC:L`: The attack is a fixed sequence of 3 steps and has no race condition.
- `PR:L`: The attacker runs code as a local user without root access.
- `UI:N`: The attack needs no action from a user.
- `S:U`: The commands run in the `miracast` service, which is the vulnerable component.
- `C:H`: A root command can read all data on the TV.
- `I:H`: A root command can change all data on the TV.
- `A:H`: A root command can stop the services of the TV.

### CVSS v4.0

- `AV:L`: The attacker calls a method on the local luna bus and writes a local file.
- `AC:L`: The attacker defeats no protection. The address field has no check.
- `AT:N`: The attack works in the default configuration of the affected versions.
- `PR:L`: The attacker runs code as a local user without root access.
- `UI:N`: The attack needs no action from a user.
- `VC:H`: A root command can read all data on the TV.
- `VI:H`: A root command can change all data on the TV.
- `VA:H`: A root command can stop the services of the TV.
- `SC:N`: The attack does not read data from a different system.
- `SI:N`: The attack does not change data on a different system.
- `SA:N`: The attack does not stop a different system.

## Proof of concept

`poc/local_chain.py` runs on the target TV as a process without root access. It opens the test server, writes `/tmp/peerip.txt` and sends `start` to `127.0.0.1:2000`. The root command creates an empty marker file. The script then closes the test server and removes `/tmp/peerip.txt`.

### Requirements

- A command shell on the target TV. The shell does not need root access.
- The platform Python interpreter on the target TV. The firmware contains it.

The PoC uses only the standard library and the libraries of the TV.

The shell is only a method to start the PoC. An attacker uses a process that already runs on the TV and does not need a shell.

### Usage

1. Copy `poc/local_chain.py` to `/tmp` on the target TV.
2. Open a shell on the target TV as an account without root access.
3. Find the interpreter for the firmware in this table.

| Firmware | Interpreter |
|---|---|
| webOS Signage 03.36.13 | `/usr/bin/python3.10` |
| webOS TV 8.3.x | `/usr/bin/python3.8` |
| webOS TV 4.4.3, 4.10.2 and 5.6.2 | `/usr/bin/python2.7` |

4. Run the PoC with the full path of the interpreter, for example `/usr/bin/python3.10 /tmp/local_chain.py`.
5. To select the marker file, run the command again with `--marker <PATH>`.

The address field holds 15 characters, so `<PATH>` has a maximum of 9 characters. The default is `/tmp/M` and 3 random characters.

### Expected result

- Line `[1]` shows `Denied method call`. The TV refuses a name that has no access group, and port 2000 stays closed.
- Line `[3]` shows `"returnValue": true` and `port 2000 listening on 0.0.0.0: True`.
- Line `[5]` shows the marker file with `uid=0`.
- Line `[6]` shows that port 2000 is closed and that `/tmp/peerip.txt` is removed.
- The output shows `[PASS]`, and the exit status is 0.

Exit status 1 means that the test failed. Exit status 2 means that a requirement is missing.

The marker file belongs to root, so the account that ran the PoC cannot remove it.

### Verification only

This step is for verification only. The attack does not need it.

A root shell can start the PoC as the user ID 505 with no groups and no capabilities:

```
setpriv --reuid=505 --regid=505 --clear-groups --bounding-set=-all --no-new-privs /usr/bin/python3.10 /tmp/local_chain.py
```

Root can then read the owner of the marker file with `ls -ln <PATH>` and remove the file.

## Mitigation

No fixed version is known for the affected versions.

The vendor can remove the test server from the production firmware. The vendor can also correct the `start` command:

- Read the address with a width limit and check it with `inet_pton`.
- Call the luna API directly and do not use `system()`.
- Keep the configuration file in a directory that only root can write.
- Remove the `debug` method from the groups `private` and `system.remote`, or require developer mode.

Users can install only applications that they trust.

## References

- https://cwe.mitre.org/data/definitions/78.html
- https://cwe.mitre.org/data/definitions/377.html
- https://cwe.mitre.org/data/definitions/749.html
- https://cwe.mitre.org/data/definitions/306.html
