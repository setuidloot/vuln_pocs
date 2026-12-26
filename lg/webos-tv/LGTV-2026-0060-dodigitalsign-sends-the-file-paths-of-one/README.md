# `doDigitalSign` sends the file paths of one caller to other callers

| Field | Value |
|---|---|
| Internal ID | LGTV-2026-0060 |
| CVE | Not assigned |
| Vendor ID | None |
| Vendor | LG Electronics |
| Product | webOS TV |
| Type | Smart TV |
| Platforms | o18 / W18O, m16p3 / W19H, o20 / W20O, o20n / W21O, k8hp / W22H, o22n / W23O, o22n3 / W24G+W25G, M23 / 43UH5Q-E |
| Models | OLED77B2AUA (tested), 43UH5Q-E (tested) |
| Affected versions | 4.4.3-22, 4.10.2-31, 5.6.2-21, 6.5.3-47, 8.3.1-3607, 10.2.2-61, 10.3.1-3001, 11.2.0-3703, 03.36.13 |
| Fixed versions | None known |
| CWE | CWE-200 |
| CVSS v3.1 | 3.3 LOW `CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N` |
| CVSS v4.0 | 4.8 MEDIUM `CVSS:4.0/AV:L/AC:L/AT:N/PR:L/UI:N/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N` |
| Credit | setuidloot |
| Advisory | None |

## Summary

The luna method `crypto/doDigitalSign` of the service `com.webos.service.sm` sends progress messages while it signs a file. The service sends these messages to each subscriber that has the same application ID. Clients of the public luna bus have an empty application ID, so they all share one list. A client can read the file path and the progress of an operation that a different client started.

## Affected products

LG webOS TV, from webOS TV 4.4.3 to webOS TV 11.2.0, and LG webOS Signage 03.36.13. The platforms and versions are in the table.

The PoC result is confirmed on these products:

- model OLED77B2AUA, chassis k8hp, firmware 33.22.95 (webOS 10.2.2-61)
- model 43UH5Q-E, board M23, webOS Signage firmware 03.36.13

For the other builds, the function and the `public` access group are confirmed in the firmware.

## Vulnerability details

`/usr/sbin/securitymanager` provides the luna service `com.webos.service.sm`. The method `crypto/doDigitalSign` is in the `public` luna group. A caller sends `sourcePath`, the path of the file to sign. With `"subscribe": true`, the caller also receives progress messages.

The function `_SM_CRYPTOHNDL_DS_ReplySubscribedMsg` sends each message with `LSSubscriptionReply`. The key of the subscriber list is the application ID of the caller. The bus does not let a client without privileges set an application ID. The ID of each such client is empty, and all of these clients are in the same list.

Each message contains these fields:

- `sourcePath`
- `mode` and `verify`
- `status` and `progress`
- `totalSize` and `readSize`

The last message also contains `sigType` and `sigSize`. The messages do not contain the signature or the path of the key.

## Attack requirements

The attacker must run code on the TV as a process without root access that can use the public luna bus. The attacker keeps a subscription open. A different client that has an empty application ID must sign a file during this time.

A client that has its own application ID is in a different list. The attacker does not receive its messages. The attack needs no user action.

## Impact

The attacker reads the path, the size and the signature type of a file that a different client signs. The attacker also sees when the operation starts and stops.

The attacker does not read the content of the file, the key or the signature. The attacker cannot change the operation or stop the service.

## CVSS rationale

### CVSS v3.1

- `AV:L`: The attacker calls the method from a process on the TV.
- `AC:L`: The attacker keeps a subscription open and receives the messages. The attacker does not have to win a race.
- `PR:L`: The attacker must run a process on the TV. The process does not need root access.
- `UI:N`: The attack needs no user action.
- `S:U`: The service that has the defect also owns the messages.
- `C:L`: The attacker reads file paths and progress data. The messages contain no file content and no key.
- `I:N`: The attack does not change data.
- `A:N`: The attack does not stop the service.

### CVSS v4.0

- `AV:L`: The attacker calls the method from a process on the TV.
- `AC:L`: The attacker defeats no protection.
- `AT:N`: The shared list is the default condition. The attacker can keep the subscription open for any time.
- `PR:L`: The attacker must run a process on the TV. The process does not need root access.
- `UI:N`: The attack needs no user action.
- `VC:L`: The attacker reads file paths and progress data. The messages contain no file content and no key.
- `VI:N`: The attack does not change data.
- `VA:N`: The attack does not stop the service.
- `SC:N`: The attack does not read data from a system other than the TV.
- `SI:N`: The attack does not change data on a system other than the TV.
- `SA:N`: The attack does not stop a service on a system other than the TV.

## Proof of concept

`poc/dodigitalsign_crosstalk.py` runs on the target TV as a process without root access. It starts 3 clients with different luna names. Clients `A` and `B` subscribe, and each client signs its own file. The PoC then counts the file paths in the messages that `A` and `B` receive.

### Requirements

- A command shell on the target TV. The shell does not need root access.
- `python3` on the target TV. The firmware for webOS TV 10.x contains `/usr/bin/python3.10`.
- `/usr/bin/luna-send-pub` on the target TV. The firmware contains it.

The PoC uses only the standard library and the libraries of the TV.

The shell is only a method to start the PoC. An attacker uses a process that already runs on the TV and does not need a shell.

### Usage

1. Copy `poc/dodigitalsign_crosstalk.py` to `/tmp` on the target TV.
2. Open a shell on the target TV as an account without root access.
3. Run `/usr/bin/python3.10 /tmp/dodigitalsign_crosstalk.py --gap 0.02`.
4. If the last line starts with `FAIL`, run the command again with `--size 1073741824 --gap 0.3 --window 20`.

The operations of the 3 clients must overlap. The options in step 4 make each operation longer.

If you start the PoC as root, the clients run with the user ID 505.

### Expected result

- `step 0` shows that the bus refuses a client that sets an application ID.
- The table of `sourcePath` counts shows that `A` or `B` received the path of a different client.
- The last line starts with `PASS`, and the exit status is 0.

Exit status 1 means that the test failed. Exit status 2 means that the result is not clear.

### Verification only

This step is for verification only. The attack does not need it.

To show the cause, start the PoC as root with `--verify`. The PoC runs the 3 clients again with `/usr/bin/luna-send`, which only root can start. Each client then has a different application ID. The output shows 0 messages about files of other clients.

## Mitigation

No fixed version is known.

The vendor can send the progress messages only to the client that started the operation. The vendor can also remove `sourcePath` from the messages.

Users can install only applications that they trust.

## References

- https://cwe.mitre.org/data/definitions/200.html
