# `setDevMode` lets each installed application change Developer Mode

| Field | Value |
|---|---|
| Internal ID | LGTV-2026-0012 |
| CVE | Not assigned |
| Vendor ID | None |
| Vendor | LG Electronics |
| Product | webOS TV |
| Type | Smart TV |
| Platforms | m16p / W17H, o18 / W18O, m16p3 / W19H, o20 / W20O, o20n / W21O, k8hp / W22H, o22n / W23O, o22n3 / W24G+W25G |
| Models | OLED77B2AUA (tested) |
| Affected versions | 3.9.3-6270915, 4.4.3-22, 4.10.2-31, 5.6.2-21, 6.5.3-47, 8.3.1-3607, 10.2.2-61, 10.3.1-3001, 11.2.0-3703 |
| Fixed versions | None known |
| CWE | CWE-862 |
| CVSS v3.1 | 4.4 MEDIUM `CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:N/I:L/A:L` |
| CVSS v4.0 | 4.8 MEDIUM `CVSS:4.0/AV:L/AC:L/AT:N/PR:L/UI:N/VC:N/VI:L/VA:L/SC:N/SI:N/SA:N` |
| Credit | setuidloot |
| Advisory | None |

## Summary

The luna service `com.palm.service.devmode` turns the Developer Mode of the TV on and off. The file `compat.api.json` gives its methods to the access group `public`, which each installed application has. The method `setDevMode` does not check the caller. An application changes Developer Mode without the user, and each change restarts the TV.

## Affected products

LG webOS TV, from webOS TV 3.9.3 to webOS TV 11.2.0. The platforms and versions are in the table.

The PoC result is confirmed on model OLED77B2AUA, chassis k8hp, firmware 33.22.95 (webOS 10.2.2-61). For the other builds, the access group and the service code are confirmed in the firmware.

## Vulnerability details

The file `/usr/share/luna-service2/api-permissions.d/compat.api.json` lists methods for the `public` group. The list contains these methods of `com.palm.service.devmode`:

- `getDevMode`
- `getPassphrase`
- `info`
- `quit`
- `setDevMode`

The luna hub adds the lists from all permission files together. The entries in `compat.api.json` open the methods to `public`, and the file of the service itself cannot remove them.

`setDevMode` is in `devmode_service.js`. The only test of the caller compares its name with `com.palm.service.devmode.test`. This test stops the restart for a test program. It does not refuse other callers.

The method does these steps:

1. With `{"enabled": true}`, it writes the file `devmode_enabled`. With `{"enabled": false}`, it deletes `devmode_enabled` and the files `dc0` to `dc9`.
2. If the state changes, it runs `reboot`.

`getPassphrase` returns the first 6 characters of the device identifier `nduid` in uppercase letters. This value is the passphrase of Developer Mode.

## Attack requirements

The attacker must run an application on the TV. The application needs only the `public` group, which the TV gives to applications from the LG store and to applications that a developer installs. The application needs no action from the user after it starts.

## Impact

The application turns Developer Mode on or off, and the new state stays after the restart. The TV restarts one time for each change. When Developer Mode goes off, the TV removes the applications that a developer installed.

The application also reads the passphrase of Developer Mode. This value gives no access to the TV or to user data without the Developer Mode application of LG.

## CVSS rationale

### CVSS v3.1

- `AV:L`: The attacker calls the method from an application on the TV.
- `AC:L`: One call changes the state. The attack has no special condition.
- `PR:L`: The attacker must run an application that has the `public` group.
- `UI:N`: The method does not ask the user.
- `S:U`: The impact is on the settings and the operation of the same TV.
- `C:N`: The passphrase is a part of the device identifier. It gives no access without the Developer Mode application of LG.
- `I:L`: The attacker changes one setting, the Developer Mode state.
- `A:L`: Each change restarts the TV one time. The TV then operates again.

### CVSS v4.0

- `AV:L`: The attacker calls the method from an application on the TV.
- `AC:L`: The attacker defeats no protection.
- `AT:N`: The method is available at all times. The attack has no special condition.
- `PR:L`: The attacker must run an application that has the `public` group.
- `UI:N`: The method does not ask the user.
- `VC:N`: The passphrase is a part of the device identifier. It gives no access without the Developer Mode application of LG.
- `VI:L`: The attacker changes one setting, the Developer Mode state.
- `VA:L`: Each change restarts the TV one time. The TV then operates again.
- `SC:N`: The attack does not read data from a system other than the TV.
- `SI:N`: The attack does not change data on a system other than the TV.
- `SA:N`: The attack does not stop a service on a system other than the TV.

## Proof of concept

The directory `poc/app` contains the application of the attacker. It is a web application with the `public` group only. The script `poc/run_public_probe.py` starts the application, receives its results and shows the verdict.

The application calls `getPassphrase` and sends only the length of the passphrase. It calls `setDevMode` only if you select that option.

### Requirements

- An operator host with Python 3.8 or later. The PoC uses only the standard library.
- The webOS TV command line tools, from the npm package `@webos-tools/cli`.
- A target TV with the Developer Mode application of LG installed and Developer Mode on. The PoC needs it only to install its application.
- A network connection from the target TV to TCP port 8012 on the operator host.

### Usage

1. Run `python3 poc/run_public_probe.py --self-test` to check the PoC offline.
2. Run `ares-setup-device` to add the target TV with the name `tv`.
3. Run `ares-novacom --device tv --getkey` and type the characters that the Developer Mode application shows.
4. Run `python3 poc/make_ipk.py --out out` to make the package.
5. Run `ares-install --device tv out/com.example.publicprobe_1.0.0_all.ipk`.
6. Run `python3 poc/run_public_probe.py --device tv --serve-ip <OPERATOR_IP>`.
7. To turn Developer Mode off, run step 6 again with `--set-devmode off`.

Step 7 restarts the target TV and removes the application. The Developer Mode application of LG turns Developer Mode on again. If you skip step 7, run `ares-install --device tv --remove com.example.publicprobe`.

### Expected result

- The call to a service that does not exist shows `returnValue=False`.
- The call to a `public` method shows `returnValue=True`.
- The call to a method outside `public` shows `Denied method call`.
- `getPassphrase` shows `returnValue=True present=True length=6`.
- The last line starts with `[PASS]`, and the exit status is 0.
- With `--set-devmode off`, `setDevMode` shows `returnValue=True`. The TV restarts one time, and Developer Mode is off.

Exit status 1 means that the test failed. Exit status 2 means that the application did not start.

### Verification only

This step is for verification only. The attack does not need it.

With root access to the TV, add `--verify "ssh root@<TV_IP>"` to step 6. The script then shows the access groups of the application. The list contains only `public`.

## Mitigation

No fixed version is known.

The vendor can remove the `com.palm.service.devmode` methods from `compat.api.json`. The vendor can also accept `setDevMode` only from the Developer Mode application and ask the user to confirm each change.

Users can install only applications that they trust.

## References

- https://cwe.mitre.org/data/definitions/862.html
