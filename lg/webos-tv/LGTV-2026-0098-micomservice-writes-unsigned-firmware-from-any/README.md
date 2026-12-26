# `micomservice` writes unsigned firmware from any application to the Zerowatt microcontroller

| Field | Value |
|---|---|
| Internal ID | LGTV-2026-0098 |
| CVE | Not assigned |
| Vendor ID | None |
| Vendor | LG Electronics |
| Product | webOS TV |
| Type | Smart TV |
| Platforms | W22O, o22n / W23O, k8hp / W22H, W24H, W23M, W25P, o22n3 / W24G+W25G, W26O |
| Models | 27LX6T (StanbyME 2) |
| Affected versions | 8.3.0-29, 8.3.1-3607, 10.3.1-3001, 10.3.1-3006, 10.3.2-33, 10.3.2-34, 11.2.0-3512, 11.2.0-3519, 11.2.0-3703, 11.2.0-3711, 11.2.0-5608 |
| Fixed versions | None known |
| CWE | CWE-494, CWE-749 |
| CVSS v3.1 | 8.4 HIGH `CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:C/C:N/I:H/A:H` |
| CVSS v4.0 | 6.2 MEDIUM `CVSS:4.0/AV:L/AC:L/AT:N/PR:L/UI:N/VC:N/VI:N/VA:N/SC:N/SI:H/SA:H` |
| Credit | setuidloot |
| Advisory | None |

## Summary

The webOS TV service `/usr/sbin/micomservice` lets an installed application write new firmware to the Zerowatt microcontroller, which controls standby. The application gives the path of a firmware file. The service examines only a checksum that the application can calculate, and does not use a signature. On StanbyME models, the application can replace the firmware of the microcontroller with its own data.

## Affected products

LG webOS TV, from webOS TV 8.3.0 to webOS TV 11.2.0. The platforms and versions are in the table.

The service uses the firmware file only if the model has the Zerowatt function:

| webOS TV version | Condition for the Zerowatt function |
|---|---|
| 8.3.0, 8.3.1 | `/proc/cmdline` contains `LX6R` |
| 10.3.1, 10.3.2 | `/proc/cmdline` contains `LX6T` (StanbyME 2, 27LX6T) |
| 11.2.0 | The device profile sets `battery.savingMethod` to `extMicom` (StanbyME 2024 `k24t` and StanbyME 2026 `k26t`) |

On other models, the method returns `"updated": false` and does not open the file.

The firmware write is confirmed under emulation with the `micomservice` binary of each listed version. For version 11.2.0-3703, the binary is the same as in version 11.2.0-3711. The write is not confirmed on a StanbyME TV. Access to the method is confirmed on model OLED77B2AUA, which does not have the Zerowatt function.

## Vulnerability details

`micomservice` has the luna method `updateZerowattMicomFirmware`. This is an example of a request:

```
{"chipname": "zerowatt-micom", "filepath": "/tmp/usb/zerowatt.bin", "forceupdate": true}
```

### Access control

The file `com.webos.service.micomservice.api.json` puts the method in the `public` group. An installed application can have this group. On webOS TV 11.2.0, the method is also in the `default.permission` group. The TV gives this group to all callers, so an application does not have to request it.

### No signature check

1. The method gives `filepath` to `mw_update_ZerowattMicom` without a change.
2. This function opens the file. It reads a version from the first 4 bytes.
3. If the version is higher than the installed version, the update continues. If `forceupdate` is `true`, a lower version also continues.
4. `_update_ZerowattMicom` divides the remaining data into Intel HEX records.
5. `_update_64kmicom_ConvertHexToBin` compares each record with its checksum of 1 byte. The checksum is part of the record.
6. `_update_ZerowattMicom_Interface` erases and writes the boot area at address `0x1000` and the ROM1 area at address `0x8800` of the microcontroller.
7. The service sends the commands to verify, copy and swap the firmware, and to reset the microcontroller.

The caller supplies the file, the version and the checksums. The service does not calculate a digest of the file, and it does not use a key.

The `public` group also contains other methods that write firmware, such as `updateDisplayMicomFirmware` and `updateBifFirmware`. The PoC does not use these methods.

## Attack requirements

The attacker must have an installed application on a TV that has the Zerowatt function. On versions before 11.2.0, the application must have the `public` group. The application must put the firmware file in a location on the TV that `micomservice` can read.

The attacker needs no root access and no key. The attack needs no user action after the application starts.

## Impact

The attacker controls the data that `micomservice` writes to the boot and ROM1 areas of the microcontroller. The vendor firmware is no longer in these areas, so the standby functions that use it can stop. The new data stays in the memory of the microcontroller. A factory reset of the TV does not erase it.

The emulation shows the data that `micomservice` sends to the microcontroller. It does not show how a microcontroller operates with this data. The attack does not read data from the TV or change the webOS system.

## CVSS rationale

### CVSS v3.1

- `AV:L`: The attacker calls the method from an application on the TV.
- `AC:L`: One request starts the write. The caller can calculate each checksum.
- `PR:L`: The attacker must have an installed application. The application needs only the `public` group.
- `UI:N`: The attack needs no user action after the application starts.
- `S:C`: The defect is in `micomservice` on the main processor. The impact is on a different component, the Zerowatt microcontroller.
- `C:N`: The attack does not read data.
- `I:H`: The attacker replaces the firmware in the boot and ROM1 areas of the microcontroller.
- `A:H`: The microcontroller loses the vendor firmware that it needs to operate.

### CVSS v4.0

- `AV:L`: The attacker calls the method from an application on the TV.
- `AC:L`: The attacker defeats no protection. The caller can calculate each checksum.
- `AT:N`: On an affected model, the method is available at all times.
- `PR:L`: The attacker must have an installed application. The application needs only the `public` group.
- `UI:N`: The attack needs no user action after the application starts.
- `VC:N`: The attack does not read data from the webOS system.
- `VI:N`: The attack does not change the webOS system.
- `VA:N`: The attack does not stop the webOS system.
- `SC:N`: The attack does not read data from the microcontroller.
- `SI:H`: The attacker replaces the firmware in the boot and ROM1 areas of the microcontroller.
- `SA:H`: The microcontroller loses the vendor firmware that it needs to operate.

## Proof of concept

`poc/run_emulated.py` runs the `micomservice` binary from a firmware image under emulation. It calls `updateZerowattMicomFirmware` with an unsigned file and records each frame that the service sends to the microcontroller. The PoC does not connect to a TV.

`poc/libhal_ucom.so.b64` replaces the driver library for the microcontroller. It accepts and records each frame. The PoC sets the condition for the Zerowatt function, because the emulator is not a StanbyME model. It also clears the `DF_1_PIE` flag in a copy of `micomservice`, so that the emulator can load the file. It changes no instruction.

### Requirements

- A host with Python 3.8 or later. The PoC uses only the standard library.
- Docker that can run `linux/arm/v7` containers with the `--privileged` option.
- The `busybox` image for `linux/arm/v7`. Docker downloads it if it is not on the host.
- The extracted `rootfs.pak` and `bsppart.pak` file systems from the firmware of one affected version. This repository does not contain vendor firmware.

### Usage

1. Extract `rootfs.pak` to `<ROOTFS_DIR>` and `bsppart.pak` to `<BSPPART_DIR>`.
2. Run `docker pull --platform linux/arm/v7 busybox`.
3. Run `python3 poc/run_emulated.py --rootfs <ROOTFS_DIR> --bsppart <BSPPART_DIR>`.
4. Read the summary at the end of the output.

To run one test only, add `--scenario flash`. To keep the recorded frames, add `--logs <LOG_DIR>`.

You can build the driver library from `poc/ucom_standin.c`. The PoC accepts only a library with the SHA-256 value in `STUB_SHA256`, so change that value for your file. This is the build command:

```
clang -target armv7a-linux-gnueabi -marm -mfloat-abi=soft -O1 -fPIC \
  -ffreestanding -fno-stack-protector -nostdlib -fuse-ld=lld -shared \
  -Wl,-soname,libhal_ucom.so -Wl,--hash-style=both -o libhal_ucom.so \
  poc/ucom_standin.c <ROOTFS_DIR>/lib/libc.so.6
```

### Expected result

The output shows `PASS` for each test:

| Test | Condition | Result |
|---|---|---|
| `no-model-flag` | No Zerowatt function | The service does not open the file. It sends no frame. |
| `flash` | Higher version | The service writes the file. The reply contains `"updated": true`. |
| `bad-checksum` | One incorrect checksum | The log shows `CRC Fail`. The service sends no frame. |
| `older-refused` | Lower version, `forceupdate` is `false` | The service sends no frame. |
| `older-forced` | Lower version, `forceupdate` is `true` | The service writes the file. The reply contains `"updated": true`. |

For `flash` and `older-forced`, the output also shows 2 frames that contain the text of the PoC file. One frame has the text `0098-BOOT-MARKER` and address `0x1000`. The other frame has the text `0098-ROM1-MARKER` and address `0x8800`. The output shows the text as hexadecimal bytes.

## Mitigation

No fixed version is known.

The vendor can add a signature to the firmware file. `micomservice` must verify the signature before it erases the microcontroller. The vendor must also remove the methods that write firmware from the `public` and `default.permission` groups. The service must read the file from a fixed path that applications cannot change.

Users can install only applications that they trust.

## References

- https://cwe.mitre.org/data/definitions/494.html
- https://cwe.mitre.org/data/definitions/749.html
