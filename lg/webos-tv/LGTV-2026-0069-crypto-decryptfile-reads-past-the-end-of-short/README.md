# `crypto/decryptFile` reads past the end of short keys and IVs

| Field | Value |
|---|---|
| Internal ID | LGTV-2026-0069 |
| CVE | Not assigned |
| Vendor ID | None |
| Vendor | LG Electronics |
| Product | webOS TV |
| Type | Smart TV |
| Platforms | m16p3 / W19H, o20 / W20O, o20n / W21O, k8hp / W22H, o22n / W23O, o22n3 / W24G+W25G, M23 / 43UH5Q-E |
| Models | OLED77B2AUA (tested), 43UH5Q-E (tested) |
| Affected versions | 4.10.2-31, 5.6.2-21, 6.5.3-47, 8.3.1-3607, 10.2.2-61, 10.3.1-3001, 11.2.0-3703, 03.36.13 |
| Fixed versions | None known |
| CWE | CWE-125 |
| CVSS v3.1 | 3.3 LOW `CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N` |
| CVSS v4.0 | 4.8 MEDIUM `CVSS:4.0/AV:L/AC:L/AT:N/PR:L/UI:N/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N` |
| Credit | setuidloot |
| Advisory | None |

## Summary

The luna method `crypto/decryptFile` of the service `com.webos.service.sm` does not check the length of the key and the IV from the caller. The cipher reads 32 bytes of key and 16 bytes of IV. If the caller sends shorter values, the service reads heap memory after them. A process without root access can calculate the IV bytes that came from this memory.

## Affected products

LG webOS TV, from webOS TV 4.10.2 to webOS TV 11.2.0, and LG webOS Signage 03.36.13. The platforms and versions are in the table. webOS TV 3.9.3 and 4.4.3 do not accept a key from the caller and are not affected.

The PoC result is confirmed on these products:

- model OLED77B2AUA, chassis k8hp, firmware 33.22.95 (webOS 10.2.2-61)
- model 43UH5Q-E, board M23, webOS Signage firmware 03.36.13

For the other builds, the key field and the cipher functions are confirmed in the firmware.

## Vulnerability details

`/usr/sbin/securitymanager` runs as root and provides the luna service `com.webos.service.sm`. The method `crypto/decryptFile` accepts the strings `encKey` and `IV` from the caller. It gives the 2 strings to `EVP_CipherInit_ex` with the cipher `EVP_aes_256_cbc`.

This cipher reads 32 bytes of key and 16 bytes of IV. The method does not compare these sizes with the length of the strings. With a key of 1 byte, the cipher reads 31 bytes after it. With an IV of 1 byte, the cipher reads 15 bytes after it.

The attacker can recover the IV bytes that the service used. In CBC mode, the first plaintext block is the XOR of the IV and the decrypted first block. The attacker makes the ciphertext and knows the key, so the attacker knows the decrypted first block. The service writes the output file with the mode 0644, and the attacker can read it. The XOR of the 2 blocks gives the 16 IV bytes.

The method is in the luna group `all`. The client permission files give this group to `com.webos.rm.client.*`. The role of the platform Python interpreter lets a process without root access register such a name.

## Attack requirements

The attacker must run code on the TV as a process without root access. The process must register a luna name that has the `all` group. The platform Python interpreter can do this. The attack needs no user action.

## Impact

The attacker reads a maximum of 15 bytes of heap memory of `securitymanager` in each call. The bytes are in the memory after the IV string. The attacker cannot select a different address.

The key bytes after a short key also come from this memory, but the method does not return them. The PoC does not show that the memory contains a secret. It does not show that the service stops.

## CVSS rationale

### CVSS v3.1

- `AV:L`: The attacker calls the method from a process on the TV.
- `AC:L`: One call with a short IV gives the bytes. The attack has no special condition.
- `PR:L`: The attacker must run a process on the TV. The process does not need root access.
- `UI:N`: The attack needs no user action.
- `S:U`: The memory belongs to the service that has the defect.
- `C:L`: The attacker reads a maximum of 15 bytes in each call and cannot select the address.
- `I:N`: The defect only reads memory.
- `A:N`: The PoC does not stop the service.

### CVSS v4.0

- `AV:L`: The attacker calls the method from a process on the TV.
- `AC:L`: The attacker defeats no protection.
- `AT:N`: The method is available at all times. The attack has no special condition.
- `PR:L`: The attacker must run a process on the TV. The process does not need root access.
- `UI:N`: The attack needs no user action.
- `VC:L`: The attacker reads a maximum of 15 bytes in each call and cannot select the address.
- `VI:N`: The defect only reads memory.
- `VA:N`: The PoC does not stop the service.
- `SC:N`: The attack does not read data from a system other than the TV.
- `SI:N`: The attack does not change data on a system other than the TV.
- `SA:N`: The attack does not stop a service on a system other than the TV.

## Proof of concept

`poc/short_key_iv.py` runs on the target TV as a process without root access. It encrypts its own text and sends it to `crypto/decryptFile` with short IVs and short keys. It then calculates the IV that the service used and shows the bytes that the PoC did not send.

### Requirements

- A command shell on the target TV. The shell does not need root access.
- `/usr/bin/python3.10` on the target TV. The firmware for webOS TV 10.x contains it.

The PoC uses only the standard library and the libraries of the TV.

The shell is only a method to start the PoC. An attacker uses a process that already runs on the TV and does not need a shell.

### Usage

1. Copy `poc/short_key_iv.py` to `/tmp` on the target TV.
2. Open a shell on the target TV as an account without root access.
3. Run `/usr/bin/python3.10 /tmp/short_key_iv.py`.

If you start the PoC as root, it sends each call from a process with the user ID 505.

### Expected result

- `0 control` shows `Denied method call`. The TV refuses a name that has no access group.
- `1 cipher` decrypts the file with a key of 32 bytes and an IV of 16 bytes.
- The `2 IV` lines show the 16 IV bytes that the service used for IVs of 1, 4 and 8 bytes. The output marks the bytes that the PoC did not send.
- `3 key` shows `True`. The service used a 32nd key byte after a key of 31 bytes.
- The last result line starts with `PASS`, and the exit status is 0.

Exit status 1 means that the test failed. Exit status 2 means that the result is not clear.

## Mitigation

No fixed version is known.

The vendor can refuse a call if the key is not 32 bytes or the IV is not 16 bytes.

Users can install only applications that they trust.

## References

- https://cwe.mitre.org/data/definitions/125.html
