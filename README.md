# Vulnerability proofs of concept

This repository holds vulnerability writeups and proof-of-concept (PoC) code.
Each vulnerability has its own directory, `<vendor>/<product>/<id>-<name>/`.

Each directory contains these files:

- `README.md`: the writeup.
- `cve-record.json`: a CVE JSON 5.1 record with the CVSS 4.0 metrics (and CVSS 3.1, if given).
- `poc/`: the PoC code.
- `SHA256SUMS`: the SHA-256 hash of each file in the directory.

## CVE and vendor numbers

We notified the vendor of each vulnerability in this repository.
We gave the vendor a reasonable period to release a patch before we published the writeup.

Some vulnerabilities have no CVE number or no vendor number.
These are examples of the reasons:

- The vendor did not agree with our assessment.
- The vendor stated that the vulnerability was already reported, but did not give a public reference.
- The vendor did not respond.
- We reported the vulnerability to a CVE Numbering Authority (CNA) or to the CNA of Last Resort (CNA-LR), but did not get a response.
  A possible cause is the large number of vulnerabilities that researchers find at this time.

## Caution and license

Use the PoC code at your own risk. It has no warranty.
A PoC can stop a device or change its data.
Use a PoC only on a device that you own or have permission to test.

You can use, copy, change and distribute all files in this repository for any purpose, with or without a fee.
No condition applies. This is the BSD Zero Clause License (0BSD):

```
Permission to use, copy, modify, and/or distribute this software for any
purpose with or without fee is hereby granted.

THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES WITH
REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF MERCHANTABILITY
AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR ANY SPECIAL, DIRECT,
INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES WHATSOEVER RESULTING FROM
LOSS OF USE, DATA OR PROFITS, WHETHER IN AN ACTION OF CONTRACT, NEGLIGENCE OR
OTHER TORTIOUS ACTION, ARISING OUT OF OR IN CONNECTION WITH THE USE OR
PERFORMANCE OF THIS SOFTWARE.
```

## Index

### Reported before us, our PoC

| CVSS 4.0 | Vulnerability | Affects |
|---|---|---|
| **9.1 Critical** | **`sdx` skips TLS certificate checks until an unauthenticated header sets the clock**<br>[LGTV-2026-0001](lg/webos-tv/LGTV-2026-0001-sdx-skips-tls-certificate-checks-until-an/) · LVE-2026-0374 · CVSS 3.1: 7.4 High | LG webOS TV 3.9.3 to 11.2.0<br>Model years 2017 to 2025 |
| **9.1 Critical** | **`sdx` gets its server table without TLS certificate checks**<br>[LGTV-2026-0009](lg/webos-tv/LGTV-2026-0009-sdx-gets-its-server-table-without-tls/) · CVSS 3.1: 7.4 High | LG webOS TV 3.9.3 to 11.2.0<br>Model years 2017 to 2025 |
| **8.5 High** | **`PmLogDaemon` runs `collectAllLog` parameters in a root shell command**<br>[LGTV-2026-0043](lg/webos-tv/LGTV-2026-0043-pmlogdaemon-runs-collectalllog-parameters-in-a/) · LVE-2026-0379 · CVSS 3.1: 8.8 High | LG webOS TV 6.5.3 to 10.3.1<br>Model years 2021 to 2024 |

### setuidloot / Michael McCord

| CVSS 4.0 | Vulnerability | Affects |
|---|---|---|
| **9.2 Critical** | **Voice model updater runs a server-supplied version string in a root shell**<br>[LGTV-2026-0002](lg/webos-tv/LGTV-2026-0002-voice-model-updater-runs-a-server-supplied/) · CVSS 3.1: 8.1 High | LG webOS TV 5.6.2 to 11.2.0<br>Model years 2020 to 2026 |
| **9.2 Critical** | **`aiservice` runs a server-supplied package name in a root shell**<br>[LGTV-2026-0003](lg/webos-tv/LGTV-2026-0003-aiservice-runs-a-server-supplied-package-name/) · CVSS 3.1: 8.1 High | LG webOS TV 4.10.2 to 11.2.0<br>Model years 2019 to 2025 |
| **4.8 Medium** | **SSAP `launchWebApp` loads and runs a page from any URL**<br>[LGTV-2026-0011](lg/webos-tv/LGTV-2026-0011-ssap-launchwebapp-loads-and-runs-a-page-from/) · CVSS 3.1: 4.6 Medium | LG webOS TV 3.9.3 to 11.2.0<br>Model years 2017 to 2025 |
| **4.8 Medium** | **`setDevMode` lets each installed application change Developer Mode**<br>[LGTV-2026-0012](lg/webos-tv/LGTV-2026-0012-setdevmode-lets-each-installed-application/) · CVSS 3.1: 4.4 Medium | LG webOS TV 3.9.3 to 11.2.0<br>Model years 2017 to 2025 |
| **4.8 Medium** | **securitymanager checks service codes against fixed unsalted SHA-256 hashes**<br>[LGTV-2026-0014](lg/webos-tv/LGTV-2026-0014-securitymanager-checks-service-codes-against/) · CVSS 3.1: 3.3 Low | LG webOS TV 5.6.2 to 11.2.0<br>Model years 2020 to 2025<br>Also webOS Signage |
| **6.3 Medium** | **`livepick-plus` fetches its configuration over cleartext HTTP without an integrity check**<br>[LGTV-2026-0020](lg/webos-tv/LGTV-2026-0020-livepick-plus-fetches-its-configuration-over/) · CVSS 3.1: 3.7 Low | LG webOS TV 5.6.2 to 11.2.0<br>Model years 2020, 2022 to 2026 |
| **6.8 Medium** | **`securitymanager` gives an RSA private key to an unprivileged local process**<br>[LGTV-2026-0031](lg/webos-tv/LGTV-2026-0031-securitymanager-gives-an-rsa-private-key-to-an/) · CVSS 3.1: 5.5 Medium | LG webOS TV 5.6.2 to 11.2.0<br>Model years 2020 to 2026 |
| **4.8 Medium** | **`billing/set` with type `toString` stops the shared JavaScript service process**<br>[LGTV-2026-0033](lg/webos-tv/LGTV-2026-0033-billing-set-with-type-tostring-stops-the-shared/) · CVSS 3.1: 3.3 Low | LG webOS TV 6.5.3 to 11.2.0<br>Model years 2021 to 2025 |
| **6.8 Medium** | **`securitymanager` gives a device identity token to callers in the `public` group**<br>[LGTV-2026-0038](lg/webos-tv/LGTV-2026-0038-securitymanager-gives-a-device-identity-token/) · CVSS 3.1: 5.5 Medium | LG webOS TV 3.9.3 to 11.2.0<br>Model years 2017 to 2025 |
| **4.8 Medium** | **securitymanager does not limit attempts on AccessUSB service codes**<br>[LGTV-2026-0041](lg/webos-tv/LGTV-2026-0041-securitymanager-does-not-limit-attempts-on/) · CVSS 3.1: 3.3 Low | LG webOS TV 5.6.2 to 11.2.0<br>Model years 2020 to 2025 |
| **8.5 High** | **miracast runs a shell command from /tmp/peerip.txt as root**<br>[LGTV-2026-0044](lg/webos-tv/LGTV-2026-0044-miracast-runs-a-shell-command-from-tmp-peerip/) · CVSS 3.1: 7.8 High | LG webOS TV 4.4.3 to 8.3.1<br>Model years 2018 to 2020, 2022 to 2023<br>Also webOS Signage |
| **5.9 Medium** | **Magic Remote starts its microphone on one unauthenticated Bluetooth write**<br>[LGTV-2026-0048](lg/webos-tv/LGTV-2026-0048-magic-remote-starts-its-microphone-on-one/) · CVSS 3.1: 5.6 Medium | LG webOS TV 10.2.2 to 10.3.1<br>Model year 2022 |
| **4.8 Medium** | **`deviceid/getIDs` returns the MAC address and LGUDID to any application**<br>[LGTV-2026-0058](lg/webos-tv/LGTV-2026-0058-deviceid-getids-returns-the-mac-address-and/) · CVSS 3.1: 3.3 Low | LG webOS TV 4.4.3 to 11.2.0<br>Model years 2018 to 2025 |
| **4.8 Medium** | **`doDigitalSign` sends the file paths of one caller to other callers**<br>[LGTV-2026-0060](lg/webos-tv/LGTV-2026-0060-dodigitalsign-sends-the-file-paths-of-one/) · CVSS 3.1: 3.3 Low | LG webOS TV 4.4.3 to 11.2.0<br>Model years 2018 to 2025<br>Also webOS Signage |
| **8.5 High** | **`crypto/decryptFile` writes a file as root to any path**<br>[LGTV-2026-0062](lg/webos-tv/LGTV-2026-0062-crypto-decryptfile-writes-a-file-as-root-to-any/) · CVSS 3.1: 8.8 High | LG webOS TV 4.10.2 to 11.2.0<br>Model years 2019 to 2026 |
| **6.8 Medium** | **`crypto/decryptFile` deletes the input file as root by default**<br>[LGTV-2026-0063](lg/webos-tv/LGTV-2026-0063-crypto-decryptfile-deletes-the-input-file-as/) · CVSS 3.1: 5.5 Medium | LG webOS TV 4.10.2 to 11.2.0<br>Model years 2019 to 2025<br>Also webOS Signage |
| **6.8 Medium** | **`signApp` signs any directory with the platform application key**<br>[LGTV-2026-0064](lg/webos-tv/LGTV-2026-0064-signapp-signs-any-directory-with-the-platform/) · CVSS 3.1: 5.5 Medium | LG webOS TV 4.4.3 to 11.2.0<br>Model years 2018 to 2025<br>Also webOS Signage |
| **6.8 Medium** | **`verifyAppSigning` ignores media files and file names in signed applications**<br>[LGTV-2026-0065](lg/webos-tv/LGTV-2026-0065-verifyappsigning-ignores-media-files-and-file/) · CVSS 3.1: 5.5 Medium | LG webOS TV 4.4.3 to 11.2.0<br>Model years 2018 to 2025<br>Also webOS Signage |
| **4.8 Medium** | **`crypto/decryptFile` reads past the end of short keys and IVs**<br>[LGTV-2026-0069](lg/webos-tv/LGTV-2026-0069-crypto-decryptfile-reads-past-the-end-of-short/) · CVSS 3.1: 3.3 Low | LG webOS TV 4.10.2 to 11.2.0<br>Model years 2019 to 2025<br>Also webOS Signage |
| **4.8 Medium** | **`crypto/checkSeStore` shows applications which secrets the TV holds**<br>[LGTV-2026-0070](lg/webos-tv/LGTV-2026-0070-crypto-checksestore-shows-applications-which/) · CVSS 3.1: 3.3 Low | LG webOS TV 4.4.3 to 11.2.0<br>Model years 2018 to 2025<br>Also webOS Signage |
| **6.2 Medium** | **`micomservice` writes unsigned firmware from any application to the Zerowatt microcontroller**<br>[LGTV-2026-0098](lg/webos-tv/LGTV-2026-0098-micomservice-writes-unsigned-firmware-from-any/) · CVSS 3.1: 8.4 High | LG webOS TV 8.3.0 to 11.2.0<br>Model years 2022 to 2026 |

### Matthew McCord (blacksheep@mccord.ai)

| CVSS 4.0 | Vulnerability | Affects |
|---|---|---|
| **7.2 High** | **ERF3M90H remote accepts a new pairing key from a spoofed host address**<br>[ERF3M90H-F1](hisense/erf3m90h/ERF3M90H-F1-erf3m90h-remote-accepts-a-new-pairing-key-from/) · CVSS 3.1: 8.1 High | Hisense ERF3M90H voice remote |
| **5.3 Medium** | **ERF3M90H remote broadcasts the address of its paired host**<br>[ERF3M90H-F2](hisense/erf3m90h/ERF3M90H-F2-erf3m90h-remote-broadcasts-the-address-of-its/) · CVSS 3.1: 4.3 Medium | Hisense ERF3M90H voice remote |
| **8.7 High** | **ERF3M90H remote accepts a firmware image without a signature check**<br>[ERF3M90H-F3](hisense/erf3m90h/ERF3M90H-F3-erf3m90h-remote-accepts-a-firmware-image/) · CVSS 3.1: 8.8 High | Hisense ERF3M90H voice remote |
| **7.1 High** | **ERF3M90H remote erases its pairing records after an unauthenticated one-byte write**<br>[ERF3M90H-F4](hisense/erf3m90h/ERF3M90H-F4-erf3m90h-remote-erases-its-pairing-records/) · CVSS 3.1: 6.5 Medium | Hisense ERF3M90H voice remote |
| **7.1 High** | **ERF3M90H remote stops when a write overflows a 24-byte stack buffer**<br>[ERF3M90H-F5](hisense/erf3m90h/ERF3M90H-F5-erf3m90h-remote-stops-when-a-write-overflows-a/) · CVSS 3.1: 6.5 Medium | Hisense ERF3M90H voice remote |
| **5.3 Medium** | **ERF3M90H remote returns memory outside its attribute table for handle 0**<br>[ERF3M90H-F6](hisense/erf3m90h/ERF3M90H-F6-erf3m90h-remote-returns-memory-outside-its/) · CVSS 3.1: 4.3 Medium | Hisense ERF3M90H voice remote |
| **7.1 High** | **ERF3M90H remote starts its microphone without an authenticated key**<br>[ERF3M90H-F7](hisense/erf3m90h/ERF3M90H-F7-erf3m90h-remote-starts-its-microphone-without/) · CVSS 3.1: 6.5 Medium | Hisense ERF3M90H voice remote |
