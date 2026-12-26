# Vulnerability proofs of concept

This repository holds vulnerability writeups and proof-of-concept (PoC) code.
Each vulnerability has its own directory, `<vendor>/<product>/<id>-<name>/`.

Each directory contains these files:

- `README.md`: the writeup.
- `cve-record.json`: a CVE JSON 5.1 record with the CVSS 4.0 metrics (and CVSS 3.1, if given).
- `poc/`: the PoC code.
- `SHA256SUMS`: the SHA-256 hash of each file in the directory.

## Verify a directory

Go to the directory and check each file against `SHA256SUMS`:

```sh
shasum -a 256 -c SHA256SUMS
```

On Linux, use `sha256sum -c SHA256SUMS`.
The last column of the index is the SHA-256 hash of each `SHA256SUMS` file.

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

## Index

26 vulnerabilities, in one table for each credit.

### Reported before us, our PoC

| Vendor | Product | Type | ID | CVE | Vendor ID | Platforms / models | CVSS | Title | SHA256SUMS hash |
|---|---|---|---|---|---|---|---|---|---|
| LG Electronics | webOS TV | Smart TV | [LGTV-2026-0001](lg/webos-tv/LGTV-2026-0001-sdx-skips-tls-certificate-checks-until-an/) | Not assigned | LVE-2026-0374 | m16p / W17H, o18 / W18O, m16p3 / W19H, o20 / W20O, o20n / W21O, k8hp / W22H, o22n / W23O, o22n3 / W24G+W25G; OLED65C4PUA, OLED65C5PUA, OLED77B2AUA | 7.4 High (v3.1)<br>9.1 Critical (v4.0) | `sdx` skips TLS certificate checks until an unauthenticated header sets the clock | `a1a6febdd92766a06b195975f02ef44a40ca1a7a68c84844f2c96bf53909163d` |
| LG Electronics | webOS TV | Smart TV | [LGTV-2026-0009](lg/webos-tv/LGTV-2026-0009-sdx-gets-its-server-table-without-tls/) | Not assigned | None | m16p / W17H, o18 / W18O, m16p3 / W19H, o20 / W20O, o20n / W21O, k8hp / W22H, o22n / W23O, o22n3 / W24G+W25G; OLED77B2AUA (tested) | 7.4 High (v3.1)<br>9.1 Critical (v4.0) | `sdx` gets its server table without TLS certificate checks | `3a98c98881e40cb7fbf676fc6c5d0a19faaa09dfc4a8ce46e95c8bf4e77e0f22` |
| LG Electronics | webOS TV | Smart TV | [LGTV-2026-0043](lg/webos-tv/LGTV-2026-0043-pmlogdaemon-runs-collectalllog-parameters-in-a/) | Not assigned | LVE-2026-0379 | o20n / W21O, W22O, o22n / W23O, k8hp / W22H, W24H; OLED77B2AUA (tested) | 8.8 High (v3.1)<br>8.5 High (v4.0) | `PmLogDaemon` runs `collectAllLog` parameters in a root shell command | `7804b949bc80a63ba174f6c930741e83aa7ea439c2b4ec6d8acd7004392c02be` |

### setuidloot / Michael McCord

| Vendor | Product | Type | ID | CVE | Vendor ID | Platforms / models | CVSS | Title | SHA256SUMS hash |
|---|---|---|---|---|---|---|---|---|---|
| LG Electronics | webOS TV | Smart TV | [LGTV-2026-0002](lg/webos-tv/LGTV-2026-0002-voice-model-updater-runs-a-server-supplied/) | Not assigned | None | o20 / W20O, o20n / W21O, W22O, k8hp / W22H, o22n / W23O, o22n3 / W24G+W25G, W26O; OLED65C4PUA, OLED65C5PUA, OLED77B2AUA | 8.1 High (v3.1)<br>9.2 Critical (v4.0) | Voice model updater runs a server-supplied version string in a root shell | `2f9c8b420ba14f2d23eff18248281452fd0e966b3fdf32d89da87280c0aa65a3` |
| LG Electronics | webOS TV | Smart TV | [LGTV-2026-0003](lg/webos-tv/LGTV-2026-0003-aiservice-runs-a-server-supplied-package-name/) | Not assigned | None | m16p3 / W19H, o20 / W20O, o20n / W21O, k8hp / W22H, o22n / W23O, o22n3 / W24G+W25G; OLED65C4PUA, OLED65C5PUA, OLED77B2AUA | 8.1 High (v3.1)<br>9.2 Critical (v4.0) | `aiservice` runs a server-supplied package name in a root shell | `51fc8b6105e167447c1565cc4326dc6b71925824aa6044518a95488e5c62c44d` |
| LG Electronics | webOS TV | Smart TV | [LGTV-2026-0011](lg/webos-tv/LGTV-2026-0011-ssap-launchwebapp-loads-and-runs-a-page-from/) | Not assigned | None | m16p / W17H, o18 / W18O, m16p3 / W19H, o20 / W20O, o20n / W21O, k8hp / W22H, o22n / W23O, o22n3 / W24G+W25G; OLED77B2AUA (tested), OLED65C4PUA, OLED65C5PUA | 4.6 Medium (v3.1)<br>4.8 Medium (v4.0) | SSAP `launchWebApp` loads and runs a page from any URL | `f385d333fa42bb9636598b66a73ceafc1440ba94ff5b80d9a2e067a7aecb772a` |
| LG Electronics | webOS TV | Smart TV | [LGTV-2026-0012](lg/webos-tv/LGTV-2026-0012-setdevmode-lets-each-installed-application/) | Not assigned | None | m16p / W17H, o18 / W18O, m16p3 / W19H, o20 / W20O, o20n / W21O, k8hp / W22H, o22n / W23O, o22n3 / W24G+W25G; OLED77B2AUA (tested) | 4.4 Medium (v3.1)<br>4.8 Medium (v4.0) | `setDevMode` lets each installed application change Developer Mode | `7f35ed01e2186b9a0c5a5bf7a692f679e992957425eb6871bd81ff68c521ff2b` |
| LG Electronics | webOS TV | Smart TV | [LGTV-2026-0020](lg/webos-tv/LGTV-2026-0020-livepick-plus-fetches-its-configuration-over/) | Not assigned | None | o20 / W20O, k8lp / W22P, W22L, k8hp / W22H, k24 / W24H, m23 / W23M, o22n3 / W24G+W25G, W25P, W26O; OLED65C4PUA, OLED65C5PUA | 3.7 Low (v3.1)<br>6.3 Medium (v4.0) | `livepick-plus` fetches its configuration over cleartext HTTP without an integrity check | `ac1ae99726f57a8b83c675d2326d6e6d2599fd64be5cf93d31b6fbc617c60942` |
| LG Electronics | webOS TV | Smart TV | [LGTV-2026-0031](lg/webos-tv/LGTV-2026-0031-securitymanager-gives-an-rsa-private-key-to-an/) | Not assigned | None | o20 / W20O, o20n / W21O, W22O, k8hp / W22H, o22n / W23O, m23 / W23M, k24 / W24H, o22n3 / W24G+W25G, W25P, W26O; OLED77B2AUA (tested) | 5.5 Medium (v3.1)<br>6.8 Medium (v4.0) | `securitymanager` gives an RSA private key to an unprivileged local process | `f5802770afccee2ec65e36a8c3c58635f8523338c5c920c5fc87b11e5b29305c` |
| LG Electronics | webOS TV | Smart TV | [LGTV-2026-0033](lg/webos-tv/LGTV-2026-0033-billing-set-with-type-tostring-stops-the-shared/) | Not assigned | None | o20n / W21O, k8hp / W22H, o22n / W23O, o22n3 / W24G+W25G; OLED77B2AUA (tested) | 3.3 Low (v3.1)<br>4.8 Medium (v4.0) | `billing/set` with type `toString` stops the shared JavaScript service process | `cee87d57f50b68ddacfaf504ff70497a25b295fac9558be0c09ab39f173e8be6` |
| LG Electronics | webOS TV | Smart TV | [LGTV-2026-0038](lg/webos-tv/LGTV-2026-0038-securitymanager-gives-a-device-identity-token/) | Not assigned | None | m16p / W17H, o18 / W18O, m16p3 / W19H, o20 / W20O, o20n / W21O, k8hp / W22H, o22n / W23O, o22n3 / W24G+W25G; OLED77B2AUA (tested) | 5.5 Medium (v3.1)<br>6.8 Medium (v4.0) | `securitymanager` gives a device identity token to callers in the `public` group | `a7dbc36919bc9848a3f454b89054c8d101d3f421b8cbcecb2d678ce42d7b77a7` |
| LG Electronics | webOS TV | Remote control | [LGTV-2026-0048](lg/webos-tv/LGTV-2026-0048-magic-remote-starts-its-microphone-on-one/) | Not assigned | None | k8hp / W22H; MR22N, MR15RA | 5.6 Medium (v3.1)<br>5.9 Medium (v4.0) | Magic Remote starts its microphone on one unauthenticated Bluetooth write | `49367d35719b7a5a4c709cb5595e7c88311685053a5e8e678666f5f0b52a3819` |
| LG Electronics | webOS TV | Smart TV | [LGTV-2026-0058](lg/webos-tv/LGTV-2026-0058-deviceid-getids-returns-the-mac-address-and/) | Not assigned | None | o18 / W18O, m16p3 / W19H, o20 / W20O, o20n / W21O, k8hp / W22H, o22n / W23O, o22n3 / W24G+W25G; OLED77B2AUA (tested) | 3.3 Low (v3.1)<br>4.8 Medium (v4.0) | `deviceid/getIDs` returns the MAC address and LGUDID to any application | `e7b3c26f3513756b6fd6398c9ff7367d2b465c556a7a45e044658a333a4d1f4a` |
| LG Electronics | webOS TV | Smart TV | [LGTV-2026-0060](lg/webos-tv/LGTV-2026-0060-dodigitalsign-sends-the-file-paths-of-one/) | Not assigned | None | o18 / W18O, m16p3 / W19H, o20 / W20O, o20n / W21O, k8hp / W22H, o22n / W23O, o22n3 / W24G+W25G, M23 / 43UH5Q-E; OLED77B2AUA (tested), 43UH5Q-E (tested) | 3.3 Low (v3.1)<br>4.8 Medium (v4.0) | `doDigitalSign` sends the file paths of one caller to other callers | `a71144cb2dd6c6817ede4d8e850819fe242ec5bb4aa7d4a333f77ad55468f880` |
| LG Electronics | webOS TV | Smart TV | [LGTV-2026-0062](lg/webos-tv/LGTV-2026-0062-crypto-decryptfile-writes-a-file-as-root-to-any/) | Not assigned | None | m16p3 / W19H, o20 / W20O, o20n / W21O, W22L, W22P, W22O, o22n / W23O, k8hp / W22H, W24H, W23M, W25P, o22n3 / W24G+W25G, W26O; OLED77B2AUA (tested) | 8.8 High (v3.1)<br>8.5 High (v4.0) | `crypto/decryptFile` writes a file as root to any path | `e2430154639d94a792487fdc231c86d11fe594029cf4600d0d172210a2c3cf8e` |
| LG Electronics | webOS TV | Smart TV | [LGTV-2026-0063](lg/webos-tv/LGTV-2026-0063-crypto-decryptfile-deletes-the-input-file-as/) | Not assigned | None | m16p3 / W19H, o20 / W20O, o20n / W21O, k8hp / W22H, o22n / W23O, o22n3 / W24G+W25G, M23 / 43UH5Q-E; OLED77B2AUA (tested), 43UH5Q-E (tested) | 5.5 Medium (v3.1)<br>6.8 Medium (v4.0) | `crypto/decryptFile` deletes the input file as root by default | `f82789bf6ae2c6555ee990ecabab4d10b3f8bab7c02824c3421d88d7bdf658e5` |
| LG Electronics | webOS TV | Smart TV | [LGTV-2026-0064](lg/webos-tv/LGTV-2026-0064-signapp-signs-any-directory-with-the-platform/) | Not assigned | None | o18 / W18O, m16p3 / W19H, o20 / W20O, o20n / W21O, k8hp / W22H, o22n / W23O, o22n3 / W24G+W25G, M23 / 43UH5Q-E; OLED77B2AUA (tested), 43UH5Q-E (tested) | 5.5 Medium (v3.1)<br>6.8 Medium (v4.0) | `signApp` signs any directory with the platform application key | `15d79cf3a568ca50e1db1b5ed76a70722ca98a799c2826758b34cac2067ff5eb` |
| LG Electronics | webOS TV | Smart TV | [LGTV-2026-0065](lg/webos-tv/LGTV-2026-0065-verifyappsigning-ignores-media-files-and-file/) | Not assigned | None | o18 / W18O, m16p3 / W19H, o20 / W20O, o20n / W21O, k8hp / W22H, o22n / W23O, o22n3 / W24G+W25G, M23 / 43UH5Q-E; OLED77B2AUA (tested), 43UH5Q-E (tested) | 5.5 Medium (v3.1)<br>6.8 Medium (v4.0) | `verifyAppSigning` ignores media files and file names in signed applications | `c227a5564ada1af488f7633f5bd25feca86ef55840e51db62f46992c0bc21e90` |
| LG Electronics | webOS TV | Smart TV | [LGTV-2026-0069](lg/webos-tv/LGTV-2026-0069-crypto-decryptfile-reads-past-the-end-of-short/) | Not assigned | None | m16p3 / W19H, o20 / W20O, o20n / W21O, k8hp / W22H, o22n / W23O, o22n3 / W24G+W25G, M23 / 43UH5Q-E; OLED77B2AUA (tested), 43UH5Q-E (tested) | 3.3 Low (v3.1)<br>4.8 Medium (v4.0) | `crypto/decryptFile` reads past the end of short keys and IVs | `920776709ddb165fd5aa435c67212b689f00f5c584b68e908a14adc20b431402` |
| LG Electronics | webOS TV | Smart TV | [LGTV-2026-0070](lg/webos-tv/LGTV-2026-0070-crypto-checksestore-shows-applications-which/) | Not assigned | None | o18 / W18O, m16p3 / W19H, o20 / W20O, o20n / W21O, k8hp / W22H, o22n / W23O, o22n3 / W24G+W25G, M23 / 43UH5Q-E; OLED77B2AUA (tested), 43UH5Q-E (tested) | 3.3 Low (v3.1)<br>4.8 Medium (v4.0) | `crypto/checkSeStore` shows applications which secrets the TV holds | `48fb6bb52c8f290d5f9389cb3a4818a3553e7d2aee90099cc0f269fc85ccb983` |
| LG Electronics | webOS TV | Smart TV | [LGTV-2026-0098](lg/webos-tv/LGTV-2026-0098-micomservice-writes-unsigned-firmware-from-any/) | Not assigned | None | W22O, o22n / W23O, k8hp / W22H, W24H, W23M, W25P, o22n3 / W24G+W25G, W26O; 27LX6T (StanbyME 2) | 8.4 High (v3.1)<br>6.2 Medium (v4.0) | `micomservice` writes unsigned firmware from any application to the Zerowatt microcontroller | `d05063163d3f7e67f6bd7460e649addc0db0d8efb370c3167ee8983fc911a73c` |

### Matthew McCord (blacksheep@mccord.ai)

| Vendor | Product | Type | ID | CVE | Vendor ID | Platforms / models | CVSS | Title | SHA256SUMS hash |
|---|---|---|---|---|---|---|---|---|---|
| Hisense | ERF3M90H voice remote | Remote control | [ERF3M90H-F1](hisense/erf3m90h/ERF3M90H-F1-erf3m90h-remote-accepts-a-new-pairing-key-from/) | Not assigned | None | Telink TC32; ERF3M90H | 8.1 High (v3.1)<br>7.2 High (v4.0) | ERF3M90H remote accepts a new pairing key from a spoofed host address | `50493112e64ae63da224b0a7abab89d9e1b45b15553ae28026f786f7c6294307` |
| Hisense | ERF3M90H voice remote | Remote control | [ERF3M90H-F4](hisense/erf3m90h/ERF3M90H-F4-erf3m90h-remote-erases-its-pairing-records/) | Not assigned | None | Telink TC32; ERF3M90H | 6.5 Medium (v3.1)<br>7.1 High (v4.0) | ERF3M90H remote erases its pairing records after an unauthenticated one-byte write | `7dbae8dd51a3605bdab6f85eb25c2e731277357c401d3e69ec125d803d126b30` |
| Hisense | ERF3M90H voice remote | Remote control | [ERF3M90H-F5](hisense/erf3m90h/ERF3M90H-F5-erf3m90h-remote-stops-when-a-write-overflows-a/) | Not assigned | None | Telink TC32; ERF3M90H | 6.5 Medium (v3.1)<br>7.1 High (v4.0) | ERF3M90H remote stops when a write overflows a 24-byte stack buffer | `e0daddf3db0b1c7d999ab1d3af44784e59d74eb2c72a991faacd440f9b292e6e` |
| Hisense | ERF3M90H voice remote | Remote control | [ERF3M90H-F6](hisense/erf3m90h/ERF3M90H-F6-erf3m90h-remote-returns-memory-outside-its/) | Not assigned | None | Telink TC32; ERF3M90H | 4.3 Medium (v3.1)<br>5.3 Medium (v4.0) | ERF3M90H remote returns memory outside its attribute table for handle 0 | `40303a2fe328bbb46d1fa94277a3bc376203b56ea600764f8632a7c02caba673` |
| Hisense | ERF3M90H voice remote | Remote control | [ERF3M90H-F7](hisense/erf3m90h/ERF3M90H-F7-erf3m90h-remote-starts-its-microphone-without/) | Not assigned | None | Telink TC32; ERF3M90H | 6.5 Medium (v3.1)<br>7.1 High (v4.0) | ERF3M90H remote starts its microphone without an authenticated key | `e85447b2f1d8499b4420c4fe4f7200c06e15b36e3452769bc01f397ddbc3e471` |
