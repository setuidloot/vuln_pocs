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

## Index

4 vulnerabilities.

| Vendor | Product | Type | ID | CVE | Vendor ID | Platforms / models | CVSS | Title | SHA256SUMS hash |
|---|---|---|---|---|---|---|---|---|---|
| LG Electronics | webOS TV | Smart TV | [LGTV-2026-0001](lg/webos-tv/LGTV-2026-0001-sdx-skips-tls-certificate-checks-until-an/) | Not assigned | LVE-2026-0374 | m16p / W17H, o18 / W18O, m16p3 / W19H, o20 / W20O, o20n / W21O, k8hp / W22H, o22n / W23O, o22n3 / W24G+W25G; OLED65C4PUA, OLED65C5PUA, OLED77B2AUA | 7.4 High (v3.1)<br>9.1 Critical (v4.0) | `sdx` skips TLS certificate checks until an unauthenticated header sets the clock | `a1a6febdd92766a06b195975f02ef44a40ca1a7a68c84844f2c96bf53909163d` |
| LG Electronics | webOS TV | Smart TV | [LGTV-2026-0003](lg/webos-tv/LGTV-2026-0003-aiservice-runs-a-server-supplied-package-name/) | Not assigned | None | m16p3 / W19H, o20 / W20O, o20n / W21O, k8hp / W22H, o22n / W23O, o22n3 / W24G+W25G; OLED65C4PUA, OLED65C5PUA, OLED77B2AUA | 8.1 High (v3.1)<br>9.2 Critical (v4.0) | `aiservice` runs a server-supplied package name in a root shell | `51fc8b6105e167447c1565cc4326dc6b71925824aa6044518a95488e5c62c44d` |
| LG Electronics | webOS TV | Smart TV | [LGTV-2026-0011](lg/webos-tv/LGTV-2026-0011-ssap-launchwebapp-loads-and-runs-a-page-from/) | Not assigned | None | m16p / W17H, o18 / W18O, m16p3 / W19H, o20 / W20O, o20n / W21O, k8hp / W22H, o22n / W23O, o22n3 / W24G+W25G; OLED77B2AUA (tested), OLED65C4PUA, OLED65C5PUA | 4.6 Medium (v3.1)<br>4.8 Medium (v4.0) | SSAP `launchWebApp` loads and runs a page from any URL | `f385d333fa42bb9636598b66a73ceafc1440ba94ff5b80d9a2e067a7aecb772a` |
| LG Electronics | webOS TV | Smart TV | [LGTV-2026-0038](lg/webos-tv/LGTV-2026-0038-securitymanager-gives-a-device-identity-token/) | Not assigned | None | m16p / W17H, o18 / W18O, m16p3 / W19H, o20 / W20O, o20n / W21O, k8hp / W22H, o22n / W23O, o22n3 / W24G+W25G; OLED77B2AUA (tested) | 5.5 Medium (v3.1)<br>6.8 Medium (v4.0) | `securitymanager` gives a device identity token to callers in the `public` group | `a7dbc36919bc9848a3f454b89054c8d101d3f421b8cbcecb2d678ce42d7b77a7` |
