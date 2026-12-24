# Vulnerability proofs of concept

This repository holds vulnerability writeups and proof-of-concept (PoC) code.
Each vulnerability has its own directory, `<vendor>/<product>/<id>-<name>/`.

Each directory contains these files:

- `README.md`: the writeup.
- `cvss-v3.1.json`, `cvss-v4.0.json`, or both: the CVSS score in FIRST JSON format.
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

2 vulnerabilities.

| Vendor | Product | Type | ID | CVE | Vendor ID | Platforms / models | CVSS | Title | SHA256SUMS hash |
|---|---|---|---|---|---|---|---|---|---|
| LG Electronics | webOS TV | Smart TV | [LGTV-2026-0001](lg/webos-tv/LGTV-2026-0001-sdx-skips-tls-certificate-checks-until-an/) | Not assigned | LVE-2026-0374 | m16p / W17H, o18 / W18O, m16p3 / W19H, o20 / W20O, o20n / W21O, k8hp / W22H, o22n / W23O, o22n3 / W24G+W25G; OLED65C4PUA, OLED65C5PUA, OLED77B2AUA | 7.4 High (v3.1) | `sdx` skips TLS certificate checks until an unauthenticated header sets the clock | `90ad8924355d10b33766557b14ff0c02732651de929704ede9824fdc03cdbe7b` |
| LG Electronics | webOS TV | Smart TV | [LGTV-2026-0011](lg/webos-tv/LGTV-2026-0011-ssap-launchwebapp-loads-and-runs-a-page-from/) | Not assigned | None | m16p / W17H, o18 / W18O, m16p3 / W19H, o20 / W20O, o20n / W21O, k8hp / W22H, o22n / W23O, o22n3 / W24G+W25G; OLED77B2AUA (tested), OLED65C4PUA, OLED65C5PUA | 4.6 Medium (v3.1) | SSAP `launchWebApp` loads and runs a page from any URL | `6c00ffe6c058f827068828031601d0b32267878381eda5de15f19307270c763e` |
