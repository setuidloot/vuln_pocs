# `sdx` skips TLS certificate checks until an unauthenticated header sets the clock

| Field | Value |
|---|---|
| Internal ID | LGTV-2026-0001 |
| CVE | Not assigned |
| Vendor ID | LVE-2026-0374 |
| Vendor | LG Electronics |
| Product | webOS TV |
| Type | Smart TV |
| Platforms | m16p / W17H, o18 / W18O, m16p3 / W19H, o20 / W20O, o20n / W21O, k8hp / W22H, o22n / W23O, o22n3 / W24G+W25G |
| Models | OLED65C4PUA, OLED65C5PUA, OLED77B2AUA |
| Affected versions | 3.9.3-6270915, 4.4.3-22, 4.10.2-31, 5.6.2-21, 6.5.3-47, 10.3.1-3001, 8.3.1-3607, 11.2.0-3703 |
| Fixed versions | None known |
| CWE | CWE-295, CWE-345 |
| CVSS v3.1 | 7.4 HIGH `CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N` |
| CVSS v4.0 | 9.1 CRITICAL `CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:N/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N` |
| Advisory | https://lgsecurity.lge.com/bulletins/tv#updateDetails |

## Summary

The webOS TV service client `/usr/sbin/sdx` does not verify TLS server certificates until it sets its clock. It sets the clock from the `X-Server-Time` header of a plaintext HTTP response from the server. An attacker who answers DNS for the TV, or who is on the network path, removes this header. Then `sdx` accepts a self-signed certificate on every SDP request until the TV restarts.

## Affected products

LG webOS TV, from the 2017 platforms to webOS TV 11.2.0. The platforms and versions are in the table. Firmware 43.21.73 (webOS TV 11.2.0) for models OLED65C4PUA and OLED65C5PUA contains the defect.

The PoC result is confirmed on model OLED77B2AUA, chassis k8hp, firmware 33.22.95 (webOS 10.2.2-61). LG lists the defect as LVE-2026-0374 in its TV security bulletin. The bulletin does not give a fixed firmware version.

## Vulnerability details

`sdx` is the client for the LG Smart Device Platform (SDP) services. It makes the curl handle for each SDP request in `CurlData::set_default_opt`. This function reads `SysConfData::is_firstTimeSet()`:

```
if (SysConfData::is_firstTimeSet() == 0) {
    CURLOPT_SSL_VERIFYPEER = 0;
    CURLOPT_SSL_VERIFYHOST = 0;
} else {
    CURLOPT_SSL_VERIFYPEER = 1;
    CURLOPT_SSL_VERIFYHOST = 2;
}
```

`sdx` keeps the flag in memory and does not save it. The flag is false each time `sdx` starts. `sdx` sets the flag when it applies a time value from the `X-Server-Time` response header. The server that sends this header is the server that `sdx` has not yet verified. If no response contains the header, the flag stays false, and `sdx` does not verify the certificate or the host name for the full session.

All SDP request handlers, the token error handler and the time request use `CurlData::set_default_opt`.

## Attack requirements

The attacker must answer DNS for the TV or be on the network path between the TV and the SDP servers. Examples are a DHCP or DNS server on the local network, a router that the attacker controls, or a Wi-Fi network that the TV joins. The attacker must hold this position when `sdx` starts. `sdx` starts when the TV starts.

The attacker needs no account, no credentials and no key. The user does nothing.

## Impact

The attacker reads each SDP request from the TV. The requests contain the device identifier and the access token of the TV. The attacker can change or replace each SDP response. Other services on the TV use these responses for configuration, application data and update data. The attack does not stop a service on the TV.

## CVSS rationale

### CVSS v3.1

- `AV:N`: The attacker intercepts TLS connections from the TV to the SDP servers on the internet.
- `AC:H`: The attacker must get a DNS or on-path position and hold it when `sdx` starts.
- `PR:N`: The attacker needs no account or credentials on the TV.
- `UI:N`: The user does nothing.
- `S:U`: The impact is on the SDP traffic of `sdx` on the TV.
- `C:H`: The attacker reads all SDP requests, which include the device identifier and the access token.
- `I:H`: The attacker changes or replaces all SDP responses that the TV accepts.
- `A:N`: The attack does not stop or slow a service on the TV.

### CVSS v4.0

- `AV:N`: The attacker intercepts TLS connections from the TV to the SDP servers on the internet.
- `AC:L`: The attacker defeats no protection. When no response contains `X-Server-Time`, `sdx` skips the certificate checks.
- `AT:P`: The attacker must answer DNS for the TV or be on its network path, and hold this position when `sdx` starts.
- `PR:N`: The attacker needs no account or credentials on the TV.
- `UI:N`: The user does nothing.
- `VC:H`: The attacker reads all SDP requests, which include the device identifier and the access token.
- `VI:H`: The attacker changes or replaces all SDP responses that the TV accepts.
- `VA:N`: The attack does not stop or slow a service on the TV.
- `SC:N`: The attack does not expose data on a system other than the TV.
- `SI:N`: The attack does not change data on a system other than the TV.
- `SA:N`: The attack does not stop a service on a system other than the TV.

## Proof of concept

`poc/sdx_time_strip_mitm.py` is a TLS relay for the SDP host names. It shows a self-signed certificate to the TV and sends each request to the real SDP server. It removes `X-Server-Time` and `Date` from each response, and clears time fields in JSON bodies. It records each TLS handshake as accepted or rejected.

### Requirements

- An attacker host that answers DNS for the target TV, or that is on its network path.
- Python 3.8 or later. The PoC uses only the standard library.
- The `openssl` command. If you give `--cert` and `--key`, you do not need it.
- Network access from the attacker host to the real SDP servers. The PoC gets their addresses from `--upstream-dns` (default `8.8.8.8`).
- Permission to listen on TCP port 443 on the attacker host.

### Usage

1. Run `python3 poc/sdx_time_strip_mitm.py --self-test` to check the PoC offline.
2. Set the DNS of the target TV to a resolver that you control.
3. In that resolver, point `nextlgsdp.com`, `lgtvsdp.com` and `lgappstv.com` to `<ATTACKER_IP>`.
4. Run `sudo python3 poc/sdx_time_strip_mitm.py --port 443`.
5. Turn the target TV off and then on.
6. Stop the PoC with Ctrl+C.

With dnsmasq, step 3 is one line for each name, for example `address=/nextlgsdp.com/<ATTACKER_IP>`. The TV must start after the PoC starts, because `sdx` sets the flag to false when it starts.

To compare, run step 4 again with `--keep-time` and turn the TV off and then on. In this mode, the PoC sends `X-Server-Time` to the TV.

### Expected result

- The PoC log shows `[tls ] ACCEPTED` for each TLS connection from the target TV.
- The log shows a `[req ]` line for each SDP request, for example `initservices` and `appResource`.
- The log shows `[time] X-Server-Time removed` for the responses.
- When you stop the PoC, the last line states that the device completed TLS against a self-signed certificate.
- With `--keep-time`, the TV sets its clock from the first responses. After that, the PoC log shows `[tls ] REJECTED` for the next handshakes on the default request path.

The PoC writes the same lines to `events.log` in the `--out` directory (default `sdx-mitm-out`).

## Mitigation

LG lists the defect as LVE-2026-0374. Install the latest firmware update for the TV.

The vendor can verify server certificates at all times. Without a set clock, the client can verify the chain and the host name, and skip the validity dates. A trusted time source must use an authenticated channel, not a header from the server that the client verifies.

Users cannot turn off the SDP client. Users can connect the TV to networks and routers that they trust.

## References

- https://lgsecurity.lge.com/bulletins/tv#updateDetails
- https://cwe.mitre.org/data/definitions/295.html
- https://cwe.mitre.org/data/definitions/345.html
