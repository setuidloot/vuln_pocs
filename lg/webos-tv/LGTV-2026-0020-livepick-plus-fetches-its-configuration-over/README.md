# `livepick-plus` fetches its configuration over cleartext HTTP without an integrity check

| Field | Value |
|---|---|
| Internal ID | LGTV-2026-0020 |
| CVE | Not assigned |
| Vendor ID | None |
| Vendor | LG Electronics |
| Product | webOS TV |
| Type | Smart TV |
| Platforms | o20 / W20O, k8lp / W22P, W22L, k8hp / W22H, k24 / W24H, m23 / W23M, o22n3 / W24G+W25G, W25P, W26O |
| Models | OLED65C4PUA, OLED65C5PUA |
| Affected versions | 5.6.2-21, 7.6.0-1901, 7.6.0-1902, 10.3.1-3001, 10.3.1-3006, 10.3.2-33, 10.3.2-34, 11.2.0-3512, 11.2.0-3519, 11.2.0-3703, 11.2.0-3711, 11.2.0-5608 |
| Fixed versions | None known |
| CWE | CWE-319, CWE-345 |
| CVSS v3.1 | 3.7 LOW `CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:L/A:N` |
| CVSS v4.0 | 6.3 MEDIUM `CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:N/VC:N/VI:L/VA:N/SC:N/SI:N/SA:N` |
| Credit | setuidloot |
| Advisory | None |

## Summary

The webOS TV service `/usr/sbin/livepick-plus` downloads its overlay configuration from an LG server over cleartext HTTP. It does not check a signature or a hash on the file. An attacker who answers DNS for the TV, or who is on the network path, replaces the file. The service then uses the settings that the attacker sends.

## Affected products

LG webOS TV firmware that contains `/usr/sbin/livepick-plus`. The platforms and versions are in the table. Firmware 43.21.73 (webOS TV 11.2.0) for models OLED65C4PUA and OLED65C5PUA contains the defect.

These versions are confirmed by analysis of the firmware images. The PoC result is not confirmed on a TV.

Firmware 33.22.95 (webOS 10.2.2-61) for model OLED77B2AUA does not contain the service. That firmware is not affected.

## Vulnerability details

`livepick-plus` controls the shopping and food delivery notices that the TV shows on top of a program. It downloads one JSON configuration file for each of these two features. The URL in the binary uses the `http://` scheme:

```
http://aic-ngfts.lge.com/fts/gftsDownload.lge
    ?biz_code=LGSHOPPING&func_code=DATA
    &file_path=/lgshopping/data/lgshopping_overlay_video_service.json
```

The food delivery file is `lgshopping_overlay_food_service.json`. In webOS 11.2.0, the two names end in `_v1.json`. The test server modes of the service use the hosts `qt-ngfts.lge.com` and `qt2-ngfts.lge.com`.

The data goes through these steps:

1. `Shoptime::initialize` calls `Shoptime::downloadGFTS` for each file when the service starts.
2. The service writes the response body to `/tmp/livepickplus/video_acr_gfts.json` or `/tmp/livepickplus/food_delivery_gfts.json`.
3. `parseJson` parses the file.
4. `storeJsonData` copies the fields into the settings of the service.

The service rejects an empty file, a file that is not JSON, and a file without the country code of the TV. In webOS 11.2.0, it also checks that the necessary fields are present and have the correct type. None of these checks shows who made the file. The service ignores unknown fields.

The curl handle has TLS options, but they have no effect on an `http://` URL.

The service checks if the country of the TV is supported only after it downloads and parses the files. If a download fails, the service tries again after 60 seconds. The `period` field in the file sets the time to the next download.

## Attack requirements

The attacker must answer DNS for the TV or be on the network path between the TV and `aic-ngfts.lge.com`. Examples are a DHCP or DNS server on the local network, or a router that the attacker controls. The attacker must hold this position when the service downloads a file. The service downloads the files when it starts, and again at the end of each refresh period.

The attacker needs no account, no credentials and no key. The user does nothing. The TV starts the service when it has an internet connection.

## Impact

The attacker sets the overlay configuration of `livepick-plus`. The configuration controls these settings:

- `overlaySvcYn`: turns the overlay feature on or off for a country.
- `period`: sets the time between downloads.
- `noticeBarTimeoutSeconds`: sets the timeout of a notice.
- `captureInterval`: sets the capture interval of the video feature in webOS 11.2.0.
- `appLogConfig`: selects the log messages that the service sends in webOS 11.2.0.

The integrity impact is limited to the settings of this service. The defect does not give code execution. The attacker does not read data from the TV, and the attack does not stop the TV.

## CVSS rationale

### CVSS v3.1

- `AV:N`: The attacker replaces an HTTP response that the TV requests from a server on the internet.
- `AC:H`: The attacker must get a DNS or on-path position and hold it when the service downloads a file.
- `PR:N`: The attacker needs no account or credentials on the TV.
- `UI:N`: The user does nothing. The TV starts the service.
- `S:U`: The impact is on the settings of `livepick-plus` on the TV.
- `C:N`: The attack does not give the attacker data from the TV.
- `I:L`: The attacker changes the overlay settings of one service, and no other data on the TV.
- `A:N`: The attack does not stop the TV. The attacker can turn off only the overlay feature.

### CVSS v4.0

- `AV:N`: The attacker replaces an HTTP response that the TV requests from a server on the internet.
- `AC:L`: The attacker defeats no protection. The connection has no TLS, and the file has no signature.
- `AT:P`: The attacker must answer DNS for the TV or be on its network path when the service downloads a file.
- `PR:N`: The attacker needs no account or credentials on the TV.
- `UI:N`: The user does nothing. The TV starts the service.
- `VC:N`: The attack does not give the attacker data from the TV.
- `VI:L`: The attacker changes the overlay settings of one service, and no other data on the TV.
- `VA:N`: The attack does not stop the TV. The attacker can turn off only the overlay feature.
- `SC:N`: The attack does not expose data on a system other than the TV.
- `SI:N`: The attack does not change data on a system other than the TV.
- `SA:N`: The attack does not stop a service on a system other than the TV.

## Proof of concept

`poc/ngfts_responder.py` is a DNS resolver and a web server. It points the configuration host names to the attacker host and gets the real file from LG one time. It changes one field, adds a random value with the name `pocNonce`, and sends the result to the TV. The field is `captureInterval`, or `overlayType` if the file has no `captureInterval`.

### Requirements

- An attacker host that the target TV uses as its DNS server.
- Python 3.8 or later. The PoC uses only the standard library.
- Internet access from the attacker host, because the PoC gets the real file from LG.
- Permission to listen on UDP port 53 and TCP port 80 on the attacker host.

### Usage

1. Set the DNS server of the target TV to `<ATTACKER_IP>`.
2. Run `sudo python3 poc/ngfts_responder.py --serve-ip <ATTACKER_IP> --upstream <UPSTREAM_DNS_IP> --outdir out`.
3. Turn the target TV off and then on.
4. Wait until the log shows a `[subst]` line.
5. Stop the PoC with Ctrl+C.

The PoC stops after 600 seconds. Use `--duration` to change this time. Use `--field` and `--value` to change a different field.

### Expected result

- The log shows a `[dns]` line for `aic-ngfts.lge.com`.
- The log shows an `[http]` line for each file that the TV requests.
- The log shows a `[subst]` line with the old value and the new value of the field.
- The last line is `[PASS] a substituted configuration was served`.

`[PASS]` shows that a client requested the file and got the changed copy. It does not show a change on the screen. The PoC writes the real file, the changed file and `requests.log` to the `--outdir` directory.

### Verification only

This step is for verification only. The attack does not need it.

It searches `/tmp/livepickplus/` on the TV for the random value, which shows that the service stored the changed file. It needs a root shell on the TV. Add `--verify-cmd "ssh root@<TARGET_IP>"` to the command in step 2.

## Mitigation

No fixed version is known.

The vendor can use an `https://` URL and verify the server certificate. The vendor can also sign the configuration file, and verify the signature on the TV before the service parses it.

Users can connect the TV to networks and routers that they trust. Users can also block `aic-ngfts.lge.com` on the router. The TV then does not get the overlay configuration.

## References

- https://cwe.mitre.org/data/definitions/319.html
- https://cwe.mitre.org/data/definitions/345.html
