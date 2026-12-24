# SSAP `launchWebApp` loads and runs a page from any URL

| Field | Value |
|---|---|
| Internal ID | LGTV-2026-0011 |
| CVE | Not assigned |
| Vendor ID | None |
| Vendor | LG Electronics |
| Product | webOS TV |
| Type | Smart TV |
| Platforms | m16p / W17H, o18 / W18O, m16p3 / W19H, o20 / W20O, o20n / W21O, k8hp / W22H, o22n / W23O, o22n3 / W24G+W25G |
| Models | OLED77B2AUA (tested), OLED65C4PUA, OLED65C5PUA |
| Affected versions | 3.9.3-6270915, 4.4.3-22, 4.10.2-31, 5.6.2-21, 6.5.3-47, 10.3.1-3001, 8.3.1-3607, 11.2.0-3703 |
| Fixed versions | None known |
| CWE | CWE-749, CWE-346 |
| CVSS v3.1 | 4.6 MEDIUM `CVSS:3.1/AV:A/AC:L/PR:N/UI:R/S:U/C:L/I:L/A:N` |
| CVSS v4.0 | 4.8 MEDIUM `CVSS:4.0/AV:A/AC:L/AT:N/PR:N/UI:A/VC:L/VI:L/VA:N/SC:N/SI:N/SA:N` |
| Credit | setuidloot |
| Advisory | None |

## Summary

The webOS TV second-screen gateway (SSAP) accepts the method `ssap://webapp/launchWebApp` with any `webAppUrl`. The method has no URL allow-list. After the user accepts one pairing prompt, a local network attacker can make the TV load and run a page from any URL. The page shows attacker content on the screen of the TV.

## Affected products

LG webOS TV, from the 2017 platforms to webOS TV 11.2.0. The platforms and versions are in the table. Firmware 43.21.73 (webOS TV 11.2.0) for models OLED65C4PUA and OLED65C5PUA contains the method without an allow-list.

The PoC result is confirmed on model OLED77B2AUA, chassis k8hp, firmware 33.22.95 (webOS 10.2.2-61). No fixed version is known.

## Vulnerability details

The SSAP gateway listens on TCP port 3000 (`ws://`) and TCP port 3001 (`wss://`). It sends `ssap://webapp/launchWebApp` to the web application manager. The request has two parameters, `webAppId` and `webAppUrl`. The gateway does not compare `webAppUrl` with an allow-list.

The TV first requests `/ping.png` from the host in `webAppUrl`. If the reply is an image, the TV loads the page. The TV makes a virtual application `com.lgsmartplatform.redirect.<webAppId>` from the host application `com.webos.app.webapphost`. The page runs in this application, in the Chromium 120 web engine of the TV.

The pairing prompt is the only access control. The prompt asks the user to accept a device connection. It does not show the URL that the attacker loads later. After the user accepts, the gateway gives the client a client key. With this key, the client can send more `launchWebApp` requests without a new prompt.

The page cannot call luna services. In the redirect application, `PalmServiceBridge`, `PalmSystem` and `webOS.service.request` are not defined.

## Attack requirements

The attacker must be on the same local network as the TV. The attacker finds the TV with SSDP and connects to TCP port 3000 or 3001. The attacker needs no account and no credentials. The user must accept one "Connection Request" prompt on the TV.

The TV rejects the prompt if a full-screen application is in the foreground. So the user must accept it from the Home screen. After that, the attacker uses the client key and needs no more user action.

## Impact

The attacker runs JavaScript in a web application on the TV. The page can show any content on the screen, for example a false login form. The page can send requests to hosts that the TV can reach on the network. The page cannot call luna services, and the PoC does not show code execution outside the web engine. The attack does not stop a service on the TV.

## CVSS rationale

### CVSS v3.1

- `AV:A`: The attacker must be on the local network of the TV to reach TCP port 3000 or 3001.
- `AC:L`: The attacker sends one request after the pairing. No special condition is necessary.
- `PR:N`: The attacker needs no account or credentials on the TV.
- `UI:R`: The user must accept one pairing prompt on the TV.
- `S:U`: The page runs in a web application of the TV and cannot call luna services.
- `C:L`: The page can read data in its own web context and send requests on the network of the TV.
- `I:L`: The page can change what the TV shows on its screen.
- `A:N`: The attack does not stop or slow a service on the TV.

### CVSS v4.0

- `AV:A`: The attacker must be on the local network of the TV to reach TCP port 3000 or 3001.
- `AC:L`: The attacker sends one request after the pairing and defeats no protection.
- `AT:N`: The attack needs no TV setting or state other than the accepted pairing.
- `PR:N`: The attacker needs no account or credentials on the TV.
- `UI:A`: The user must accept one "Connection Request" prompt on the TV.
- `VC:L`: The page can read data in its own web context and send requests on the network of the TV.
- `VI:L`: The page can change what the TV shows on its screen.
- `VA:N`: The attack does not stop or slow a service on the TV.
- `SC:N`: The page sends requests from the TV, but the attacker is already on that network. The attacker gets no new access to data on other systems.
- `SI:N`: The attack does not change data on a system other than the TV.
- `SA:N`: The attack does not stop a service on a system other than the TV.

## Proof of concept

`poc/launch_webapp.py` pairs with the TV, sends `launchWebApp` with the URL of `poc/probe.html`, and serves that page. The page shows a marker on the screen and sends one beacon back with a nonce. `poc/ssap_client.py` is the SSAP client. It contains the public `com.lge.test` register manifest that open-source LG remote clients use.

### Requirements

- An attacker host on the same local network as the target TV.
- Python 3.8 or later. The PoC uses only the standard library.
- The target TV must connect to the attacker host on TCP port 8011. To use a different port, add `--serve-port <PORT>`.

### Usage

1. Show the Home screen on the target TV.
2. Run `python3 poc/launch_webapp.py --tv <TARGET_IP> --serve-ip <ATTACKER_IP> --key-out client-key.txt`.
3. When the TV shows the "Connection Request" prompt, accept it.
4. For a second run without a prompt, add `--client-key <KEY>` with the key from `client-key.txt`.

By default, the PoC uses TCP port 3001. To use the plaintext port, add `--ssap-port 3000`. To keep the page on the screen, add `--keep-open`.

### Expected result

- The `launchWebApp` reply shows `"returnValue": true` and the application id `com.lgsmartplatform.redirect.probe<hex>`.
- The PoC log shows `GET /ping.png`, `GET /probe.html` and `GET /beacon` from the target TV.
- The TV shows the page "Remote page loaded by launchWebApp".
- The last line shows `[PASS]` with the nonce, and the exit status is 0.

The PoC closes the page at the end. Exit status 1 means that no beacon came back. Exit status 2 means a usage or connection error.

## Mitigation

No vendor fix is known.

The vendor can add a URL allow-list to `launchWebApp`. The pairing can also include the permitted origin. Then the prompt can show that origin to the user.

Users can refuse "Connection Request" prompts from devices that they do not know.

## References

- https://cwe.mitre.org/data/definitions/749.html
- https://cwe.mitre.org/data/definitions/346.html
