# `sdx` gets its server table without TLS certificate checks

| Field | Value |
|---|---|
| Internal ID | LGTV-2026-0009 |
| CVE | Not assigned |
| Vendor ID | None |
| Vendor | LG Electronics |
| Product | webOS TV |
| Type | Smart TV |
| Platforms | m16p / W17H, o18 / W18O, m16p3 / W19H, o20 / W20O, o20n / W21O, k8hp / W22H, o22n / W23O, o22n3 / W24G+W25G |
| Models | OLED77B2AUA (tested) |
| Affected versions | 3.9.3-6270915, 4.4.3-22, 4.10.2-31, 5.6.2-21, 6.5.3-47, 8.3.1-3607, 10.2.2-61, 10.3.1-3001, 11.2.0-3703 |
| Fixed versions | None known |
| CWE | CWE-295 |
| CVSS v3.1 | 7.4 HIGH `CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N` |
| CVSS v4.0 | 9.1 CRITICAL `CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:N/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N` |
| Advisory | None |

## Summary

The webOS TV service client `/usr/sbin/sdx` gets a table of LG server host names over HTTPS. It turns off the certificate check and the host name check for this download. The table has no signature. An attacker on the network path replaces the table and sends all later service requests of the TV to servers of the attacker.

## Affected products

LG webOS TV, from webOS TV 3.9.3 to webOS TV 11.2.0. The platforms and versions are in the table.

The PoC result is confirmed on model OLED77B2AUA, chassis k8hp, firmware 33.22.95 (webOS 10.2.2-61). For the other builds, the disabled checks are confirmed in the `sdx` binary.

## Vulnerability details

`sdx` is the client for the LG Smart Device Platform (SDP) services. The SDP reply `initservices` contains an object with a URL and a version:

```
{"initServices": {"services": {"serverDomain": {"url": "https://...", "version": "..."}}}}
```

If the version is higher than the stored version, `ServerResponseSettingManager::_updateServerDomain` gets the table from the URL. The curl handle for this download has these options:

```
CURLOPT_SSL_VERIFYPEER = 0
CURLOPT_SSL_VERIFYHOST = 0
```

The function that sets the options is `SDPServerDomainHandle::set_curl_opt` from webOS TV 3.9.3 to 8.3.1. It is `CurlData::set_dwnDomain_opt` on webOS TV 10.3.1 and 11.2.0. No condition controls the 2 calls.

`sdx` adds the version to the table and installs it with `SDPManager::updateServerDomain`. It does not check a signature or a digest. The TV keeps the table in `/mnt/lg/cmn_data/sdp/sdx/server_addr_version.conf`, and the table stays after a restart.

The table gives the host name for each SDP service. After the installation, `sdx` sends its requests to the host names in the new table. For these requests, `sdx` uses its usual certificate checks. The attacker passes the checks with a public certificate for a domain that the attacker owns.

## Attack requirements

The attacker must answer DNS for the TV or be on the network path between the TV and the SDP servers. The attacker must also have one of these conditions:

- The attacker answers the `initservices` request and selects the URL and the version. [LGTV-2026-0001](../LGTV-2026-0001-sdx-skips-tls-certificate-checks-until-an/README.md) gives this condition on webOS TV 10.x and 11.2.0 when the TV starts. On webOS TV 8.3.1, `sdx` does not check the certificate for an `initservices` request without an authorization header.
- LG increases the table version in its own reply. The attacker then answers only for the host name in the table URL.

To continue the attack after the usual checks start, the attacker needs a domain and a public certificate for it. The attacker needs no account on the TV, and the user does nothing.

## Impact

The attacker selects the servers for all SDP requests of the TV. The attacker reads these requests, which include the access token and the device identifier. The attacker also writes the replies, which other services on the TV use for configuration and application data.

The effect continues when the TV moves to a different network, because the TV keeps the table. A table from LG with a lower version does not replace it. The attack does not stop a service on the TV.

## CVSS rationale

### CVSS v3.1

- `AV:N`: The attacker intercepts an HTTPS connection from the TV to a server on the internet.
- `AC:H`: The attacker must get a DNS or on-path position at the time when `sdx` gets a new table.
- `PR:N`: The attacker needs no account or credentials on the TV.
- `UI:N`: The user does nothing.
- `S:U`: The impact is on the SDP traffic of `sdx` on the TV.
- `C:H`: The attacker reads all SDP requests, which include the access token and the device identifier.
- `I:H`: The attacker replaces the server table and all SDP replies that the TV accepts.
- `A:N`: The attack does not stop or slow a service on the TV.

### CVSS v4.0

- `AV:N`: The attacker intercepts an HTTPS connection from the TV to a server on the internet.
- `AC:L`: The attacker defeats no protection. The table download has no certificate check and no signature check.
- `AT:P`: The attacker must have a DNS or on-path position, and `sdx` must receive a higher table version.
- `PR:N`: The attacker needs no account or credentials on the TV.
- `UI:N`: The user does nothing.
- `VC:H`: The attacker reads all SDP requests, which include the access token and the device identifier.
- `VI:H`: The attacker replaces the server table and all SDP replies that the TV accepts.
- `VA:N`: The attack does not stop or slow a service on the TV.
- `SC:N`: The attack does not read data from a system other than the TV.
- `SI:N`: The attack does not change data on a system other than the TV.
- `SA:N`: The attack does not stop a service on a system other than the TV.

## Proof of concept

`poc/domaintable_tls_probe.py` is an HTTPS server for the attacker host. It answers the SDP requests, gives the table URL to the TV and serves a table. The certificate for the table host is self-signed and has the wrong name. The directory `poc/tables` contains the table format of each build.

The PoC has 2 runs. The first run installs a table that moves each SDP host name to your domain. In the second run, `sdx` rejects a bad certificate on its usual requests. It accepts the same certificate for the table.

### Requirements

- An attacker host with Python 3.8 or later and the `openssl` command. The PoC uses only the standard library.
- Permission to listen on TCP port 443 on the attacker host.
- A resolver that you control and that the target TV uses for DNS.
- A domain that you own, written here as `<HIJACK_DOMAIN>`.
- A public certificate for `<HIJACK_DOMAIN>`, `*.<HIJACK_DOMAIN>` and `*.tv.<HIJACK_DOMAIN>`.
- A host name for the table, written here as `<TABLE_HOST>`. It must not be below `<HIJACK_DOMAIN>`.

The installed table stays on the TV after the test. The TV then has no connection to the LG services. To restore the TV, you need root access to replace the table file. Use a TV that you can restore.

### Usage

1. Run `python3 poc/domaintable_tls_probe.py --self-test` to check the PoC offline.
2. Start the first run on the attacker host:

   ```
   sudo python3 poc/domaintable_tls_probe.py --build 10.3.1 --mode inject \
     --hijack-host <HIJACK_DOMAIN> --hijack-cert fullchain.pem --hijack-key privkey.pem \
     --table-host <TABLE_HOST> --out run1
   ```

3. In your resolver, point `<TABLE_HOST>` and the names in `run1/hosts.txt` to `<ATTACKER_IP>`.
4. Point the SDP host of the TV to `<ATTACKER_IP>`.
5. Turn the target TV off and then on.
6. Wait for the `[tabl]` line and a `[hit ]` line, then stop the PoC with Ctrl+C.
7. Start the second run with `--mode verified --claimed-version 199999999 --out run2` and the other options of step 2.
8. Turn the target TV off and then on.
9. Wait for a `[hit ]` line after the `[tabl]` line, then stop the PoC with Ctrl+C.

The SDP host in step 4 starts with the country code of the TV. It is `<CC>.nextlgsdp.com` on webOS TV 10.x, `<CC>.lgtvsdp.com` on 8.3.1 and `<CC>.tv.wiselg.com` on 11.2.0. Use `--build 8.3.1` or `--build 11.2.0` for those versions. Use `--country` if the country code is not `US`.

### Expected result

In the first run, the `[tabl]` line shows that the TV gets the table over the bad certificate. The result can be `NOT-SEPARATED`, because `sdx` checks no certificates until it sets its clock.

The second run shows these lines in this order:

- `[auth]`: The TV sends an authentication request to a host of your domain. The reply sets the clock.
- `[cany] REJECTED`: The TV rejects the bad certificate on a usual SDP request.
- `[vini]`: The TV gets the new table URL and version over the public certificate.
- `[tabl]` with `cert=bad`: The TV gets the table over the bad certificate.
- `[hit ]`: The TV sends a request to a host that the new table names.
- `[sum] PASS`: The TV did all the steps. The exit status is 0.

The PoC writes the same lines to `events.log` and the result to `result.json` in the `--out` directory.

### Verification only

This step is for verification only. The attack does not need it.

With root access to the TV, read `/mnt/lg/cmn_data/sdp/sdx/server_addr_version.conf`. The file contains the host names of your domain and the version from `--claimed-version`.

## Mitigation

No fixed version is known.

The vendor can turn on the certificate check and the host name check for the table download. The vendor can also sign the table and check the signature before the installation.

Users cannot turn off the SDP client. Users can connect the TV to networks and routers that they trust.

## References

- https://cwe.mitre.org/data/definitions/295.html
