# CDN Certificate Deploy

[中文](README.zh-CN.md)

CDN certificate deployment plugin for Nginx UI. Through the `cert.deploy` capability, Nginx UI hands the certificate, private key, and certificate chain to the plugin, which pushes them to the accelerated domains of the selected CDN provider.

## Features

- `cert.deploy` integration: Nginx UI starts the plugin process and calls `deploy.push` when a bound certificate is issued, renewed, or deployed manually.
- 10 deployment targets: Aliyun, Tencent Cloud, Huawei Cloud, Baidu AI Cloud, Volcengine, Qiniu, UCloud, Cloudflare, Bunny, and Fastly CDN.
- 1–100 accelerated domains per target, separated by newlines, commas, semicolons, ideographic commas, spaces, or tabs; entries are lowercased and deduplicated.
- Pre-push validation that the certificate and private key match and that the leaf certificate DNS SAN covers every configured domain.
- Dry run: calls read-only APIs to verify credentials and domains without writing any CDN configuration.
- Idempotent retry: a retry pushes the whole domain list again; domains already using the same certificate still return success.
- Certificate, private key, and credentials are handled only in the deployment process memory; they are never written to disk or plugin KV storage.

## Supported providers

| Target code | Provider | Required fields | Optional fields | Notes |
| --- | --- | --- | --- | --- |
| `aliyun-cdn` | Aliyun CDN | `access_key_id`, `access_key_secret` | `cert_region` | Domestic sites default to `cn-hangzhou`; international sites use `ap-southeast-1`. |
| `tencent-cdn` | Tencent Cloud CDN | `secret_id`, `secret_key` | — | Uses the Tencent Cloud CDN certificate API. |
| `huawei-cdn` | Huawei Cloud CDN | `access_key_id`, `access_key_secret` | `enterprise_project_id` | Some accounts require an RSA private key in PEM format; rejected chains or keys return `CDN.0414`. |
| `baidu-cdn` | Baidu AI Cloud CDN | `access_key_id`, `secret_access_key` | — | Uses the Baidu AI Cloud CDN certificate API. |
| `volcengine-cdn` | Volcengine CDN | `access_key_id`, `secret_access_key` | — | Uploads with `Source=cdn_cert_hosting`, then deploys the certificate by domain. |
| `qiniu-cdn` | Qiniu CDN | `access_key`, `secret_key` | — | Certificate upload uses `fusion.qiniuapi.com`; domain binding uses `api.qiniu.com`. |
| `ucloud-cdn` | UCloud CDN | `public_key`, `private_key` | `project_id` | Reads all domains through `GetUcdnDomainInfoList`, paging by `PageIndex` starting at 1. |
| `cloudflare-cdn` | Cloudflare CDN | `api_token`, `zone_id` | — | Zone custom certificates require a Business or Enterprise plan. |
| `bunny-cdn` | Bunny CDN | `api_key`, `pull_zone_id` | — | Each target specifies one numeric Pull Zone ID. |
| `fastly-cdn` | Fastly CDN | `api_token` | `tls_configuration_id` | The token needs TLS management permission; when the TLS Configuration ID is empty, the default TLS configuration is used. |

Run a dry run on a test domain before a real push for every target, and verify the result in the provider console.

## How it works

1. When Nginx UI issues, renews, or manually deploys a certificate, it starts the plugin process according to the target binding and calls `deploy.push`.
2. The plugin parses the target configuration and validates that the certificate and private key match and that the certificate covers every domain. This step does not use the network.
3. The provider adapter signs requests with its own protocol, calls the CDN API to upload the certificate, queries domain status, and binds the HTTPS configuration. A dry run calls only read-only query APIs; a real push writes.
4. Domains are processed serially in the configured order. The first failure stops the run and returns `-32003` (`InvalidConfig`) with `entry N of M`; later domains are not processed.
5. Nginx UI retries a failed automatic deployment after 30 seconds, 2 minutes, and 10 minutes; a manual on-demand deployment runs only once. A single CDN API request times out after 30 seconds, and one `deploy.push` call times out after 4 minutes, below the 5-minute wait in Nginx UI.
6. Success, dry-run, and error messages contain only domain counts, expiry time, provider public status, and RequestId. Logs go to stderr and omit domains, credentials, private keys, and certificate contents.

## Installation

### Unsigned package (DeveloperMode required)

Nginx UI rejects unsigned packages by default, so install them only on test or controlled instances:

1. Open **Preferences > Plugins > Developer Mode**.
2. Open **Plugins > Install plugin** and upload `io.github.limuhua.cdn-cert-2.1.0.tar.gz`.
3. Review the permission list and approve `cert.deploy` and `network`.
4. Enable the plugin after installation.

The command line is also supported:

```bash
nginx-ui plugin install ./release/io.github.limuhua.cdn-cert-2.1.0.tar.gz --enable --approve-permissions
```

### Signed package (community trust)

To install a signed package, first add the line starting with `RW` from `keys/primary.pub` to **Preferences > Plugins > Trusted Publishers**, or configure the `[plugin]` section of `app.ini`:

```ini
[plugin]
TrustedPublicKeys = <RW...> LiMuhua
AllowCommunityPlugins = true
```

The signed package then installs as a trusted community publisher without DeveloperMode:

```bash
nginx-ui plugin install ./release/signed/io.github.limuhua.cdn-cert-2.1.0.tar.gz --enable --approve-permissions
```

An invalid signature, such as a modified package, is always rejected; DeveloperMode does not accept it either.

## Configuration

### Common domain rules

`cdn_domain` is the only multi-line field, and the rules are the same for all 10 targets:

- Entries are split on newlines, carriage returns, ASCII comma `,`, semicolon `;`, space, tab, full-width comma `，`, full-width semicolon `；`, and ideographic comma `、`.
- Entries are lowercased; leading and trailing whitespace and a trailing dot are removed; duplicate entries keep only their first position.
- 1–100 domains are required; only hostnames are accepted, not IP literals.
- Each entry must be a bare hostname such as `cdn.example.com`; no scheme, path, port, wildcard, or brackets.
- Before a push, the leaf certificate DNS SAN must exactly match each domain or be covered by a single-level wildcard. `*.example.com` covers `cdn.example.com`, but not bare `example.com` or `a.b.example.com`.
- If any entry fails, the plugin returns `-32003` with field `cdn_domain` and a message containing `entry N of M`; the domain value is not echoed.

The Nginx UI host renders a `textarea` with a fixed 4 rows, and the plugin manifest has no `rows` or dynamic list field type. This plugin therefore provides one multi-line text box and no per-row add/remove buttons. Enter the domains into that field using any of the separators above.

### Target credentials

The provider table above lists the required and optional fields for every target. `secret: true` fields are encrypted and masked by Nginx UI; the plugin receives the decrypted strings.

`cert_region` is used only by Aliyun CDN: empty or `cn-hangzhou` uses the domestic endpoint `cdn.aliyuncs.com`; `ap-southeast-1` uses the international endpoint `cdn.ap-southeast-1.aliyuncs.com`. Do not mix domestic and international endpoints.

## Permissions

The plugin requests only the following two permissions. The reasons are also recorded in `permission_reasons` in `plugin.json` and displayed by Nginx UI during installation:

| Permission | Purpose |
| --- | --- |
| `cert.deploy` | Nginx UI passes the certificate, private key, and certificate chain to the plugin during deployment; the plugin cannot work without this permission. |
| `network` | The plugin calls the API of the selected CDN provider to bind the certificate to the accelerated domains. |

`network_hosts` declares all 12 endpoints:

```text
cdn.aliyuncs.com
cdn.ap-southeast-1.aliyuncs.com
cdn.tencentcloudapi.com
cdn.myhuaweicloud.com
api.cloudflare.com
cdn.baidubce.com
cdn.volcengineapi.com
fusion.qiniuapi.com
api.qiniu.com
api.bunny.net
api.ucloud.cn
api.fastly.com
```

Nginx UI does not enforce network restrictions on plugins; `network_hosts` only shows the hosts the plugin intends to reach. Installing a plugin is equivalent to trusting its publisher; evaluate it together with the security notes.

## Supported platforms

| Platform key | File | Notes |
| --- | --- | --- |
| `linux-amd64` | `dist/linux-amd64/aliyun-cdn-cert` | Common x86_64 Linux servers. |
| `linux-arm64` | `dist/linux-arm64/aliyun-cdn-cert` | ARM64 Linux servers and some container environments. |
| `windows-amd64` | `dist/windows-amd64/aliyun-cdn-cert.exe` | Nginx UI on Windows x64. |
| `darwin-arm64` | `dist/darwin-arm64/aliyun-cdn-cert` | Apple Silicon macOS. |

All four executables are static binaries built with `CGO_ENABLED=0`, and their paths match `server.executables` in `plugin.json`. Nginx UI sets the executable bits when it installs the plugin package.

## Quick start

1. Select **Aliyun CDN** (the first entry in the default list) on the certificate deployment target page.
2. Enter the Aliyun AccessKey ID, AccessKey Secret, and `cdn_domain`; for an international account, also set `cert_region=ap-southeast-1`.
3. Save the target, then bind it to a certificate or to all certificates.
4. Click **Dry run** first and confirm that the credentials work and that every domain is already added to Aliyun CDN.
5. After the dry run passes, run a real push and confirm in the Aliyun CDN console that the HTTPS certificate has been updated.

The steps are the same for other targets; only the credential fields and target type differ. Always run a dry run and check the provider console first.

## Verification

### Dry run

A dry run calls only read-only APIs. On success it returns a message such as:

```text
Dry run: Aliyun CDN credentials and 3 CDN domains verified; would upload the certificate (expires 2027-01-01T00:00:00Z) with SSL enabled; current SSL status is off; current domain status is online. No changes were made (RequestId: ...).
```

### Real push

A successful real push message contains only the domain count, expiry time, and RequestId, for example:

```text
Certificate deployed to 3 CDN domains on the Aliyun CDN target with SSL enabled; expires 2027-01-01T00:00:00Z; RequestId: ...
```

Messages and logs never contain domains, certificate names, AccessKey values, private keys, or configuration values.

### Console and external checks

1. In the provider CDN console, check that each domain has HTTPS enabled and serves the expected certificate.
2. Verify any domain externally:

```bash
openssl s_client -servername cdn.example.com -connect cdn.example.com:443 </dev/null \
  | openssl x509 -noout -subject -issuer -dates
```

## Troubleshooting

| Symptom / error | Cause and resolution |
| --- | --- |
| `-32003` with a credential field such as `access_key_id`, `secret_id`, or `api_token` | The credential is empty, malformed, disabled, or the account lacks the required CDN permission. Check the key status and the least-privilege policy. |
| `-32003` with a secret field such as `access_key_secret` | The secret is incorrect, or clock skew on the server breaks request signing. Verify the secret and keep the system time synchronized with NTP. |
| `-32003` with field `cdn_domain` | The list is empty, longer than 100 entries, or an entry is invalid: an IP literal, scheme, path, wildcard, or brackets. The domain may not be added to the CDN or may not have HTTPS enabled, or the leaf certificate SAN may not cover the entry. The message includes `entry N of M` and does not echo the domain value. |
| `-32003` with field `cert_region` | Aliyun CDN accepts only empty, `cn-hangzhou`, or `ap-southeast-1`; do not mix domestic and international endpoints. |
| `-32000` | Network, proxy, rate limit, timeout, or provider internal error. The message keeps only the sanitized provider error code and HTTP status. A single API request times out after 30 seconds, and one push times out after 4 minutes. Check outbound network access and proxy settings. |
| `Invalid params` (`-32602`) | The certificate and private key do not match, the PEM is empty or unparsable, or the target type is not registered in the plugin. Reissue or reselect the certificate and retry. |
| No CDN target appears in the UI | The plugin is not enabled, the `cert.deploy` permission is not approved, or the Nginx UI version is older than 3.0.0. |
| Cloudflare custom certificate fails | The Zone plan is not Business or Enterprise; upgrade the plan or use another target. |
| Huawei `CDN.0414` | Huawei Cloud rejected the certificate chain or private key format. Some accounts require an RSA private key in PEM format; convert the key and retry, and confirm the chain is complete. |
| Fastly returns `401` or `403` | The API token lacks TLS management permission; issue a token with TLS management access or use another target. |
| Dry run succeeds but a real push fails | The dry run validates only credentials and domain existence. A real push also requires the provider to accept the certificate chain, private key, and certificate content. Serial processing stops at the first failing domain; inspect the returned provider error code. |

## Security and least privilege

For Aliyun, create a dedicated RAM user that is granted only the two actions this plugin uses. Do not use the primary account AccessKey or `AdministratorAccess`:

```json
{
  "Version": "1",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": [
        "cdn:DescribeCdnDomainDetail",
        "cdn:SetCdnDomainSSLCertificate"
      ],
      "Resource": "acs:cdn:*:*"
    }
  ]
}
```

Adjust the policy for your account and region, and confirm the current action names in the RAM console. Other providers follow the same least-privilege rule: grant only the scope needed to query domains and update HTTPS or certificate settings. For example, grant a Cloudflare token only custom-certificate edit access to the relevant Zone, not a global API Key or administrator access.

- Secrets are encrypted by Nginx UI; the plugin process uses the decrypted values in memory only and does not write them to disk, logs, or plugin KV storage.
- `cert.deploy` gives the plugin access to the certificate private key. Restrict access to the Nginx UI configuration directory, backups, and the host.
- Install plugins only from trusted sources, preferably signed packages.

## Build

Requirements:

- Go >= 1.27.1 (required by plugin SDK `v0.1.2`).
- bash, tar, and `sha256sum`; when `sha256sum` is unavailable on macOS, `scripts/pack.sh` falls back to `shasum -a 256`.
- Network access for the first build to download Go modules; versions are locked in `go.mod` and `go.sum`.

Build all four platforms:

```bash
bash scripts/build.sh
```

The script cross-compiles with `CGO_ENABLED=0` and the flags `-trimpath`, `-buildvcs=false`, `-gcflags=all=-l`, and `-ldflags "-s -w -buildid="`, writing to:

```text
dist/linux-amd64/aliyun-cdn-cert
dist/linux-arm64/aliyun-cdn-cert
dist/windows-amd64/aliyun-cdn-cert.exe
dist/darwin-arm64/aliyun-cdn-cert
```

Set `GO` to override the Go executable, for example `GO=/path/to/go bash scripts/build.sh`.

Package:

```bash
bash scripts/pack.sh
```

The script reads `id` and `version` from `plugin.json`, assembles `package/` with `plugin.json`, `README.md`, `README.zh-CN.md`, `LICENSE`, and `dist/` at the root, and produces:

```text
release/io.github.limuhua.cdn-cert-2.1.0.tar.gz
release/io.github.limuhua.cdn-cert-2.1.0.tar.gz.sha256
```

The tar archive uses an explicit file list and contains no `./` prefixes, absolute paths, `..`, symlinks, or hard links. The unsigned package contains 13 entries.

Sign:

```bash
KEY_DIR=/path/outside/repo SIGNER_DIR=/path/outside/repo bash scripts/sign.sh
```

`KEY_DIR` must be outside the repository and contain `signing.key`; `SIGNER_DIR` defaults to `KEY_DIR` and must contain `plugin.signer` and `plugin.signer.minisig`. `scripts/sign.sh` first checks that the trusted comment of `plugin.signer.minisig` contains `signer:<id>` for the current manifest and fails on a mismatch; it then runs `nginx-ui plugin pack` to produce:

```text
release/signed/io.github.limuhua.cdn-cert-2.1.0.tar.gz
release/signed/io.github.limuhua.cdn-cert-2.1.0.tar.gz.sha256
```

The signed package contains 17 entries (the extra files are `plugin.signer`, `plugin.signer.minisig`, `plugin.sums`, and `plugin.sums.minisig`). Private keys must be stored outside the repository and never committed or published; `keys/README.md` documents key certification, re-certification commands, and the `primary.pub` trust anchor. Set `NGINX_UI` to override the nginx-ui executable.

## License

AGPL-3.0, copyright LiMuhua 2026. See `LICENSE` in the package root.
