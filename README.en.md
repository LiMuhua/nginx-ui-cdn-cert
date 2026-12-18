# CDN Certificate Deploy

[中文](README.md)

CDN certificate deployment plugin for Nginx UI. Through the `cert.deploy` capability, Nginx UI hands the certificate, private key, and certificate chain to the plugin, which pushes them to the accelerated domains of the selected CDN provider.

Current version `1.1.4` ships signed packages only and requires Nginx UI ≥ 3.2.0.

## Features

- `cert.deploy` integration: Nginx UI starts the plugin process and calls `deploy.push` when a bound certificate is issued, renewed, or deployed manually.
- 10 deployment targets: Aliyun, Cloudflare, Tencent Cloud, Baidu AI Cloud, Volcengine, Qiniu, UCloud, Bunny, Fastly, and Huawei Cloud CDN.
- 1–100 domain entries per target. All 10 `cdn_domain` fields use the host `list` control and store the value as a JSON array; legacy textarea values with separators still parse, and entries are lowercased and deduplicated.
- Aliyun CDN wildcard entries: an entry may use one leading `*.` label. Before deployment the plugin lists the account's CDN domains with `DescribeUserDomains`, expands the entry to the matching normal-status domains, and updates each domain. Success messages and logs report the actual expanded count N.
- Save-time SAN validation: when the target is bound to a specific certificate (`cert_id != 0`) and the host provides certificate context, `deploy.validate` checks that the certificate SAN covers the configured domains; no network access and no private-key check. Skipped when `cert_id = 0` or no context is provided.
- Push-time validation still proves that the certificate and private key match and that the leaf certificate DNS SAN covers every actual domain (Aliyun wildcards are expanded first).
- Dry run: calls read-only APIs to verify credentials and domains without writing any CDN configuration.
- Idempotent retry: a retry pushes the whole domain list again; domains already using the same certificate still return success.
- Certificate, private key, and credentials are handled only in the deployment process memory; they are never written to disk or plugin KV storage.
- UI text covers 15 languages (English msgid plus 14 non-English PO files); validation error details follow the host locale, while dry-run/success messages and stderr logs stay English.

## Supported providers

| Target code | Provider | Required fields | Optional fields | Notes |
| --- | --- | --- | --- | --- |
| `aliyun-cdn` | Aliyun CDN | `access_key_id`, `access_key_secret` | `cert_region` | Domestic sites default to `cn-hangzhou`; international sites use `ap-southeast-1`. Supports one leading `*.` wildcard per entry, expanded via `DescribeUserDomains` before deployment; exact-only lists do not call that API. |
| `cloudflare-cdn` | Cloudflare CDN | `api_token`, `zone_id` | — | Zone custom certificates require a Business or Enterprise plan. |
| `tencent-cdn` | Tencent Cloud CDN | `secret_id`, `secret_key` | — | Uses the Tencent Cloud CDN certificate API. |
| `baidu-cdn` | Baidu AI Cloud CDN | `access_key_id`, `secret_access_key` | — | Uses the Baidu AI Cloud CDN certificate API. |
| `volcengine-cdn` | Volcengine CDN | `access_key_id`, `secret_access_key` | — | Uploads with `Source=cdn_cert_hosting`, then deploys the certificate by domain. CDN certificate hosting must first be enabled for the account through a support ticket; without it, a real push fails. |
| `qiniu-cdn` | Qiniu CDN | `access_key`, `secret_key` | — | Certificate upload uses `fusion.qiniuapi.com`; domain binding uses `api.qiniu.com`. |
| `ucloud-cdn` | UCloud CDN | `public_key`, `private_key` | `project_id` | Reads all domains through `GetUcdnDomainInfoList`, paging by `PageIndex` starting at 1. |
| `bunny-cdn` | Bunny CDN | `api_key`, `pull_zone_id` | — | Each target specifies one numeric Pull Zone ID. Every configured hostname must already be attached to the pull zone; the plugin only uploads and binds the certificate and never adds hostnames. |
| `fastly-cdn` | Fastly CDN | `api_token` | `tls_configuration_id` | The token needs TLS management permission; when the TLS Configuration ID is empty, the default TLS configuration is used. |
| `huawei-cdn` | Huawei Cloud CDN | `access_key_id`, `access_key_secret` | `enterprise_project_id` | `CDN.0414` means the private key format is not RSA; Huawei Cloud supports only RSA private keys. Certificate-chain problems return other `CDN.04xx` codes; the plugin maps `CDN.0402`–`CDN.0414` uniformly to `-32602`. |

Run a dry run on a test domain before a real push for every target, and verify the result in the provider console.

## How it works

1. When a deployment target is saved, the host calls `deploy.validate`. If the target is bound to a specific certificate (`cert_id != 0`), the host includes optional certificate context (name, SAN domains, certificate PEM, expiry date, but no private key); the plugin checks locally that the certificate SAN covers the configured domains, without network access and without inspecting the private key. `cert_id = 0` (bound to all certificates) or no host context skips this save-time SAN check.
2. When Nginx UI issues, renews, or manually deploys a certificate, it starts the plugin process according to the target binding and calls `deploy.push`.
3. The plugin parses the target configuration. If an Aliyun wildcard entry is present, it first lists the account's CDN domains with `DescribeUserDomains` and expands the entry; an exact-only configuration skips this network call. It then validates that the certificate and private key match and that the certificate covers every actual domain; this validation does not use the network.
4. The provider adapter signs requests with its own protocol, calls the CDN API to upload the certificate, queries domain status, and binds the HTTPS configuration. The plugin never creates, attaches or removes domains or hostnames on the provider side. A dry run calls only read-only query APIs; a real push writes.
5. Domains are processed serially in the configured order; the first failure stops the run and later domains are not processed. Configuration and CDN-domain failures return `-32003` (`InvalidConfig`); network and provider 5xx failures return `-32000` (`Internal`); invalid or mismatched certificate/private-key material, or an unknown target, returns `-32602` (`InvalidParams`). A `-32003` error on `cdn_domain` includes `entry N of M` when the failure concerns a specific entry; an expansion over 100 domains reports only the produced count and the 100-domain limit.
6. Nginx UI retries a failed automatic deployment after 30 seconds, 2 minutes, and 10 minutes; a manual on-demand deployment runs only once. A single CDN API request times out after 30 seconds, and one `deploy.push` call times out after 4 minutes, below the 5-minute wait in Nginx UI.
7. Success and dry-run messages contain only domain counts, expiry time, provider public status, and RequestId. Error messages may additionally contain the invalid field name, `entry N of M`, and the sanitized provider error code or HTTP status. Messages and logs never contain domains, credentials, private keys, or certificate contents; logs go to stderr.

## Installation

`1.1.4` ships signed packages only; no unsigned package is provided. It requires Nginx UI ≥ 3.2.0 (`min_nginx_ui_version` in the manifest).

First add the line starting with `RW` from `keys/primary.pub` to **Preferences > Plugins > Trusted Publishers**, or configure the `[plugin]` section of `app.ini`:

```ini
[plugin]
TrustedPublicKeys = <RW...> LiMuhua
AllowCommunityPlugins = true
```

The signed package then installs as a trusted community publisher without DeveloperMode:

```bash
nginx-ui plugin install ./release/signed/io.github.limuhua.cdn-cert-1.1.4.tar.gz --enable --approve-permissions
```

In the UI, open **Plugins > Install plugin** and upload the same `release/signed/io.github.limuhua.cdn-cert-1.1.4.tar.gz`; review and approve `cert.deploy` and `network`, then enable the plugin.

An invalid signature, such as a modified package, is always rejected; DeveloperMode does not accept it either.

The old `1.1.3`, `1.1.2` and `1.1.1` signed packages remain in `release/signed/` for rollback only, with the same package structure and entry counts as `1.1.4`. The old `1.0.0` packages remain in `release/` and `release/signed/` for rollback only: 17 entries unsigned, 22 entries signed (`plugin.sums` has 13 lines), without localization files, the `list` control, or save-time SAN validation. New releases no longer publish unsigned packages.

## Configuration

### Common domain rules

`cdn_domain` uses the host `list` control: each entry is one domain, and the stored value is a JSON array string. The exact-entry rules are the same for all 10 targets; wildcard entries are accepted only by Aliyun CDN:

- Add and remove entries in the **CDN domains** list; 1–100 entries are required; only hostnames are accepted, not IP literals.
- Legacy textarea values still parse: after trimming surrounding whitespace, when the value does not start with `[`, entries are split on newlines, carriage returns, ASCII comma `,`, semicolon `;`, space, tab, full-width comma `，`, full-width semicolon `；`, and ideographic comma `、`; when it starts with `[`, it is parsed as a JSON array and not split on separators.
- Entries are lowercased; leading and trailing whitespace and a trailing dot are removed; duplicate entries keep only their first position.
- Exact entries must be bare hostnames such as `cdn.example.com`; no scheme, path, port, wildcard, or brackets.
- Only `aliyun-cdn` accepts wildcards, and only as one leading `*.` label in an entry, such as `*.example.com`. The base must be a legal bare hostname with at least two labels. Bare `*`, multiple wildcards, a wildcard in any other label, and a one-label base such as `*.com` are rejected. The other nine targets reject wildcard entries.
- The Aliyun wildcard is expanded before deployment: the plugin calls `DescribeUserDomains` to list the account's CDN domains and replaces the entry with the matching hostnames. Only normal-status domains are returned; domains under review, review failed, or configuration failed are skipped until they are fixed in the console. A wildcard that matches no domain returns `-32003` with field `cdn_domain`.
- Expansion must produce at most 100 actual domains. A configuration without any wildcard never calls `DescribeUserDomains` and keeps the exact-entry behavior unchanged.
- At push time, the leaf certificate DNS SAN must exactly match each actual domain or cover it with a single-level wildcard. `*.example.com` covers `cdn.example.com`, but not bare `example.com` or `a.b.example.com`.
- When a per-domain push or dry-run call fails with a `cdn_domain` error, the plugin returns `-32003` and the message contains `entry N of M`; the domain value is not echoed. For an expanded wildcard, this per-domain failure counts entries in the expanded list (`expanded entry N of M`) and also names the original wildcard as `expanded from wildcard entry N of M`. A certificate SAN validation failure reports only `entry N of M` over the expanded list, and an expansion over 100 domains reports only the produced count and the 100-domain limit; neither names the original wildcard entry.

### Save-time vs push-time SAN validation

At save time:

- Runs only when the target is bound to a specific certificate (`cert_id != 0`) and the host provides certificate context (name, SAN domains, certificate PEM, expiry date, no private key).
- Exact entries must be covered by an exact leaf DNS SAN or by a single-level wildcard.
- A configured `*.example.com` wildcard entry requires the certificate to contain the same `*.example.com` DNS SAN.
- Validation is local: no network access, no private-key read, no certificate-chain check. The error field is `cdn_domain` and the save operation fails directly.
- `cert_id = 0` (bound to all certificates) or no host context skips save-time SAN validation; required fields and domain format are still checked by the plugin.

At push time:

- Aliyun wildcards are expanded first; the certificate must pair with the private key and the leaf SAN must cover every actual domain.
- Passing save-time validation does not guarantee a successful push: the push re-checks the key pair and the SAN against the final actual domains.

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

Wildcard expansion uses the existing Aliyun endpoints. The plugin requests no additional permission for it, and `network_hosts` remains the 12 endpoints above.

## Supported platforms

| Platform key | File | Notes |
| --- | --- | --- |
| `linux-amd64` | `dist/linux-amd64/cdn-cert` | Common x86_64 Linux servers. |
| `linux-arm64` | `dist/linux-arm64/cdn-cert` | ARM64 Linux servers and some container environments. |
| `windows-amd64` | `dist/windows-amd64/cdn-cert.exe` | Nginx UI on Windows x64. |
| `darwin-arm64` | `dist/darwin-arm64/cdn-cert` | Apple Silicon macOS. |

All four executables are static binaries built with `CGO_ENABLED=0`, and their paths match `server.executables` in `plugin.json`. Nginx UI sets the executable bits when it installs the plugin package.

## Localization

Plugin text covers 15 languages: English as the source (msgid), plus 14 non-English translations: `zh_CN`, `zh_TW`, `fr_FR`, `es`, `de_DE`, `ru_RU`, `vi_VN`, `ko_KR`, `tr_TR`, `ar`, `uk_UA`, `ja_JP`, `pt_PT`, and `it_IT`.

- The 14 translation files live in `locales/<locale>.po`; the manifest points at the directory with `content.locales = "locales"`.
- Localization covers target names, field `display_name` / `help_text`, and the plugin name, description, and permission reasons in the manifest `i18n`; missing languages fall back to English.
- `deploy.validate` / `deploy.push` requests carry the host UI `Locale` (for example `zh_CN`); the plugin translates only two fixed 55204 details: a missing CDN domain, and a certificate SAN that does not cover entry N of M. Codes match exactly; empty, unknown or unsupported values (including `zh-CN`) fall back to English.
- Dry-run/success messages, provider API/network errors, other dynamic errors, and stderr logs remain English; host template text is never translated by the plugin.

## Quick start

1. Select **Aliyun CDN** (the first entry in the default list) on the certificate deployment target page.
2. Enter the Aliyun AccessKey ID and AccessKey Secret, and add domains one by one in the **CDN domains** list; for an international account, also set `cert_region=ap-southeast-1`.
3. Select a specific certificate or "all certificates" on the target, then save. With a specific certificate, saving checks whether the certificate SAN covers the domains; `cert_id = 0` (all certificates) skips the save-time SAN check.
4. Click **Dry run** first and confirm that the credentials work and that every domain is already added to Aliyun CDN.
5. After the dry run passes, run a real push and confirm in the Aliyun CDN console that the HTTPS certificate has been updated.

The steps are the same for other targets; only the credential fields and target type differ. Always run a dry run and check the provider console first.

## Verification

### Dry run

A dry run calls only read-only APIs. On success it returns a message such as (success messages are English):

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
| `-32003` with field `cdn_domain` (push or dry run) | The list is empty, longer than 100 entries, or an entry is invalid: an IP literal, scheme, path, wildcard on a target other than Aliyun, malformed Aliyun wildcard, or brackets. The domain may not be added to the CDN or may not have HTTPS enabled, or the leaf certificate SAN may not cover the entry. When the failure concerns a specific entry, the message includes `entry N of M` and does not echo the domain value. |
| Bunny reports `pull zone does not contain this CDN domain` | The configured hostname is not attached to the pull zone yet. The plugin only uploads and binds certificates and never adds hostnames; add the hostname in the Bunny CDN console, then deploy again. |
| `-32003` with field `cdn_domain` when saving the target | The bound specific certificate SAN does not cover a domain, or a wildcard entry lacks the same wildcard SAN. Check the certificate SAN, or bind the target to all certificates (`cert_id = 0`). Save-time validation uses no network and does not inspect the private key. |
| `-32003` with field `access_key_id` on an Aliyun wildcard target | The RAM policy lacks `cdn:DescribeUserDomains`, so wildcard expansion cannot list the account's domains. Add the action from Provider permissions. An exact-only domain list does not call this API and does not need the action. |
| `-32003` with field `cdn_domain` on an Aliyun wildcard target | The wildcard matched no normal-status CDN domain, or expansion produced more than 100 actual domains. Check the base domain and account, reduce the wildcard scope, or wait until newly added domains reach normal status. A zero-match message names the wildcard entry and never echoes a domain; an over-limit message reports only the produced count and the 100-domain limit. |
| An expected Aliyun domain is not covered by a wildcard | Domains under review, review failed, or configuration failed are not returned by `DescribeUserDomains`. Fix the domain status in the CDN console first, then run the deployment again. |
| `-32003` with field `cert_region` | Aliyun CDN accepts only empty, `cn-hangzhou`, or `ap-southeast-1`; do not mix domestic and international endpoints. |
| `-32000` | Network, proxy, rate limit, timeout, or provider internal error. The message may include the sanitized provider error code or HTTP status; timeout and cancellation messages carry no code or status. A single API request times out after 30 seconds, and one push times out after 4 minutes. Check outbound network access and proxy settings. |
| `Invalid params` (`-32602`) | The certificate and private key do not match, the PEM is empty or unparsable, or the target type is not registered in the plugin. Reissue or reselect the certificate and retry. |
| No CDN target appears in the UI | The plugin is not enabled, the `cert.deploy` permission is not approved, or the Nginx UI version is older than 3.2.0 (`min_nginx_ui_version`). |
| Saving fails with only "Failed to save data" | Nginx UI 3.0.9 lets the toast overwrite the plugin's detailed error; 3.1.0+ fixes it, so upgrade. Only 3.0.9 needs `patches/nginx-ui-3.0.9-plugin-toast.patch`. |
| UI language changed but dry-run/success messages remain English | Expected: only validation error details (missing domain, uncovered SAN) follow the `locale` of `deploy.validate` / `deploy.push`; success messages, provider errors, and logs stay English. If the details are untranslated too, confirm the host sends an exact code (for example `zh_CN`, not `zh-CN`). |
| Cloudflare custom certificate fails | The Zone plan is not Business or Enterprise; upgrade the plan or use another target. |
| Huawei `CDN.0414` | Huawei Cloud requires an RSA private key, and `CDN.0414` means the private key format is not RSA. Convert the key to RSA PEM and retry. Certificate-chain problems return other `CDN.04xx` codes; the plugin maps `CDN.0402`–`CDN.0414` uniformly to `-32602` (`InvalidParams`), so inspect the provider code in the message. |
| Volcengine real push fails during certificate upload | CDN certificate hosting (`cdn_cert_hosting`) is not enabled for the account. Submit a support ticket to enable it, then retry; a dry run can pass because it does not upload. |
| Fastly returns `401` or `403` | The API token lacks TLS management permission; issue a token with TLS management access or use another target. |
| Dry run succeeds but a real push fails | The dry run validates only credentials and domain existence. A real push also requires the provider to accept the certificate chain, private key, and certificate content. Serial processing stops at the first failing domain; inspect the returned provider error code. |

## Security and least privilege

For Aliyun, create a dedicated RAM user that is granted only the three actions this plugin uses. Do not use the primary account AccessKey or `AdministratorAccess`:

```json
{
  "Version": "1",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": [
        "cdn:DescribeUserDomains",
        "cdn:DescribeCdnDomainDetail",
        "cdn:SetCdnDomainSSLCertificate"
      ],
      "Resource": "acs:cdn:*:*:domain/*"
    }
  ]
}
```

An exact-only domain list uses only `cdn:DescribeCdnDomainDetail` and `cdn:SetCdnDomainSSLCertificate`; `cdn:DescribeUserDomains` is required only when a wildcard entry must be expanded. Adjust the policy for your account and region, and confirm the current action names in the RAM console. Other providers follow the same least-privilege rule: grant only the scope needed to query domains and update HTTPS or certificate settings; for example, grant a Cloudflare token only custom-certificate edit access to the target Zone, not a global API key or administrator access. The Provider permissions section lists the minimal actions and official references for every target.

- Secrets are encrypted by Nginx UI; the plugin process uses the decrypted values in memory only and does not write them to disk, logs, or plugin KV storage.
- `cert.deploy` gives the plugin access to the certificate private key. Restrict access to the Nginx UI configuration directory, backups, and the host.
- The `deploy.validate` certificate context sent when saving a target contains only the certificate PEM and metadata, never the private key; the plugin reads only the SAN.
- `1.1.4` ships signed packages only; install only packages signed by a trusted publisher and verify the trust anchor.

## Provider permissions

`cert.deploy` and `network` are plugin permissions. CDN provider credentials are a separate layer: grant a dedicated identity only the actions below, and verify the policy in the provider console. Read actions cover dry runs and pre-push queries; write actions upload or bind certificates.

### Aliyun CDN

| Action | Access | Purpose |
| --- | --- | --- |
| `cdn:DescribeUserDomains` | Read | Lists the account's CDN domains; used only when a wildcard entry is expanded. |
| `cdn:DescribeCdnDomainDetail` | Read | Reads domain status and the current HTTPS configuration. |
| `cdn:SetCdnDomainSSLCertificate` | Write | Uploads the certificate and enables HTTPS on a domain. |

Resource: `acs:cdn:*:*:domain/*`.

```json
{
  "Version": "1",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": [
        "cdn:DescribeUserDomains",
        "cdn:DescribeCdnDomainDetail",
        "cdn:SetCdnDomainSSLCertificate"
      ],
      "Resource": "acs:cdn:*:*:domain/*"
    }
  ]
}
```

An exact-only domain list uses only `cdn:DescribeCdnDomainDetail` and `cdn:SetCdnDomainSSLCertificate`; `cdn:DescribeUserDomains` is required only for wildcard expansion. Official references:

- [DescribeUserDomains](https://help.aliyun.com/zh/cdn/developer-reference/api-cdn-2018-05-10-describeuserdomains)
- [DescribeCdnDomainDetail](https://help.aliyun.com/zh/cdn/developer-reference/api-cdn-2018-05-10-describecdndomaindetail)
- [SetCdnDomainSSLCertificate](https://help.aliyun.com/zh/cdn/developer-reference/api-cdn-2018-05-10-setcdndomainsslcertificate)

### Cloudflare CDN

Grant the API token the Zone-level `SSL and Certificates` permission: Read for dry runs, Edit for real pushes. Limit the token to the target Zone. The token does not need Zone:Read or any Account permission. Official reference: [Create a custom certificate](https://developers.cloudflare.com/api/ssl/custom-certificates/methods/create/)

### Tencent Cloud CDN

| Action | Access | Purpose |
| --- | --- | --- |
| `cdn:DescribeDomainsConfig` | Read | Reads the domain configuration used by dry runs and by a push. |
| `cdn:UpdateDomainConfig` | Write | Updates the HTTPS certificate configuration. |

A real push reads the existing domain configuration before updating it, so credentials used for a push need both actions.

```json
{
  "version": "2.0",
  "statement": [
    {
      "effect": "Allow",
      "action": [
        "cdn:DescribeDomainsConfig",
        "cdn:UpdateDomainConfig"
      ],
      "resource": [
        "*"
      ]
    }
  ]
}
```

Official reference: [CDN console permissions](https://cloud.tencent.com/document/product/228/41867)

### Baidu AI Cloud CDN

| Permission | Access | Purpose |
| --- | --- | --- |
| `QueryDomainCerts` | Read | Lists the certificates bound to a domain. |
| `UpsertDomainCerts` | Write | Adds or replaces the certificate bound to a domain. |

For least privilege, create a custom ACL with only these two permissions. The account also provides the system policies `CdnReadAccessPolicy` (read-only), `CdnOperateAccessPolicy` (operations), and `CdnFullAccessPolicy` (full access), which are broader than this plugin needs.

ACL example:

```json
{
  "accessControlList": [
    {
      "service": "bce:cdn",
      "region": "*",
      "resource": ["domain/*"],
      "effect": "Allow",
      "permission": ["QueryDomainCerts", "UpsertDomainCerts"]
    }
  ]
}
```

For a single domain, replace `domain/*` with `domain/{domainName}`.

Official reference: [CDN certificate API permissions](https://cloud.baidu.com/doc/CDN/s/zk04vd3kw)

### Volcengine CDN

| Action | Access | Purpose |
| --- | --- | --- |
| `CDN:ListCdnDomains` | Read | Lists CDN domains and their status. |
| `CDN:AddCertificate` | Write | Uploads the certificate to CDN certificate hosting. |
| `CDN:BatchDeployCert` | Write | Binds the certificate to domains. |
| `IAM:Get*`, `IAM:List*` | Read | Required by the provider's IAM authorization path. |

Policy JSON:

```json
{
  "Statement": [
    {
      "Effect": "Allow",
      "Action": [
        "CDN:ListCdnDomains",
        "CDN:AddCertificate",
        "CDN:BatchDeployCert",
        "IAM:Get*",
        "IAM:List*"
      ],
      "Resource": [
        "*"
      ]
    }
  ]
}
```

The policy must include `IAM:Get*` and `IAM:List*`; CDN calls fail under a restricted identity without them. The requirement comes from the custom-policy page. Official references: [Volcengine system preset policies](https://www.volcengine.com/docs/information-delivery-network/system-pre-set-strategy) and [custom policies](https://www.volcengine.com/docs/information-delivery-network/user-defined-policies).

### Qiniu CDN

| Action | Access | Purpose |
| --- | --- | --- |
| `cdn/GetDomainInfo` | Read | Reads domain status and the current HTTPS protocol. |
| `cdn/UpdateHttps` | Write | Binds the certificate and enables HTTPS. |

Scope the policy with QRN resources limited to the target domains, and verify the generated QRN in the Qiniu IAM console. Certificate upload uses `POST /sslcert`; its IAM Action is not published in the official CDN action table, so the required upload permission could not be confirmed from official documentation. Confirm it in the Qiniu IAM console. Official reference: [Qiniu CDN actions](https://developer.qiniu.com/af/12493/cdn-actions)

### UCloud CDN

UCloud provides an IAM and AccessKey authorization model, but the public UCDN documentation does not list the IAM Action names or policy syntax for the calls this plugin makes (`GetUcdnDomainInfoList`, `AddCertificate`, and `UpdateUcdnDomainHttpsConfigV2`). The exact least-privilege policy could not be confirmed from official documentation. Use a dedicated least-privilege subaccount and confirm its UCDN permissions in the UCloud console before deployment. Official reference: [GetUcdnDomainInfoList](https://docs.ucloud.cn/api/ucdn-api/get_ucdn_domain_info_list)

### Bunny CDN

Create a scoped API key with `PullZone.Read` and `PullZone.Update`, and restrict the key resource to the target Pull Zone. An account API Key grants broader access and does not meet the least-privilege requirement. Official reference: [Scoped API keys](https://bunny.net/docs/api-reference/scoped-api-keys)

### Fastly CDN

Use a token with the `tls_admin` role for writes or `tls_viewer` for read-only dry runs, or a single-role token with `tls_access:true`. Token scope is `global` for write and `global:read` for read-only; the scopes `tls:read` and `tls:write` do not exist. Official references: [User API tokens](https://www.fastly.com/documentation/reference/api/auth-tokens/user/) and [Automation Tokens](https://www.fastly.com/documentation/reference/api/auth-tokens/automation/)

### Huawei Cloud CDN

| Action | Access | Purpose |
| --- | --- | --- |
| `cdn:configuration:queryDomainList` | Read | Lists CDN domains. |
| `cdn:configuration:queryDomain` | Read | Reads one domain configuration. |
| `cdn:configuration:queryDomains` | Read | Reads several domain configurations. |
| `cdn:configuration:ModifyHttpsConf` | Write | Updates the HTTPS certificate configuration. |

Custom IAM policy skeleton:

```json
{
  "Version": "1.1",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": [
        "cdn:configuration:queryDomainList",
        "cdn:configuration:queryDomain",
        "cdn:configuration:queryDomains",
        "cdn:configuration:ModifyHttpsConf"
      ],
      "Resource": [
        "cdn:*:*:*:domain/*"
      ]
    }
  ]
}
```

Official policy reference: [CDN policy authorization](https://support.huaweicloud.com/api-cdn/cdn_02_0122.html)

## Build

Requirements:

- Go >= 1.27.1 (required by `go.mod`); versions are pinned in `go.mod` and `go.sum`.
- bash, tar, and `sha256sum`; when `sha256sum` is unavailable on macOS, `scripts/pack.sh` falls back to `shasum -a 256`.
- Network access for the first build to download Go modules; versions are locked in `go.mod` and `go.sum`.

The SDK is the upstream `github.com/nginxui/plugin-sdk-go` module (pinned in `go.mod` / `go.sum` to commit `9fb1e521`): the certificate context and `locale` of `deploy.validate` and the `list` configuration field are part of upstream now, so the local fork is gone.

Build all four platforms:

```bash
bash scripts/build.sh
```

The script cross-compiles with `CGO_ENABLED=0` and the flags `-trimpath`, `-buildvcs=false`, `-gcflags=all=-l`, and `-ldflags "-s -w -buildid="`, writing to:

```text
dist/linux-amd64/cdn-cert
dist/linux-arm64/cdn-cert
dist/windows-amd64/cdn-cert.exe
dist/darwin-arm64/cdn-cert
```

Set `GO` to override the Go executable, for example `GO=/path/to/go bash scripts/build.sh`.

Package:

```bash
bash scripts/pack.sh
```

The script reads `id` and `version` from `plugin.json`, assembles `package/` with `plugin.json`, `README.md`, `README.en.md`, `LICENSE`, `keys/primary.pub`, `keys/README.md`, `webapp/icon.png`, `dist/`, and `locales/` at the root, and produces:

```text
release/io.github.limuhua.cdn-cert-1.1.4.tar.gz
release/io.github.limuhua.cdn-cert-1.1.4.tar.gz.sha256
```

The tar archive uses an explicit file list and contains no `./` prefixes, absolute paths, `..`, symlinks, or hard links. It includes only the public `keys/primary.pub` and `keys/README.md`, never private keys or backups. The unsigned intermediate package contains 32 entries (17 base payload + `locales/` directory + 14 PO files) and is used only as signing input; `1.1.4` does not publish an unsigned package. Run `scripts/pack.sh` and signing on Linux/macOS (or CI): Windows filesystems do not preserve executable bits, so the four executables are packed as 0666 and trigger the `plugin lint` warning. The repository `.gitattributes` enforces LF line endings.

Sign:

```bash
KEY_DIR=/path/outside/repo SIGNER_DIR=/path/outside/repo bash scripts/sign.sh
```

`KEY_DIR` must be outside the repository and contain `signing.key`; `SIGNER_DIR` defaults to `KEY_DIR` and must contain `plugin.signer` and `plugin.signer.minisig` (both public certificate files are committed at the repository root, so `SIGNER_DIR=.` works too). `scripts/sign.sh` first checks that the trusted comment of `plugin.signer.minisig` contains `signer:<id>` for the current manifest and fails on a mismatch; it then runs `nginx-ui plugin pack` to produce:

```text
release/signed/io.github.limuhua.cdn-cert-1.1.4.tar.gz
release/signed/io.github.limuhua.cdn-cert-1.1.4.tar.gz.sha256
```

The signed package contains 37 entries: the 32-entry unsigned intermediate package plus the `keys/` directory entry, `plugin.signer`, `plugin.signer.minisig`, `plugin.sums`, and `plugin.sums.minisig`. `plugin.sums` has 27 lines: 11 regular payload files + 14 PO files, plus `plugin.signer` and `plugin.signer.minisig`. Private keys must be stored outside the repository and never committed or published; `keys/README.md` documents key certification, re-certification commands, and the `primary.pub` trust anchor. Set `NGINX_UI` to override the nginx-ui executable.

## License

AGPL-3.0, copyright LiMuhua 2026. See `LICENSE` in the package root.
