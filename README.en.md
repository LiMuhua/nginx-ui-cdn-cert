# CDN Certificate Deploy

[中文](README.md)

CDN certificate deployment plugin for Nginx UI. Through the `cert.deploy` capability, Nginx UI hands the certificate, private key, and certificate chain to the plugin, which pushes them to the accelerated domains of the selected CDN provider.

Version `1.1.5` ships signed packages only and requires Nginx UI ≥ 3.2.0 (`min_nginx_ui_version` in the manifest).

## Features

- `cert.deploy` integration: Nginx UI starts the plugin process and calls `deploy.push` when a bound certificate is issued, renewed, or deployed manually. It calls `deploy.validate` when a target is saved.
- 10 deploy targets: Aliyun, Cloudflare, Tencent Cloud, Baidu AI Cloud, Volcengine, Qiniu, UCloud, Bunny, Fastly, and Huawei Cloud CDN.
- 1–100 domain entries per target. All 10 `cdn_domain` fields use the host `list` control and store a JSON array; legacy textarea values still parse; entries are lowercased and deduplicated.
- Wildcards: one leading `*.` label, accepted by all 10 targets. A config with any wildcard lists account domains during deployment, replaces each wildcard with its matching deployable hostnames sorted lexicographically, and dedupes in final output order (first occurrence wins; an earlier wildcard match takes precedence over a later duplicate exact entry, and error annotations follow that origin). The final expanded list, including exact entries, must contain at most 100 actual domains; more returns `-32003` and is never truncated. Each actual hostname is then pushed. Exact-only configs skip the wildcard-expansion list call; normal dry-run/push query APIs still run (see Wildcard expansion).
- Save-time SAN validation for a bound certificate; push-time validation of the key pair and SAN coverage.
- Dry run with read-only APIs; idempotent retry (a retry pushes the full list; domains already using the same certificate still succeed).
- Certificate, private key, and credentials stay in process memory; they are never written to disk or plugin KV storage.
- UI text in 16 languages; validation error details follow the host locale; dry-run/success messages and stderr logs stay English.

## Supported providers

| Target code | Provider | Required fields | Optional fields | Notes |
| --- | --- | --- | --- | --- |
| `aliyun-cdn` | Aliyun CDN | `access_key_id`, `access_key_secret` | `cert_region` | Domestic sites default to `cn-hangzhou`; international sites use `ap-southeast-1`. Wildcard expansion is described below. |
| `cloudflare-cdn` | Cloudflare CDN | `api_token`, `zone_id` | — | Zone custom certificates require a Business or Enterprise plan. Wildcards match proxied DNS records and need Zone `DNS Read` permission. |
| `tencent-cdn` | Tencent Cloud CDN | `secret_id`, `secret_key` | — | Uses the Tencent Cloud CDN certificate API. Wildcard expansion is described below. A push sends back only writable fields, preserving HTTP/2, HSTS, TLS version, and similar settings while dropping null, read-only, and unknown response fields. |
| `baidu-cdn` | Baidu AI Cloud CDN | `access_key_id`, `secret_access_key` | — | Uses the Baidu AI Cloud CDN certificate API. Wildcard expansion needs `QueryDomainList` permission. |
| `volcengine-cdn` | Volcengine CDN | `access_key_id`, `secret_access_key` | — | Uploads with `Source=cdn_cert_hosting`, then deploys the certificate by domain. CDN certificate hosting must first be enabled for the account through a support ticket; without it, a real push fails. A dry run queries `ListCdnDomains` by exact domain; wildcard expansion reuses `CDN:ListCdnDomains` to list account domains. |
| `qiniu-cdn` | Qiniu CDN | `access_key`, `secret_key` | — | Certificate upload uses `fusion.qiniuapi.com`; domain binding uses `api.qiniu.com`. Wildcard expansion needs `cdn/GetDomainList` permission. |
| `ucloud-cdn` | UCloud CDN | `public_key`, `private_key` | `project_id` | A dry run and a push both read all domains through `GetUcdnDomainInfoList`, paging by `PageIndex` starting at 1, and map each domain to its DomainId. |
| `bunny-cdn` | Bunny CDN | `api_key`, `pull_zone_id` | — | Each target specifies one numeric Pull Zone ID. Every configured hostname, including hostnames matched by a wildcard, must already be attached to the pull zone; the plugin only uploads and binds the certificate and never adds hostnames. |
| `fastly-cdn` | Fastly CDN | `api_token` | `tls_configuration_id` | The token needs TLS management permission; when the TLS Configuration ID is empty, the default TLS configuration is used. Wildcards match only domains that already have a TLS activation. |
| `huawei-cdn` | Huawei Cloud CDN | `access_key_id`, `access_key_secret` | `enterprise_project_id` | `CDN.0414` means the private key format is not RSA; Huawei Cloud supports only RSA private keys. Certificate-chain problems return other `CDN.04xx` codes; the plugin maps `CDN.0402`–`CDN.0414` uniformly to `-32602`. Wildcard expansion reuses `cdn:configuration:queryDomainList`. |

Run a dry run on a test domain before a real push for every target, and verify the result in the provider console.

## Installation

First add the line starting with `RW` from `keys/primary.pub` to **Preferences > Plugins > Trusted Publishers**, or configure the `[plugin]` section of `app.ini`:

```ini
[plugin]
TrustedPublicKeys = <RW...> LiMuhua
AllowCommunityPlugins = true
```

The signed package then installs as a trusted community publisher without DeveloperMode:

```bash
nginx-ui plugin install ./release/signed/io.github.limuhua.cdn-cert-1.1.5.tar.gz --enable --approve-permissions
```

In the UI, open **Plugins > Install plugin** and upload the same `release/signed/io.github.limuhua.cdn-cert-1.1.5.tar.gz`; review and approve `cert.deploy` and `network`, then enable the plugin.

An invalid signature, such as a modified package, is always rejected; DeveloperMode does not accept it either. For signing keys, signer certification, re-certification, and the `primary.pub` trust anchor, see `keys/README.md`.

## Quick start

1. Select **Aliyun CDN** (the first entry in the default list) on the certificate deployment target page.
2. Enter the Aliyun AccessKey ID and AccessKey Secret, and add domains one by one in the **CDN domains** list; for an international account, also set `cert_region=ap-southeast-1`.
3. Select a specific certificate or "all certificates" on the target, then save. With a specific certificate, saving checks whether the certificate SAN covers the configured domains (a `*.example.com` entry requires the same `*.example.com` SAN); `cert_id = 0` (all certificates) skips the save-time SAN check.
4. Click **Dry run** first and confirm that the credentials work and that every domain is already added to Aliyun CDN. With a wildcard entry, dry run and push first expand it to matching actual hostnames; confirm those hostnames are in a deployable state.
5. After the dry run passes, run a real push and confirm in the Aliyun CDN console that the HTTPS certificate has been updated.

The steps are the same for other targets; only the credential fields and target type differ. Always run a dry run and check the provider console first.

## Configuration

### Domain rules

`cdn_domain` uses the host `list` control: each entry is one domain, and the stored value is a JSON array string.

- Add and remove entries in the **CDN domains** list; 1–100 entries are required; only hostnames are accepted, not IP literals.
- Legacy textarea values still parse: after trimming surrounding whitespace, when the value does not start with `[`, entries are split on newlines, carriage returns, ASCII comma `,`, semicolon `;`, space, tab, full-width comma `，`, full-width semicolon `；`, and ideographic comma `、`; when it starts with `[`, it is parsed as a JSON array and not split on separators.
- Entries are lowercased; leading and trailing whitespace and a trailing dot are removed; duplicate entries keep only their first position.
- Exact entries must be bare hostnames such as `cdn.example.com`; no scheme, path, port, wildcard, or brackets.
- Wildcards are accepted by all 10 targets and only as one leading `*.` label in an entry, such as `*.example.com`. The base must be a legal bare hostname with at least two labels. Bare `*`, multiple wildcards, a wildcard in any other label, and a one-label base such as `*.com` are rejected.

#### Wildcard expansion

When a config contains any `*.base` entry, deployment first calls the provider API in the table below to list account domains for wildcard expansion; exact-only configs skip that expansion list call (normal dry-run/push query APIs still run; see the notes below). Each wildcard is replaced by its matching deployable hostnames in lexicographic order, exact entries stay in place, and the final output is deduped in first-seen order (an earlier wildcard match wins over a later duplicate exact entry, and error annotations follow the first-seen origin). The final expanded list, including exact entries, must contain at most 100 actual domains; exceeding the limit returns `-32003` with field `cdn_domain` and never truncates. Each actual hostname is then pushed. Matching covers one subdomain level only: `*.example.com` matches `cdn.example.com`, not `example.com` or `a.b.example.com`. The provider only needs matching deployable hostnames; a literal `*.example.com` domain does not need to exist in the provider console.

| Target | Domain list API | Domains that participate | Extra permission for wildcard |
| --- | --- | --- | --- |
| `aliyun-cdn` | `DescribeUserDomains` | Domains in normal status | `cdn:DescribeUserDomains` |
| `tencent-cdn` | `DescribeDomains` | `Status == online` | `cdn:DescribeDomains` |
| `baidu-cdn` | `GET /v2/user/domains?status=RUNNING` | `RUNNING` | `QueryDomainList` (`domain/*`) |
| `volcengine-cdn` | `ListCdnDomains` | `Status == online` | None (already needs `CDN:ListCdnDomains`) |
| `qiniu-cdn` | `GET /domain` (marker pagination) | `operatingState == success`, skipping `type == wildcard` | `cdn/GetDomainList` |
| `ucloud-cdn` | `GetUcdnDomainInfoList` | Account domains; scoped to the project when `project_id` is set; no status filter | None |
| `bunny-cdn` | `GET /pullzone/{pull_zone_id}` `Hostnames` | Hostnames already attached to this pull zone, excluding system and managed hostnames | None |
| `cloudflare-cdn` | `GET /zones/{zone_id}/dns_records?proxied=true` | Proxied `A`/`AAAA`/`CNAME` records in this zone | Zone `DNS Read` |
| `fastly-cdn` | `GET /tls/activations` | Domains with an existing TLS activation; scoped to the configured TLS configuration when `tls_configuration_id` is set | None |
| `huawei-cdn` | `ListDomains` (`GET /v1.0/cdn/domains`) | `domain_status == online` | None (already needs `cdn:configuration:queryDomainList`) |

- Exact-only configs skip the wildcard-expansion list call, but the normal dry-run or push flow still calls these query APIs: UCloud `GetUcdnDomainInfoList` (to map domains to DomainIds, on both dry run and push), Volcengine `ListCdnDomains` (exact-domain query on dry run; a push deploys in batches without listing all domains), Huawei Cloud `GET /v1.0/cdn/domains` (dry run), Fastly `GET /tls/activations` per domain and `GET /tls/configurations` (dry run and push), and Bunny `GET /pullzone/{pull_zone_id}` (dry run and push). Their existing permissions still apply to exact-only configs; extra wildcard-expansion list actions are needed only for wildcard expansion.
- A wildcard with zero matches returns `-32003` with field `cdn_domain`; the message names `wildcard entry N of M` and never echoes domains. A final expanded list over 100 actual domains also returns `-32003` with field `cdn_domain` and reports only the produced count and the 100-domain limit.
- When one actual domain fails during push or dry run with a `cdn_domain` error, the plugin returns `-32003`; the message contains `expanded entry N of M` for the expanded list (M is the expanded list length) plus the original config entry `expanded from wildcard entry N of M` (M is the original config entry count). Exact entries use `config entry N of M` because expansion shifts their positions. Exact-only configs use `entry N of M` directly. After dedupe, the first-seen origin is kept and error annotations follow that origin. A certificate SAN validation failure reports only `entry N of M` over the expanded list and does not name the original wildcard entry.
- Fastly matches only domains that already have a TLS activation: before configuring a wildcard, ensure matching domains have TLS activations, and make sure the certificate covers the expanded actual domains.

### Save-time SAN validation

`deploy.validate` runs these checks when a target is saved:

- Only when the target is bound to a specific certificate (`cert_id != 0`) and the host provides certificate context (name, SAN domains, certificate PEM, expiry date, no private key).
- Exact entries must be covered by an exact leaf DNS SAN or by a single-level wildcard.
- A configured `*.example.com` wildcard entry requires the certificate to contain the same `*.example.com` DNS SAN. Save-time validation checks configured entries only: it does not expand wildcards and uses no network.
- Validation is local: no network access, no private-key read, no certificate-chain check. The error field is `cdn_domain` and the save operation fails directly.
- `cert_id = 0` (bound to all certificates) or no host context skips save-time SAN validation; required fields and domain format are still checked by the plugin.

At push time, the leaf certificate DNS SAN must exactly match each domain to deploy (the expanded actual domains when a wildcard is present) or cover it with a single-level wildcard; `*.example.com` covers `cdn.example.com`, but not bare `example.com` or `a.b.example.com`. The certificate must pair with the private key. Passing save-time validation does not guarantee a successful push: the push expands wildcards, re-checks the key pair, and re-checks the SAN against the final domain list.

### Target credentials

The provider table lists the required and optional fields for every target. `secret: true` fields are encrypted and masked by Nginx UI; the plugin receives the decrypted strings.

`cert_region` is used only by Aliyun CDN: empty or `cn-hangzhou` uses the domestic endpoint `cdn.aliyuncs.com`; `ap-southeast-1` uses the international endpoint `cdn.ap-southeast-1.aliyuncs.com`. Do not mix domestic and international endpoints.

## How it works

- Nginx UI calls `deploy.push` with the target configuration. The plugin parses it; if any entry is a wildcard, the plugin lists account domains through the provider API and expands wildcard entries to actual hostnames (exact-only configs skip wildcard-expansion listing, though normal provider query APIs still run). It then validates the key pair and SAN coverage locally against the expanded domains (see Wildcard expansion and Save-time SAN validation).
- The provider adapter signs requests with its own protocol, uploads the certificate, queries domain status, and binds the HTTPS configuration. The plugin never creates, attaches, or removes domains or hostnames on the provider side. A dry run calls only read-only query APIs; a real push writes.
- Domains are processed serially in final list order (exact entries in place, wildcard matches sorted); the first failure stops the run and later domains are not processed.
- Error codes: configuration, CDN-domain, and wildcard-expansion failures return `-32003` (`InvalidConfig`); network and provider 5xx failures return `-32000` (`Internal`); invalid or mismatched certificate/private-key material, an unknown target, or a bare Tencent Cloud `InvalidParameter` returns `-32602` (`InvalidParams`). A `-32003` error on `cdn_domain` includes `entry N of M` (or `expanded entry N of M` plus the original entry suffix after expansion) when the failure concerns one entry; a zero-match wildcard names `wildcard entry N of M`; an expansion over 100 domains reports only the produced count and the 100-domain limit.
- Nginx UI retries a failed automatic deployment after 30 seconds, 2 minutes, and 10 minutes; a manual on-demand deployment runs only once. A single CDN API request times out after 30 seconds, and one `deploy.push` call times out after 4 minutes, below the 5-minute wait in Nginx UI.
- Success and dry-run messages contain only domain counts, expiry time, provider public status, and RequestId. Error messages may additionally contain the invalid field name, `entry N of M`, `expanded entry N of M`, `wildcard entry N of M`, and the sanitized provider error code or HTTP status. Messages and logs never contain domains, certificate names, credentials, configuration values, private keys, or certificate contents; logs go to stderr.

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

### Console and external checks

1. In the provider CDN console, check that each domain has HTTPS enabled and serves the expected certificate.
2. Verify any domain externally:

```bash
openssl s_client -servername cdn.example.com -connect cdn.example.com:443 </dev/null \
  | openssl x509 -noout -subject -issuer -dates
```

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

Nginx UI does not enforce network restrictions on plugins; `network_hosts` only shows the hosts the plugin intends to reach. Installing a plugin is equivalent to trusting its publisher; evaluate it together with the security notes below. Wildcard expansion reuses the existing endpoints, so `network_hosts` remains the 12 endpoints above; some providers' wildcard-expansion domain listing needs an extra read-only permission (see Wildcard expansion and Provider permissions).

Security notes:

- Secrets are encrypted by Nginx UI; the plugin process uses the decrypted values in memory only and does not write them to disk, logs, or plugin KV storage.
- `cert.deploy` gives the plugin access to the certificate private key. Restrict access to the Nginx UI configuration directory, backups, and the host.
- The `deploy.validate` certificate context sent when saving a target contains only the certificate PEM and metadata, never the private key; the plugin reads only the SAN.
- Install only packages signed by a trusted publisher and verify the trust anchor.

## Provider permissions

`cert.deploy` and `network` are plugin permissions. CDN provider credentials are a separate layer: create a dedicated identity, grant only the actions listed below, never use a primary account credential, global API key, or administrator access, and verify the policy in the provider console. Read actions cover dry runs, pre-push queries, and wildcard expansion; write actions upload or bind certificates. Extra wildcard-expansion list actions (marked "used only when a wildcard entry is expanded" below) are needed only for wildcard expansion; exact-only configs skip wildcard expansion and do not need them. Where a provider uses its list API in the normal flow (UCloud, Volcengine dry run, Huawei Cloud dry run, Fastly, Bunny), the existing permission still applies to exact-only configs. Adjust policies per account and region, and confirm current action names in the provider console; official references are in the sections below.

### Aliyun CDN

Actions: `cdn:DescribeUserDomains` (read; lists the account's CDN domains, used only when a wildcard entry is expanded), `cdn:DescribeCdnDomainDetail` (read; reads domain status and the current HTTPS configuration), `cdn:SetCdnDomainSSLCertificate` (write; uploads the certificate and enables HTTPS on a domain). Resource: `acs:cdn:*:*:domain/*`; policy `Version` `1`, `Effect` `Allow`.

An exact-only domain list skips wildcard expansion and needs only `cdn:DescribeCdnDomainDetail` and `cdn:SetCdnDomainSSLCertificate`; `cdn:DescribeUserDomains` is required only for wildcard expansion. Do not use the primary account AccessKey or `AdministratorAccess`; adjust the policy for your account and region, and confirm current action names in the RAM console. Official references: [DescribeUserDomains](https://help.aliyun.com/zh/cdn/developer-reference/api-cdn-2018-05-10-describeuserdomains), [DescribeCdnDomainDetail](https://help.aliyun.com/zh/cdn/developer-reference/api-cdn-2018-05-10-describecdndomaindetail), [SetCdnDomainSSLCertificate](https://help.aliyun.com/zh/cdn/developer-reference/api-cdn-2018-05-10-setcdndomainsslcertificate).

### Cloudflare CDN

Grant the API token the Zone-level `SSL and Certificates` permission: Read for dry runs, Edit for real pushes. `DNS Read` on the same Zone (to list proxied DNS records) is needed only for wildcard expansion; exact-only lists do not need it. Limit the token to the target Zone. The token does not need Zone:Read or any Account permission. Do not grant a global API key or administrator access. Official reference: [Create a custom certificate](https://developers.cloudflare.com/api/ssl/custom-certificates/methods/create/)

### Tencent Cloud CDN

Actions: `cdn:DescribeDomainsConfig` (read; reads the domain configuration used by dry runs and by a push), `cdn:UpdateDomainConfig` (write; updates the HTTPS certificate configuration), `cdn:DescribeDomains` (read; lists online account domains, used only when a wildcard entry is expanded). Policy (`version` `2.0`, `Effect` `Allow`): allow the required actions with resource `*`. A real push reads the existing domain configuration before updating it, so credentials used for a push need both read and write actions. Exact-only domain lists skip wildcard expansion and do not need `cdn:DescribeDomains`. Official reference: [CDN console permissions](https://cloud.tencent.com/document/product/228/41867)

When updating HTTPS, the plugin sends back only writable fields in the official `UpdateDomainConfig` request shape. Existing writable values such as HTTP/2, OCSP Stapling, Spdy, VerifyClient, HSTS, and TLS versions are preserved; null, `SslStatus`, `CertId`, `ServerCertificate`, and other read-only or unknown response fields are not sent. A bare `InvalidParameter` maps to `-32602` (`InvalidParams`).

### Baidu AI Cloud CDN

Permissions: `QueryDomainCerts` (read; lists the certificates bound to a domain), `UpsertDomainCerts` (write; adds or replaces the certificate bound to a domain), `QueryDomainList` (read; lists `RUNNING` domains, used only when a wildcard entry is expanded). For least privilege, create a custom ACL with only the required permissions: service `bce:cdn`, region `*`, resource `domain/*` (replace with `domain/{domainName}` for a single domain), effect `Allow`, permission `["QueryDomainCerts", "UpsertDomainCerts"]` plus `QueryDomainList` only for wildcards. Exact-only configs skip wildcard expansion and do not need `QueryDomainList`. The account also provides system policies `CdnReadAccessPolicy` (read-only), `CdnOperateAccessPolicy` (operations), and `CdnFullAccessPolicy` (full access); all are broader than this plugin needs. Official reference: [CDN certificate API permissions](https://cloud.baidu.com/doc/CDN/s/zk04vd3kw)

### Volcengine CDN

Actions: `CDN:ListCdnDomains` (read; a dry run queries it by exact domain, a push deploys in batches; wildcard expansion lists account domains with this API), `CDN:AddCertificate` (write; uploads the certificate to CDN certificate hosting), `CDN:BatchDeployCert` (write; binds the certificate to domains), `IAM:Get*` and `IAM:List*` (read; required by the provider's IAM authorization path). Policy: allow these actions with resource `*`. The policy must include `IAM:Get*` and `IAM:List*`; CDN calls fail under a restricted identity without them. Wildcard expansion only calls the same `ListCdnDomains` to list account domains and needs no extra permission or endpoint. The requirement comes from the custom-policy page. Official references: [Volcengine system preset policies](https://www.volcengine.com/docs/information-delivery-network/system-pre-set-strategy) and [custom policies](https://www.volcengine.com/docs/information-delivery-network/user-defined-policies).

### Qiniu CDN

Actions: `cdn/GetDomainInfo` (read; reads domain status and the current HTTPS protocol), `cdn/UpdateHttps` (write; binds the certificate and enables HTTPS), `cdn/GetDomainList` (read; lists domains with `operatingState` success, skipping `type` wildcard entries, used only when a wildcard entry is expanded). Scope the policy with QRN resources limited to the target domains, and verify the generated QRN in the Qiniu IAM console. Exact-only configs skip wildcard expansion and do not need `cdn/GetDomainList`. Certificate upload uses `POST /sslcert`; its IAM Action is not published in the official CDN action table, so the required upload permission could not be confirmed from official documentation. Confirm it in the Qiniu IAM console. Official reference: [Qiniu CDN actions](https://developer.qiniu.com/af/12493/cdn-actions)

### UCloud CDN

UCloud provides an IAM and AccessKey authorization model, but the public UCDN documentation does not list the IAM Action names or policy syntax for the calls this plugin makes (`GetUcdnDomainInfoList`, `AddCertificate`, and `UpdateUcdnDomainHttpsConfigV2`). The exact least-privilege policy could not be confirmed from official documentation. A dry run and a push always call `GetUcdnDomainInfoList` to map domains to DomainIds; wildcard expansion reuses the same API (project-scoped when `project_id` is set) and needs no extra permission. Use a dedicated least-privilege subaccount and confirm its UCDN permissions in the UCloud console before deployment. Official reference: [GetUcdnDomainInfoList](https://docs.ucloud.cn/api/ucdn-api/get_ucdn_domain_info_list)

### Bunny CDN

Create a scoped API key with `PullZone.Read` and `PullZone.Update`, and restrict the key resource to the target Pull Zone. A dry run and a push read `GET /pullzone/{pull_zone_id}`; wildcard expansion reuses that hostname list with the same permissions and needs no new permission. An account API Key grants broader access and does not meet the least-privilege requirement. Official reference: [Scoped API keys](https://bunny.net/docs/api-reference/scoped-api-keys)

### Fastly CDN

Use a token with the `tls_admin` role for writes or `tls_viewer` for read-only dry runs, or a single-role token with `tls_access:true`. A dry run and a push call `GET /tls/activations` per domain and read `GET /tls/configurations`; wildcard expansion reuses `GET /tls/activations` and the existing TLS permissions, with no new endpoint or permission. Token scope is `global` for write and `global:read` for read-only; the scopes `tls:read` and `tls:write` do not exist. Official references: [User API tokens](https://www.fastly.com/documentation/reference/api/auth-tokens/user/) and [Automation Tokens](https://www.fastly.com/documentation/reference/api/auth-tokens/automation/)

### Huawei Cloud CDN

Actions: `cdn:configuration:queryDomainList` (read; a dry run queries `GET /v1.0/cdn/domains` by exact domain; wildcard expansion lists account domains with the same API and matches `online` domains), `cdn:configuration:queryDomain` (read; reads one domain configuration), `cdn:configuration:queryDomains` (read; reads several domain configurations), `cdn:configuration:ModifyHttpsConf` (write; updates the HTTPS certificate configuration). Policy (`Version` `1.1`, `Effect` `Allow`): allow these actions with resource `cdn:*:*:*:domain/*`. Official policy reference: [CDN policy authorization](https://support.huaweicloud.com/api-cdn/cdn_02_0122.html)

## Troubleshooting

| Symptom / error | Cause and resolution |
| --- | --- |
| `-32003` with a credential field such as `access_key_id`, `secret_id`, or `api_token` | The credential is empty, malformed, or disabled, or the account lacks the required CDN permission. Check the key status and the least-privilege policy. |
| `-32003` with a secret field such as `access_key_secret` | The secret is incorrect, or clock skew on the server breaks request signing. Verify the secret and keep the system time synchronized with NTP. |
| `-32003` with field `cdn_domain` (push or dry run) | The list is empty, longer than 100 entries, or an entry is invalid: an IP literal, scheme, path, malformed wildcard, or brackets. The domain may not be added to the CDN or may not have HTTPS enabled, or the leaf certificate SAN may not cover the entry. When the failure concerns a specific entry, the message includes `entry N of M` (or `expanded entry N of M` plus the original entry suffix after expansion) and does not echo the domain value. |
| `-32003` with field `cdn_domain` when saving the target | The bound specific certificate SAN does not cover an exact entry, or a `*.example.com` wildcard entry lacks the same wildcard SAN. Save-time validation checks configured entries only: it does not expand wildcards, uses no network, and does not inspect the private key. Check the certificate SAN, or bind the target to all certificates (`cert_id = 0`). |
| `-32003` with field `cdn_domain` and zero wildcard matches | The message names `wildcard entry N of M` and never echoes domains. No matching deployable hostname exists in the target account, zone, project, pull zone, or Fastly TLS configuration scope; check the status filter and API in Wildcard expansion (online only for Tencent Cloud, Volcengine, and Huawei Cloud; `RUNNING` for Baidu AI Cloud; `operatingState` success for Qiniu; account or `project_id` scope for UCloud; attached hostnames for Bunny; proxied A/AAAA/CNAME records for Cloudflare; existing TLS activations for Fastly), fix the hostname status or narrow the wildcard, then retry. |
| `-32003` with field `cdn_domain` and more than 100 expanded domains | The final expanded list (including exact entries) exceeds the 100-domain limit; the plugin returns `-32003` with field `cdn_domain`, reports only the produced count and the limit, never echoes domains, and never truncates. Narrow the wildcard scope or configure exact hostnames instead. |
| `-32003` on a wildcard target with a credential field (such as `access_key_id`, `secret_id`, `access_key`, `public_key`, or `api_token`) | The credential lacks the domain-list permission: `cdn:DescribeUserDomains` (Aliyun), `cdn:DescribeDomains` (Tencent Cloud), `QueryDomainList` on `domain/*` (Baidu AI Cloud), `cdn/GetDomainList` (Qiniu), or Zone `DNS Read` (Cloudflare); Volcengine `CDN:ListCdnDomains` and Huawei Cloud `cdn:configuration:queryDomainList` reuse existing domain-list permissions. Add the action from Provider permissions. These extra actions are needed only for wildcard expansion. Exact-only lists skip wildcard expansion and do not need these extra actions (including Cloudflare `DNS Read`); however, UCloud, Volcengine, Fastly, Bunny, and Huawei Cloud still call their normal query/list APIs on exact-only dry runs or pushes, so their existing permissions still apply. |
| `-32003` with field `cdn_domain` when the certificate SAN does not cover expanded hostnames | Push validates SAN against expanded actual domains and reports only `entry N of M` over the expanded list, without naming the original wildcard entry. This occurs when save-time validation was skipped (`cert_id = 0` or no host context) or the bound certificate lacks an exact or single-level wildcard SAN covering the actual domains. Select a certificate that covers the actual domains, or include the matching `*.base` wildcard SAN. |
| `-32003` with field `cert_region` | Aliyun CDN accepts only empty, `cn-hangzhou`, or `ap-southeast-1`; do not mix domestic and international endpoints. |
| Tencent Cloud CDN returns a bare `InvalidParameter` (`-32602`) | The plugin classifies bare `InvalidParameter`/`InvalidParameterValue` as `-32602` (`InvalidParams`); the message contains only the sanitized provider code and never echoes the remote message. Check the certificate chain, private key, and domain HTTPS settings. |
| Bunny reports `pull zone does not contain this CDN domain` | The configured hostname is not attached to the pull zone yet. The plugin only uploads and binds certificates and never adds hostnames; add the hostname in the Bunny CDN console, then deploy again. |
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

## Supported platforms

| Platform key | File | Notes |
| --- | --- | --- |
| `linux-amd64` | `dist/linux-amd64/cdn-cert` | Common x86_64 Linux servers. |
| `linux-arm64` | `dist/linux-arm64/cdn-cert` | ARM64 Linux servers and some container environments. |
| `windows-amd64` | `dist/windows-amd64/cdn-cert.exe` | Nginx UI on Windows x64. |
| `darwin-arm64` | `dist/darwin-arm64/cdn-cert` | Apple Silicon macOS. |

All four executables are static binaries built with `CGO_ENABLED=0`, and their paths match `server.executables` in `plugin.json`. Nginx UI sets the executable bits when it installs the plugin package.

## Localization

Plugin text covers 16 languages: English as the source (msgid), plus 15 non-English translations: `zh_CN`, `zh_TW`, `fr_FR`, `es`, `de_DE`, `ru_RU`, `vi_VN`, `ko_KR`, `tr_TR`, `ar`, `uk_UA`, `ja_JP`, `pt_PT`, `it_IT`, and `sv_SE`.

- The 15 translation files live in `locales/<locale>.po`; the manifest points at the directory with `content.locales = "locales"`.
- Localization covers target names, field `display_name` / `help_text`, and the plugin name, description, and permission reasons in the manifest `i18n`; missing languages fall back to English.
- `deploy.validate` / `deploy.push` requests carry the host UI `Locale` (for example `zh_CN`); the plugin translates only two fixed 55204 details: a missing CDN domain, and a certificate SAN that does not cover entry N of M. Codes match exactly; empty, unknown or unsupported values (including `zh-CN`) fall back to English.
- Dry-run/success messages, provider API/network errors, other dynamic errors, and stderr logs remain English; host template text is never translated by the plugin.

## Build

Requirements: Go >= 1.27.1 (`go.mod`), bash, tar, and `sha256sum` (`scripts/pack.sh` falls back to `shasum -a 256` on macOS without `sha256sum`). Network access is needed for the first build to download Go modules; versions are pinned in `go.mod` and `go.sum`. The SDK is the upstream `github.com/nginxui/plugin-sdk-go` module (pinned commit `9fb1e521`; the `deploy.validate` certificate context, `locale`, and `list` config field are already upstream, with no local fork).

Build all four platforms and run the tests:

```bash
bash scripts/build.sh
go test ./...
```

The script cross-compiles with `CGO_ENABLED=0` and `-trimpath -buildvcs=false -gcflags=all=-l -ldflags "-s -w -buildid="`, writing `dist/linux-amd64/cdn-cert`, `dist/linux-arm64/cdn-cert`, `dist/windows-amd64/cdn-cert.exe`, and `dist/darwin-arm64/cdn-cert`. Set `GO` to override the Go executable, for example `GO=/path/to/go bash scripts/build.sh`.

Package and sign:

```bash
bash scripts/pack.sh
KEY_DIR=/path/outside/repo SIGNER_DIR=/path/outside/repo bash scripts/sign.sh
```

- `scripts/pack.sh` reads `id` and `version` from `plugin.json` and writes `release/io.github.limuhua.cdn-cert-1.1.5.tar.gz` and its `.sha256`. It uses an explicit file list and includes only public `keys/primary.pub` and `keys/README.md`, never private keys or backups. The unsigned intermediate package is signing input only.
- `scripts/sign.sh` requires `KEY_DIR` outside the repository containing `signing.key`; `SIGNER_DIR` defaults to `KEY_DIR` and must contain `plugin.signer` and `plugin.signer.minisig` (both public certificate files are committed at the repository root, so `SIGNER_DIR=.` works). It checks that the trusted comment of `plugin.signer.minisig` contains `signer:<id>` for the current manifest and fails on a mismatch, then writes `release/signed/io.github.limuhua.cdn-cert-1.1.5.tar.gz` and its `.sha256`. Set `NGINX_UI` to override the `nginx-ui` executable.
- Run `scripts/pack.sh` and signing on Linux/macOS (or CI): Windows filesystems do not preserve executable bits, so the four executables are packed as 0666 and trigger the `plugin lint` warning. The repository `.gitattributes` enforces LF line endings.
- Private keys must be stored outside the repository and never committed or published. `keys/README.md` documents key certification, re-certification commands, and the `primary.pub` trust anchor.

## License

AGPL-3.0, copyright LiMuhua 2026. See `LICENSE` in the package root.
