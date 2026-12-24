# CDN 证书部署

[English](README.en.md)

Nginx UI 的 CDN 证书部署插件。Nginx UI 通过 `cert.deploy` 能力把证书、私钥和证书链交给插件，插件把证书推送到所选 CDN 厂商的加速域名。

当前版本 `1.1.5`，只发布签名包，要求 Nginx UI ≥ 3.2.0（manifest `min_nginx_ui_version`）。

- 支持 10 种部署目标：阿里云、Cloudflare、腾讯云、百度智能云、火山引擎、七牛云、UCloud、Bunny、Fastly、华为云 CDN。
- 证书签发、续期或手动部署时，Nginx UI 按绑定关系启动插件进程并调用 `deploy.push`；保存目标时调用 `deploy.validate`。
- 支持试运行、幂等重试、保存时与推送时 SAN 校验、全部 10 种目标的通配符条目展开。

## 支持厂商与配置

所有目标必填 `cdn_domain`（1–100 个域名条目，支持通配符）。`secret: true` 字段由 Nginx UI 加密存储并在界面遮罩；插件收到解密后的字符串。

| 目标类型 | 厂商 | 必填字段 | 可选字段 | 说明 | 测试状态 |
| --- | --- | --- | --- | --- | --- |
| `aliyun-cdn` | Aliyun CDN | `access_key_id`、`access_key_secret` | `cert_region` | 国内站默认 `cn-hangzhou`；国际站使用 `ap-southeast-1`。通配符展开见下文。 | ✅ |
| `cloudflare-cdn` | Cloudflare CDN | `api_token`、`zone_id` | — | 使用 Zone 自定义证书，Zone 需要 Business 或 Enterprise 套餐。通配符匹配代理的 DNS 记录，需要 Zone `DNS Read` 权限。 | ⚠️ |
| `tencent-cdn` | Tencent Cloud CDN | `secret_id`、`secret_key` | — | 使用腾讯云 CDN 证书接口。通配符展开见下文。推送时只回传合法可写字段：保留 HTTP/2、HSTS、TLS 版本等已有配置，丢弃响应中的 null、只读和未知字段。 | ✅ |
| `baidu-cdn` | Baidu AI Cloud CDN | `access_key_id`、`secret_access_key` | — | 使用百度智能云 CDN 证书接口。通配符展开需要 `QueryDomainList` 权限。 | ⚠️ |
| `volcengine-cdn` | Volcengine CDN | `access_key_id`、`secret_access_key` | — | 先以 `Source=cdn_cert_hosting` 上传到 CDN 证书托管，再按域名部署证书。账号需先提交工单开通 CDN 证书托管；未开通时真实推送会失败。试运行按域名精确查询 `ListCdnDomains`；通配符展开复用 `CDN:ListCdnDomains` 列出账号域名。 | ⚠️ |
| `qiniu-cdn` | Qiniu CDN | `access_key`、`secret_key` | — | 证书上传走 `fusion.qiniuapi.com`，域名绑定走 `api.qiniu.com`。通配符展开需要 `cdn/GetDomainList` 权限。 | ⚠️ |
| `ucloud-cdn` | UCloud CDN | `public_key`、`private_key` | `project_id` | 试运行和推送均通过 `GetUcdnDomainInfoList` 按 `PageIndex`（从 1 开始）分页读取全部域名并映射 DomainId。 | ⚠️ |
| `bunny-cdn` | Bunny CDN | `api_key`、`pull_zone_id` | — | 每个目标填写一个数字 Pull Zone ID。配置的域名（含通配符匹配到的主机名）必须已添加到该 Pull Zone；插件只上传并绑定证书，不会自动添加主机名。 | ⚠️ |
| `fastly-cdn` | Fastly CDN | `api_token` | `tls_configuration_id` | Token 需要 TLS 管理权限；TLS Configuration ID 留空时使用默认 TLS 配置。通配符只匹配已有 TLS 激活的域名。 | ⚠️ |
| `huawei-cdn` | Huawei Cloud CDN | `access_key_id`、`access_key_secret` | `enterprise_project_id` | `CDN.0414` 表示私钥格式不是 RSA；华为云仅支持 RSA 私钥。证书链问题返回其他 `CDN.04xx` 码；插件对 `CDN.0402`–`CDN.0414` 统一映射为 `-32602`。通配符展开复用 `cdn:configuration:queryDomainList`。 | ⚠️ |

`cert_region` 仅阿里云使用：留空或 `cn-hangzhou` 使用国内站端点 `cdn.aliyuncs.com`；`ap-southeast-1` 使用国际站端点 `cdn.ap-southeast-1.aliyuncs.com`。国内站和国际站不要混用。

## 域名规则

`cdn_domain` 使用宿主的 `list` 控件逐项编辑：每个条目一个域名，值以 JSON 数组字符串保存。

- 必须填写，允许 1–100 个条目，支持通配符；只接受主机名，不接受 IP 字面量。
- 旧版 textarea 值仍兼容：去除首尾空白后，不以 `[` 开头时按换行、回车、`,`、`;`、空格、制表符以及中文逗号 `，`、中文分号 `；`、顿号 `、` 分割；以 `[` 开头时按 JSON 数组解析，不再按分隔符切分。
- 条目小写化，去掉首尾空白和尾点；重复项只保留第一次出现的顺序。
- 精确条目必须是裸主机名，如 `cdn.example.com`；不能带协议、路径、端口、通配符或方括号。
- 通配符对所有 10 种目标可用，只允许条目首 label 为单个 `*.`，如 `*.example.com`。base 必须是合法裸主机名且至少 2 个 label；裸 `*`、多个通配符、非首 label 通配、单 label base（如 `*.com`）都会被拒绝。

### 通配符展开

配置含任一 `*.base` 条目时，部署前调用下表接口列出账号域名执行通配符展开；仅精确配置跳过这一展开列表调用（正常试运行/推送查询接口仍会调用，见下文说明）。插件把通配符匹配到的可部署主机名按字典序替换通配符，精确条目保持原位，最终输出按首次出现顺序去重（较早通配符匹配优先于之后的重复精确条目，错误注解跟随首次出现来源）；最终展开列表（含精确条目）不得超过 100 个实际域名，超过返回 `-32003`，字段 `cdn_domain`，不会截断。随后逐个推送实际主机名。匹配只跨一层子域名：`*.example.com` 匹配 `cdn.example.com`，不匹配 `example.com` 或 `a.b.example.com`。厂商侧只需存在匹配的可部署主机名，不需要配置字面量 `*.example.com` 域名。

| 目标 | 列域名接口 | 参与匹配的域名 | 通配符额外权限 |
| --- | --- | --- | --- |
| `aliyun-cdn` | `DescribeUserDomains` | 正常状态域名 | `cdn:DescribeUserDomains` |
| `tencent-cdn` | `DescribeDomains` | `Status == online` | `cdn:DescribeDomains` |
| `baidu-cdn` | `GET /v2/user/domains?status=RUNNING` | `RUNNING` | `QueryDomainList`（`domain/*`） |
| `volcengine-cdn` | `ListCdnDomains` | `Status == online` | 无（已需 `CDN:ListCdnDomains`） |
| `qiniu-cdn` | `GET /domain`（marker 分页） | `operatingState == success`，跳过 `type == wildcard` | `cdn/GetDomainList` |
| `ucloud-cdn` | `GetUcdnDomainInfoList` | 账号域名；设置 `project_id` 时限定项目，无状态过滤 | 无 |
| `bunny-cdn` | `GET /pullzone/{pull_zone_id}` 的 `Hostnames` | 已附加到该 Pull Zone 的主机名，排除系统/托管主机名 | 无 |
| `cloudflare-cdn` | `GET /zones/{zone_id}/dns_records?proxied=true` | 该 Zone 内代理的 `A`/`AAAA`/`CNAME` 记录 | Zone `DNS Read` |
| `fastly-cdn` | `GET /tls/activations` | 已有 TLS 激活的域名；设置 `tls_configuration_id` 时限定该配置 | 无 |
| `huawei-cdn` | `ListDomains`（`GET /v1.0/cdn/domains`） | `domain_status == online` | 无（已需 `cdn:configuration:queryDomainList`） |

## 安装

先把 `keys/primary.pub` 中以 `RW` 开头的那一行加入 **Preferences > Plugins > Trusted Publishers**，或在 `app.ini` 的 `[plugin]` 段设置：

```ini
[plugin]
TrustedPublicKeys = <RW...> LiMuhua
AllowCommunityPlugins = true
```

配置后签名包按受信任的社区发布者安装，不需要 DeveloperMode：

```bash
nginx-ui plugin install ./release/signed/io.github.limuhua.cdn-cert-1.1.5.tar.gz --enable --approve-permissions
```

也可在界面打开 **Plugins > Install plugin**，上传同一 `release/signed/io.github.limuhua.cdn-cert-1.1.5.tar.gz`，审阅并批准 `cert.deploy` 和 `network` 后启用。

无效签名（如打包后被修改）始终被拒绝，DeveloperMode 也不接受。

## 使用

以阿里云 CDN（默认列表第一项）为例：

1. 选择 **Aliyun CDN**，填写 AccessKey ID、AccessKey Secret，并在 **CDN域名** 列表逐条添加域名；国际站账号填写 `cert_region=ap-southeast-1`。
2. 选择具体证书或“全部证书”后保存。选择具体证书（`cert_id != 0`）时，保存会检查证书 SAN 是否覆盖域名；选择“全部证书”（`cert_id = 0`）跳过保存时 SAN 检查。
3. 先在测试域名上点 **Dry run（试运行）**，确认凭据可用、每个待部署域名已加入 CDN；配置通配符时，试运行先展开为匹配的实际主机名，需确认这些主机名处于可部署状态。
4. 试运行通过后再执行真实推送，然后在厂商 CDN 控制台确认 HTTPS 证书已更新。

其他目标只更换目标类型和凭据字段，步骤相同；务必先试运行并核对控制台。

### 试运行与真实推送

试运行只调用只读接口，不写入任何 CDN 配置。成功消息（英文）示例：

```text
Dry run: Aliyun CDN credentials and 3 CDN domains verified; would upload the certificate (expires 2027-01-01T00:00:00Z) with SSL enabled; current SSL status is off; current domain status is online. No changes were made (RequestId: ...).
```

真实推送成功消息示例：

```text
Certificate deployed to 3 CDN domains on the Aliyun CDN target with SSL enabled; expires 2027-01-01T00:00:00Z; RequestId: ...
```

在厂商 CDN 控制台逐个确认域名已启用 HTTPS 且证书正确，也可从外部验证：

```bash
openssl s_client -servername cdn.example.com -connect cdn.example.com:443 </dev/null \
  | openssl x509 -noout -subject -issuer -dates
```

## 行为与错误

- 通配符先展开为实际主机名，按最终列表顺序（精确条目原位、通配符匹配按字典序）串行处理，首个失败即停止；适配器仅调用厂商 CDN API 上传证书、查询状态并绑定 HTTPS，不新增/绑定/删除域名；试运行只调只读接口。
- 配置、CDN 域名或通配符展开错误返回 `-32003`；网络/厂商 5xx 返回 `-32000`；证书/私钥解析或配对失败、未知目标及腾讯云裸 `InvalidParameter` 返回 `-32602`。
- 自动推送失败按 30 秒、2 分钟、10 分钟重试，手动仅一次；重试重推整个域名列表，已用同证书域名仍成功；单次 CDN 请求超时 30 秒，单次 `deploy.push` 总超时 4 分钟（小于 Nginx UI 5 分钟）。
- 成功/试运行消息仅含域名数、到期时间、厂商公开状态与 RequestId；错误另可含字段名、条目位置、通配符条目及清洗后的厂商错误码/HTTP 状态；消息和日志不含域名、证书名、凭据、配置值、私钥或证书内容，日志仅写 stderr。

## 权限与安全

插件只请求以下两项权限，原因同时写在 `plugin.json` 的 `permission_reasons` 中，并由 Nginx UI 在安装界面展示：

| 权限 | 用途 |
| --- | --- |
| `cert.deploy` | Nginx UI 在部署时把证书、私钥和证书链交给插件；没有该权限插件无法工作。 |
| `network` | 调用所选 CDN 厂商 API，把证书绑定到加速域名。 |

`network_hosts` 声明全部 12 个端点：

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

Nginx UI 不强制限制插件的网络访问；`network_hosts` 只向安装者展示插件打算访问的主机。安装插件等同于信任发布者。通配符展开复用现有端点，`network_hosts` 仍为这 12 个端点；部分厂商的通配符展开列域名需要额外只读权限（见上表与“厂商权限与最小权限”）。

- Secret 由 Nginx UI 加密存储；插件只在内存中使用解密值，不写磁盘、日志或插件 KV 存储。
- `cert.deploy` 让插件收到证书私钥；限制 Nginx UI 配置目录、备份和宿主机访问权限。
- 保存目标时 `deploy.validate` 的证书上下文只含证书 PEM 和元数据，不含私钥；插件只读取 SAN。
- 只安装可信发布者的签名包，并核对信任锚。

## 厂商权限与最小权限

`cert.deploy` 和 `network` 是插件权限；CDN 厂商凭据是另一层权限。请为专用身份只授予下列动作，不要使用主账号凭据、全局 API Key 或管理员权限，并在厂商控制台核对策略。读动作用于试运行、推送前查询和通配符展开；写动作用于上传证书或绑定 HTTPS。额外通配符展开列域名动作（即下文只用于通配符展开的动作）只在配置了通配符条目、执行通配符展开时需要；精确域名配置跳过通配符展开，不需要这些额外动作。在正常流程中本就使用列表接口的厂商（UCloud、火山引擎试运行、华为云试运行、Fastly、Bunny），精确配置仍需其现有权限。按账号与地域调整策略；各厂商官方参考见下文。

### 阿里云 CDN

| 动作 | 读写 | 用途 |
| --- | --- | --- |
| `cdn:DescribeUserDomains` | 读 | 拉取账号 CDN 域名；仅在展开通配符条目时使用，精确配置不调用。 |
| `cdn:DescribeCdnDomainDetail` | 读 | 读取域名状态和当前 HTTPS 配置。 |
| `cdn:SetCdnDomainSSLCertificate` | 写 | 上传证书并为域名启用 HTTPS。 |

资源 `acs:cdn:*:*:domain/*`；策略 `Version` `1`、`Effect` `Allow`。创建专用 RAM 子账号，不要使用主账号 AccessKey 或 `AdministratorAccess`。精确域名列表跳过通配符展开，只需 `cdn:DescribeCdnDomainDetail` 和 `cdn:SetCdnDomainSSLCertificate`；`cdn:DescribeUserDomains` 仅通配符展开需要。按账号与地域调整策略，并在 RAM 控制台核对最新动作名。官方参考：[DescribeUserDomains](https://help.aliyun.com/zh/cdn/developer-reference/api-cdn-2018-05-10-describeuserdomains)、[DescribeCdnDomainDetail](https://help.aliyun.com/zh/cdn/developer-reference/api-cdn-2018-05-10-describecdndomaindetail)、[SetCdnDomainSSLCertificate](https://help.aliyun.com/zh/cdn/developer-reference/api-cdn-2018-05-10-setcdndomainsslcertificate)。

### Cloudflare CDN

为 API Token 授予 Zone 级 `SSL and Certificates` 权限：试运行需要 Read，真实推送需要 Edit。`DNS Read`（列出代理 DNS 记录）仅通配符展开需要；精确域名列表不需要。Token 限定到目标 Zone；不需要 Zone:Read 或任何 Account 权限；不要授予全局 API Key 或管理员权限。官方参考：[创建自定义证书](https://developers.cloudflare.com/api/ssl/custom-certificates/methods/create/)。

### 腾讯云 CDN

- 动作：`cdn:DescribeDomainsConfig`（读，读取域名配置，供试运行和推送使用）、`cdn:UpdateDomainConfig`（写，更新 HTTPS 证书配置）、`cdn:DescribeDomains`（读，仅展开通配符时列出账号在线域名）。

策略需 `version` `2.0`、`Effect` `Allow`，允许上述动作且资源为 `*`。真实推送会先读取域名现有配置再更新，因此凭据同时需要读和写动作。精确域名列表跳过通配符展开，不需要 `cdn:DescribeDomains`。

更新 HTTPS 配置时只回传合法可写字段：保留 HTTP/2、OCSP Stapling、Spdy、VerifyClient、HSTS、TLS 版本等已有可写值；不发送响应中的 null、`SslStatus`、`CertId`、`ServerCertificate` 等只读或未知字段。裸 `InvalidParameter` 归类为 `-32602`（`InvalidParams`）。官方参考：[CDN 控制台权限说明](https://cloud.tencent.com/document/product/228/41867)。

### 百度智能云 CDN

- 权限：`QueryDomainCerts`（读，查询域名已绑定的证书）、`UpsertDomainCerts`（写，新增或替换域名绑定的证书）、`QueryDomainList`（读，仅展开通配符时列出 `RUNNING` 域名）。

最小权限应创建只包含所需权限的自定义 ACL：`service` `bce:cdn`，`region` `*`，`resource` `domain/*`（单域名可换 `domain/{domainName}`），`effect` `Allow`，`permission` 数组为 `["QueryDomainCerts", "UpsertDomainCerts"]`，仅通配符再追加 `QueryDomainList`。精确域名配置跳过通配符展开，不需要 `QueryDomainList`。系统策略 `CdnReadAccessPolicy`（只读）、`CdnOperateAccessPolicy`（操作）和 `CdnFullAccessPolicy`（完全访问）范围都比本插件所需更宽。官方参考：[CDN 证书 API 权限](https://cloud.baidu.com/doc/CDN/s/zk04vd3kw)。

### 火山引擎 CDN

| 动作 | 读写 | 用途 |
| --- | --- | --- |
| `CDN:ListCdnDomains` | 读 | 试运行按域名精确查询，推送分批部署；通配符展开列出账号域名并复用该接口。 |
| `CDN:AddCertificate` | 写 | 上传证书到 CDN 证书托管。 |
| `CDN:BatchDeployCert` | 写 | 把证书绑定到域名。 |
| `IAM:Get*`、`IAM:List*` | 读 | 厂商 IAM 授权链路必需。 |

策略允许上述动作且资源为 `*`。策略必须包含 `IAM:Get*` 和 `IAM:List*`；受限身份缺少 `IAM:Get*` 和 `IAM:List*` 时 CDN 调用会失败（要求来自自定义策略页）。试运行调用 `ListCdnDomains` 按域名精确查询（推送分批部署，不列全量）；通配符展开仅额外调用同一 `ListCdnDomains` 列出账号域名，不需要额外权限或端点。官方参考：[火山引擎系统预设策略](https://www.volcengine.com/docs/information-delivery-network/system-pre-set-strategy) 和 [自定义策略](https://www.volcengine.com/docs/information-delivery-network/user-defined-policies)。

### 七牛云 CDN

- 动作：`cdn/GetDomainInfo`（读，读取域名状态和当前 HTTPS 协议）、`cdn/UpdateHttps`（写，绑定证书并启用 HTTPS）、`cdn/GetDomainList`（读，仅展开通配符时列出 `operatingState` 为 success 的域名，跳过 `type` 为 wildcard 的条目）。

使用 QRN 资源把策略限定到目标域名，并在七牛 IAM 控制台核对生成的 QRN。精确域名配置跳过通配符展开，不需要 `cdn/GetDomainList`。证书上传使用 `POST /sslcert`，其 IAM Action 未在官方 CDN 操作表中公开，无法从官方文档确认；请在七牛 IAM 控制台核对。官方参考：[七牛 CDN 操作](https://developer.qiniu.com/af/12493/cdn-actions)。

### UCloud CDN

UCloud 存在 IAM 和 AccessKey 授权模型，但公开的 UCDN 文档没有列出 `GetUcdnDomainInfoList`、`AddCertificate`、`UpdateUcdnDomainHttpsConfigV2` 的 IAM Action 名与策略语法，确切的最小权限策略无法从官方文档确认。试运行和推送均调用 `GetUcdnDomainInfoList` 映射 DomainId；通配符展开复用同一接口（设置 `project_id` 时按项目范围），不需要额外权限。使用专用最小权限子账号，并在部署前于 UCloud 控制台确认其 UCDN 权限。官方参考：[GetUcdnDomainInfoList](https://docs.ucloud.cn/api/ucdn-api/get_ucdn_domain_info_list)。

### Bunny CDN

创建 scoped API Key，授予 `PullZone.Read` 和 `PullZone.Update`，并把资源限定到目标 Pull Zone。试运行和推送读取 `GET /pullzone/{pull_zone_id}`；通配符展开复用该接口读取 Pull Zone 主机名，复用现有权限，不需要新增权限。账号级 API Key 权限过宽，不满足最小权限。官方参考：[Scoped API keys](https://bunny.net/docs/api-reference/scoped-api-keys)。

### Fastly CDN

写操作使用带 `tls_admin` 角色的 Token，只读试运行可用 `tls_viewer`，或使用带 `tls_access:true` 的单角色 Token。试运行和推送按域名调用 `GET /tls/activations` 并读取 `GET /tls/configurations`；通配符展开复用 `GET /tls/activations` 和现有 TLS 权限，无新增端点或权限。Token scope 写为 `global`、只读为 `global:read`；不存在 `tls:read` 或 `tls:write`。官方参考：[User API tokens](https://www.fastly.com/documentation/reference/api/auth-tokens/user/) 和 [Automation Tokens](https://www.fastly.com/documentation/reference/api/auth-tokens/automation/)。

### 华为云 CDN

| 动作 | 读写 | 用途 |
| --- | --- | --- |
| `cdn:configuration:queryDomainList` | 读 | 试运行按域名精确查询 `GET /v1.0/cdn/domains`；通配符展开列出账号域名并复用该接口，匹配 `online` 域名。 |
| `cdn:configuration:queryDomain` | 读 | 读取单个域名配置。 |
| `cdn:configuration:queryDomains` | 读 | 读取多个域名配置。 |
| `cdn:configuration:ModifyHttpsConf` | 写 | 更新 HTTPS 证书配置。 |

策略 `Version` `1.1`、`Effect` `Allow`，允许上述动作且资源为 `cdn:*:*:*:domain/*`。官方策略参考：[CDN 策略授权](https://support.huaweicloud.com/api-cdn/cdn_02_0122.html)。

## 支持平台（Supported platforms）

| 平台键 | 文件 | 说明 |
| --- | --- | --- |
| `linux-amd64` | `dist/linux-amd64/cdn-cert` | 常见 x86_64 Linux 服务器。 |
| `linux-arm64` | `dist/linux-arm64/cdn-cert` | ARM64 Linux 服务器、部分容器环境。 |
| `windows-amd64` | `dist/windows-amd64/cdn-cert.exe` | Windows x64 上的 Nginx UI。 |
| `darwin-arm64` | `dist/darwin-arm64/cdn-cert` | Apple Silicon macOS。 |

四个可执行文件都是 `CGO_ENABLED=0` 的静态二进制，路径与 `plugin.json` 的 `server.executables` 一一对应；Nginx UI 安装插件包时按清单设置执行权限。

## 排错

| 现象 / 错误 | 原因与处理 |
| --- | --- |
| `-32003`，字段为凭据（如 `access_key_id`、`secret_id`、`api_token`） | 凭据为空、格式错误、已禁用，或账号没有对应 CDN 权限。检查密钥状态和最小权限策略。 |
| `-32003`，字段 `access_key_secret` 等 Secret | Secret 不正确，或服务器时钟偏差导致签名失败。核对 Secret，并确保系统时间与 NTP 同步。 |
| `-32003`，字段 `cdn_domain`（推送或试运行） | 列表为空、超过 100 个、条目格式非法（含 IP、scheme、路径、格式错误的通配符、方括号）、域名未加入 CDN/未开启 HTTPS，或叶证书 SAN 不覆盖该条目。失败涉及具体条目时消息指出 `entry N of M`（展开后为 `expanded entry N of M` 加原始条目后缀），不回显域名值。 |
| 保存目标时 `-32003`，字段 `cdn_domain` | 绑定的具体证书 SAN 未覆盖某个精确条目，或 `*.example.com` 通配符条目缺少同名通配符 SAN。保存时校验只看配置的通配符条目，不展开、不联网、不检查私钥。检查证书 SAN，或把目标改为绑定所有证书（`cert_id = 0`）。 |
| `-32003`，字段 `cdn_domain`，通配符条目零匹配 | 消息含 `wildcard entry N of M`，不回显域名。目标账号/Zone/项目/Pull Zone 或 TLS 配置内没有匹配且处于可部署状态的主机名；按“通配符展开”表的接口与状态过滤检查（如腾讯云/火山/华为仅 online、百度仅 RUNNING、七牛 `operatingState` success、UCloud 按账号或 `project_id`、Bunny 主机名已附加、Cloudflare 代理的 A/AAAA/CNAME、Fastly 已有 TLS 激活），修复主机名状态或缩小通配符范围后重试。 |
| `-32003`，字段 `cdn_domain`，通配符展开超过 100 个 | 最终展开列表（含精确条目）超过 100 个上限；返回 `-32003`，字段 `cdn_domain`，消息只报实际数量和 100 上限，不回显域名，不截断。缩小通配符范围或改为配置精确主机名。 |
| `-32003`，通配符目标上字段为凭据（如 `access_key_id`、`secret_id`、`access_key`、`public_key`、`api_token`） | 凭据缺少列域名权限：阿里云 `cdn:DescribeUserDomains`、腾讯云 `cdn:DescribeDomains`、百度 `QueryDomainList`（`domain/*`）、七牛 `cdn/GetDomainList`、Cloudflare Zone `DNS Read`；火山 `CDN:ListCdnDomains`、华为 `cdn:configuration:queryDomainList` 复用已有列域名权限。按“厂商权限与最小权限”补上；这些额外动作仅在配置通配符条目并执行通配符展开时需要。精确域名列表不触发通配符展开，不需要这些额外动作（Cloudflare `DNS Read` 同理）；但 UCloud、火山引擎、Fastly、Bunny、华为云正常试运行/推送仍调用各自的现有列表/查询接口，原有权限照常需要。 |
| `-32003`，字段 `cdn_domain`，证书 SAN 未覆盖通配符展开后的域名 | 推送时按展开后的实际域名校验 SAN，失败只报展开后列表的 `entry N of M`，不标明原始通配符条目；保存时跳过 SAN 校验（`cert_id = 0` 或宿主无上下文）或绑定的证书不含覆盖实际域名的精确 SAN 或单层通配符时会出现。选择覆盖实际域名的证书，或让证书包含对应 `*.base` 通配符 SAN。 |
| `-32003`，字段 `cert_region` | 阿里云只允许留空、`cn-hangzhou`、`ap-southeast-1`；国内站和国际站不要混用。 |
| `-32000` | 网络、代理、限流、超时或厂商内部错误。消息可能包含清洗后的厂商错误码或 HTTP 状态码；超时和取消消息不带错误码或状态码。单次 API 超时 30 秒，单次推送总超时 4 分钟。检查主机出网与代理设置。 |
| `Invalid params`（`-32602`） | 证书与私钥不匹配、PEM 为空或无法解析，或目标类型不在插件注册表中。重新签发/重新选择证书后重试。 |
| 腾讯云返回裸 `InvalidParameter`（`-32602`） | 插件把裸 `InvalidParameter`/`InvalidParameterValue` 归类为 `-32602`（`InvalidParams`），消息只含清洗后的错误码，不回显厂商 message。检查证书链、私钥和域名 HTTPS 配置。 |
| Bunny 推送提示 `pull zone does not contain this CDN domain` | 配置的主机名尚未添加到对应 Pull Zone。插件只上传并绑定证书，不会自动添加主机名；先在 Bunny CDN 控制台把主机名加入 Pull Zone，再重新部署。 |
| Cloudflare 自定义证书失败 | Zone 套餐不是 Business 或 Enterprise；升级套餐或改用其他目标。 |
| Huawei `CDN.0414` | 华为云要求 RSA 私钥，`CDN.0414` 表示私钥格式不是 RSA；转换为 RSA PEM 后重试。证书链问题返回其他 `CDN.04xx` 码；插件对 `CDN.0402`–`CDN.0414` 统一映射为 `-32602`（`InvalidParams`），请查看消息中的厂商错误码。 |
| Volcengine 真实推送在上传证书阶段失败 | 账号未开通 CDN 证书托管（`cdn_cert_hosting`）。提交工单开通后重试；试运行不执行上传，仍可能通过。 |
| Fastly 返回 `401` 或 `403` | API Token 缺少 TLS 管理权限；改用具备 TLS 管理权限的 Token，或换用其他目标。 |
| 试运行成功但真实推送失败 | 试运行只验证凭据和域名存在。真实推送还要求证书链、私钥和证书内容被厂商接受；串行推送在第一个失败域名处停止，查看返回的厂商错误码。 |
| 界面看不到某个 CDN 目标 | 插件未启用、未批准 `cert.deploy` 权限，或 Nginx UI 版本低于 3.2.0（manifest 的 `min_nginx_ui_version`）。 |
| 保存失败只看到 “Failed to save data” | Nginx UI 3.0.9 的 toast 会覆盖插件的详细错误；3.1.0+ 已修复，当前版本要求 ≥ 3.2.0。仅 3.0.9 需要 `patches/nginx-ui-3.0.9-plugin-toast.patch`。 |
| 界面语言已切换，但试运行/推送成功消息仍为英文 | 预期行为：只有校验错误明细（缺少域名、SAN 未覆盖）随 `deploy.validate` / `deploy.push` 的 `locale` 本地化；成功消息、厂商错误和日志仍为英文。若明细也未本地化，确认宿主发送的是精确语言码（如 `zh_CN`，而不是 `zh-CN`）。 |

## 许可证

AGPL-3.0，版权 LiMuhua 2026。见根目录 `LICENSE`。
