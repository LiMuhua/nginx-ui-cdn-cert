# CDN 证书部署

[English](README.en.md)

Nginx UI 的 CDN 证书部署插件。Nginx UI 通过 `cert.deploy` 能力把证书、私钥和证书链交给插件，插件再把它们推送到所选 CDN 厂商的加速域名。

## 功能

- `cert.deploy` 集成：证书签发、续期或手动部署时，Nginx UI 按绑定关系启动插件进程并调用 `deploy.push`。
- 支持 10 种部署目标：阿里云、腾讯云、华为云、百度智能云、火山引擎、七牛云、UCloud、Cloudflare、Bunny、Fastly CDN。
- 一个目标可填写 1–100 个域名条目，按换行、英文逗号、分号、顿号、空格或制表符分隔，自动小写化并去重。
- 阿里云 CDN 支持 `*.example.com` 形式的通配符条目：部署前用 `DescribeUserDomains` 拉取账号下的 CDN 域名，展开为匹配的正常状态域名后逐域更新；成功消息和日志中的计数为实际展开的 N。
- 推送前校验证书与私钥配对，并要求叶证书的 DNS SAN 覆盖每一个展开后的域名。
- 支持试运行：只调用只读接口检查凭据和域名，不写入任何 CDN 配置。
- 幂等重试：重试会重新推送整个域名列表，已使用同一证书的域名仍返回成功。
- 证书、私钥和凭据只在部署进程内存中处理，不写入磁盘或插件 KV 存储。

## 支持厂商

| 目标类型 | 厂商 | 必填字段 | 可选字段 | 说明 |
| --- | --- | --- | --- | --- |
| `aliyun-cdn` | Aliyun CDN | `access_key_id`、`access_key_secret` | `cert_region` | 国内站默认 `cn-hangzhou`；国际站使用 `ap-southeast-1`。每个条目支持一个前导 `*.` 通配符，部署前通过 `DescribeUserDomains` 展开；仅精确域名列表不会调用该接口。 |
| `tencent-cdn` | Tencent Cloud CDN | `secret_id`、`secret_key` | — | 使用腾讯云 CDN 证书接口。 |
| `huawei-cdn` | Huawei Cloud CDN | `access_key_id`、`access_key_secret` | `enterprise_project_id` | `CDN.0414` 表示私钥格式不是 RSA；华为云官方仅支持 RSA 私钥。证书链问题会返回其他 `CDN.04xx` 码；插件对 `CDN.0402`–`CDN.0414` 统一映射为 `-32602`。 |
| `baidu-cdn` | Baidu AI Cloud CDN | `access_key_id`、`secret_access_key` | — | 使用百度智能云 CDN 证书接口。 |
| `volcengine-cdn` | Volcengine CDN | `access_key_id`、`secret_access_key` | — | 先以 `Source=cdn_cert_hosting` 上传到 CDN 证书托管，再按域名部署证书。账号需先提交工单开通 CDN 证书托管；未开通时真实推送会失败。 |
| `qiniu-cdn` | Qiniu CDN | `access_key`、`secret_key` | — | 证书上传走 `fusion.qiniuapi.com`，域名绑定走 `api.qiniu.com`。 |
| `ucloud-cdn` | UCloud CDN | `public_key`、`private_key` | `project_id` | 通过 `GetUcdnDomainInfoList` 按 `PageIndex`（从 1 开始）分页读取全部域名。 |
| `cloudflare-cdn` | Cloudflare CDN | `api_token`、`zone_id` | — | 使用 Zone 自定义证书，Zone 需要 Business 或 Enterprise 套餐。 |
| `bunny-cdn` | Bunny CDN | `api_key`、`pull_zone_id` | — | 每个目标填写一个数字 Pull Zone ID。 |
| `fastly-cdn` | Fastly CDN | `api_token` | `tls_configuration_id` | Token 需要 TLS 管理权限；TLS Configuration ID 留空时使用默认 TLS 配置。 |

所有目标都应在测试域名上先试运行、再真实推送，并核对厂商控制台结果。

## 工作原理

1. 证书在 Nginx UI 中签发、续期或手动推送时，Nginx UI 按绑定关系启动插件进程并调用 `deploy.push`。
2. 插件解析目标配置。若存在阿里云通配符条目，先调用 `DescribeUserDomains` 拉取账号下的 CDN 域名并展开条目；仅精确域名配置会跳过这次联网。随后校验证书与私钥是否配对、证书是否覆盖所有展开后的域名；这项校验不联网。
3. 对应的 provider 适配器用自己的签名协议调用厂商 CDN API：上传证书、查询域名状态并绑定 HTTPS 配置。试运行只调用只读查询接口；真实推送才会写入。
4. 域名按配置顺序串行处理；第一个失败即停止，不会继续处理后续域名。配置或 CDN 域名错误返回 `-32003`（`InvalidConfig`）；网络与厂商 5xx 错误返回 `-32000`（`Internal`）；证书/私钥无法解析或配对失败、以及未知目标，返回 `-32602`（`InvalidParams`）。失败针对具体条目时，字段为 `cdn_domain` 的 `-32003` 消息会标注 `entry N of M`；展开超过 100 个域名只报展开后的实际数量和 100 上限。
5. Nginx UI 只在自动推送失败后按 30 秒、2 分钟、10 分钟重试；手动按需推送只尝试一次。单次 CDN API 请求超时 30 秒，单次 `deploy.push` 总超时 4 分钟，小于 Nginx UI 的 5 分钟等待。
6. 成功和试运行消息只包含域名数量、到期时间、厂商公开状态与 RequestId。错误消息还可能包含出错字段名、`entry N of M`，以及清洗后的厂商错误码或 HTTP 状态码。消息和日志都不包含域名、凭据、私钥或证书内容；日志只写 stderr。

## 安装

### 未签名包（需要 DeveloperMode）

未签名包会被 Nginx UI 默认拒绝，只能在测试或受控实例上安装：

1. 打开 **Preferences（偏好设置）> Plugins（插件）> Developer Mode（开发者模式）**。
2. 打开 **Plugins > Install plugin**，上传 `io.github.limuhua.cdn-cert-2.1.1.tar.gz`。
3. 审阅权限列表，批准 `cert.deploy` 和 `network`。
4. 安装完成后启用插件。

也可以使用命令行：

```bash
nginx-ui plugin install ./release/io.github.limuhua.cdn-cert-2.1.1.tar.gz --enable --approve-permissions
```

### 签名包（community 信任）

签名包需要先把 `keys/primary.pub` 中以 `RW` 开头的那一行加入 **Preferences > Plugins > Trusted Publishers**，或在 `app.ini` 的 `[plugin]` 段设置：

```ini
[plugin]
TrustedPublicKeys = <RW...> LiMuhua
AllowCommunityPlugins = true
```

配置完成后，签名包按受信任的社区发布者安装，不需要 DeveloperMode：

```bash
nginx-ui plugin install ./release/signed/io.github.limuhua.cdn-cert-2.1.1.tar.gz --enable --approve-permissions
```

无效签名（例如打包后被修改）始终会被拒绝，DeveloperMode 也不会接受。

## 配置

### 通用域名规则

`cdn_domain` 是唯一的多行字段。精确条目规则对所有 10 种目标一致；通配符条目仅阿里云 CDN 接受：

- 按换行、回车、英文逗号 `,`、分号 `;`、空格、制表符，以及中文逗号 `，`、分号 `；`、顿号 `、` 分割。
- 条目会小写化、去掉首尾空白和尾点；重复项只保留第一次出现的顺序。
- 必须填写 1–100 个条目；本目标只接受主机名，不接受 IP 字面量。
- 精确条目必须是裸主机名，例如 `cdn.example.com`；不能带协议、路径、端口、通配符或方括号。
- 只有 `aliyun-cdn` 接受通配符，且只允许条目首 label 为单个 `*.`，例如 `*.example.com`。base 必须是合法裸主机名且至少 2 个 label。裸 `*`、多个通配符、非首 label 通配、单 label base（如 `*.com`）都会被拒绝。其余 9 家厂商明确拒绝通配符条目。
- 阿里云通配符在部署前展开：插件调用 `DescribeUserDomains` 拉取账号下的 CDN 域名，替换为匹配的主机名。只返回正常状态域名；审核中、审核失败、配置失败的域名不会返回，需先在控制台修复。零匹配返回 `-32003`，字段为 `cdn_domain`。
- 展开后最多 100 个实际域名。不含通配符的配置不会调用 `DescribeUserDomains`，精确条目行为不变。
- 推送前要求叶证书的 DNS SAN 精确匹配每个展开后的域名，或由单层通配符覆盖。`*.example.com` 覆盖 `cdn.example.com`，不覆盖裸 `example.com`，也不覆盖 `a.b.example.com`。
- 单个域名的推送或试运行检查失败且字段为 `cdn_domain` 时，返回 `-32003`，消息指出 `entry N of M`，不会回显域名值。展开后的通配符按展开后的域名列表计数（`expanded entry N of M`），这类逐域失败消息还会以 `expanded from wildcard entry N of M` 标明原始通配符条目。证书 SAN 校验失败只报展开后列表的 `entry N of M`，展开超过 100 个域名只报展开后的数量与 100 上限；两者都不标明原始通配符条目。

Nginx UI 宿主把 `textarea` 固定渲染为 4 行，插件清单也没有 `rows` 或动态列表字段类型，因此本插件只提供一个多行文本框，不支持逐行添加/删除按钮。把域名用上面的任一分隔符写进同一个字段即可。

### 目标凭据

上方的厂商表列出了每个目标的必填字段和可选字段。`secret: true` 字段由 Nginx UI 加密存储并在界面遮罩；插件收到的是解密后的字符串。

`cert_region` 仅阿里云使用：留空或 `cn-hangzhou` 使用国内站端点 `cdn.aliyuncs.com`；`ap-southeast-1` 使用国际站端点 `cdn.ap-southeast-1.aliyuncs.com`。国内站和国际站不要混用。

## 权限

插件只请求以下两项权限，原因同时写在 `plugin.json` 的 `permission_reasons` 中，并由 Nginx UI 在安装界面展示：

| 权限 | 用途 |
| --- | --- |
| `cert.deploy` | Nginx UI 在部署时把证书、私钥和证书链交给插件；没有该权限插件无法工作。 |
| `network` | 插件需要调用所选 CDN 厂商的 API，把证书绑定到加速域名。 |

`network_hosts` 声明了全部 12 个端点：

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

Nginx UI 不强制限制插件的网络访问；`network_hosts` 只是向安装者展示插件打算访问的主机。安装插件等同于信任发布者，请结合安全说明评估。

通配符展开复用现有阿里云端点。插件没有为它新增权限，`network_hosts` 仍为上面的 12 个端点。

## 支持平台（Supported platforms）

| 平台键 | 文件 | 说明 |
| --- | --- | --- |
| `linux-amd64` | `dist/linux-amd64/aliyun-cdn-cert` | 常见 x86_64 Linux 服务器。 |
| `linux-arm64` | `dist/linux-arm64/aliyun-cdn-cert` | ARM64 Linux 服务器、部分容器环境。 |
| `windows-amd64` | `dist/windows-amd64/aliyun-cdn-cert.exe` | Windows x64 上的 Nginx UI。 |
| `darwin-arm64` | `dist/darwin-arm64/aliyun-cdn-cert` | Apple Silicon macOS。 |

四个可执行文件都是 `CGO_ENABLED=0` 的静态二进制，路径与 `plugin.json` 的 `server.executables` 一一对应。Nginx UI 安装插件包时会按清单设置执行权限。

## 快速开始

1. 在证书部署目标页面选择 **Aliyun CDN**（默认列表第一项）。
2. 填写阿里云 AccessKey ID、AccessKey Secret 和 `cdn_domain`；国际站账号再填写 `cert_region=ap-southeast-1`。
3. 保存目标，再把该目标绑定到某个证书或“全部证书”。
4. 先点 **Dry run（试运行）**，确认凭据可用、每个域名都已加入阿里云 CDN。
5. 试运行通过后再执行真实推送，然后在阿里云 CDN 控制台确认 HTTPS 证书已更新。

其他目标的步骤相同，只是凭据字段和目标类型不同；务必先试运行并核对控制台。

## 验证

### 试运行

试运行只调用只读接口，成功后返回类似：

```text
Dry run: Aliyun CDN credentials and 3 CDN domains verified; would upload the certificate (expires 2027-01-01T00:00:00Z) with SSL enabled; current SSL status is off; current domain status is online. No changes were made (RequestId: ...).
```

### 真实推送

真实推送成功的消息只包含域名数量、到期时间和 RequestId，例如：

```text
Certificate deployed to 3 CDN domains on the Aliyun CDN target with SSL enabled; expires 2027-01-01T00:00:00Z; RequestId: ...
```

消息和日志不会包含域名、证书名、AccessKey、私钥或 config 值。

### 控制台与外部检查

1. 在厂商 CDN 控制台逐个检查域名已启用 HTTPS，且证书为预期证书。
2. 从外部验证任一域名：

```bash
openssl s_client -servername cdn.example.com -connect cdn.example.com:443 </dev/null \
  | openssl x509 -noout -subject -issuer -dates
```

## 排错

| 现象 / 错误 | 原因与处理 |
| --- | --- |
| `-32003`，字段为凭据（如 `access_key_id`、`secret_id`、`api_token`） | 凭据为空、格式错误、已禁用，或账号没有对应 CDN 权限。检查密钥状态和最小权限策略。 |
| `-32003`，字段 `access_key_secret` 等 Secret | Secret 不正确或服务器时钟偏差导致签名失败。核对 Secret，并确保系统时间与 NTP 同步。 |
| `-32003`，字段 `cdn_domain` | 列表为空、超过 100 个、条目格式非法（含 IP、scheme、路径、其他厂商的通配符、格式错误的阿里云通配符、方括号）、域名未加入 CDN/未开启 HTTPS，或叶证书 SAN 不覆盖该条目。失败涉及具体条目时，消息会指出 `entry N of M`，不回显域名值。 |
| `-32003`，阿里云通配符目标上字段为 `access_key_id` | RAM 策略缺少 `cdn:DescribeUserDomains`，通配符展开无法拉取账号域名。按“厂商权限”一节补上该动作。仅精确域名列表不会调用此接口，也不需要该动作。 |
| `-32003`，阿里云通配符目标上字段为 `cdn_domain` | 通配符没有匹配到任何正常状态 CDN 域名，或展开后超过 100 个实际域名。检查 base 与账号、缩小通配范围，或等待新域名进入正常状态。零匹配消息会标明通配符条目，不回显域名；超限消息只报告展开后的实际数量和 100 上限。 |
| 预期域名未被阿里云通配符覆盖 | 审核中、审核失败、配置失败的域名不会被 `DescribeUserDomains` 返回。先在 CDN 控制台修复域名状态，再重新部署。 |
| `-32003`，字段 `cert_region` | 阿里云只允许留空、`cn-hangzhou`、`ap-southeast-1`；国内站和国际站不要混用。 |
| `-32000` | 网络、代理、限流、超时或厂商内部错误。消息可能包含清洗后的厂商错误码或 HTTP 状态码；超时和取消消息不带错误码或状态码。单次 API 超时 30 秒，单次推送总超时 4 分钟。检查主机出网与代理设置。 |
| `Invalid params`（`-32602`） | 证书与私钥不匹配、PEM 为空或无法解析，或目标类型不在插件注册表中。重新签发/重新选择证书后重试。 |
| 界面看不到某个 CDN 目标 | 插件未启用、未批准 `cert.deploy` 权限，或 Nginx UI 版本低于 3.0.0。 |
| Cloudflare 自定义证书失败 | Zone 套餐不是 Business 或 Enterprise；升级套餐或改用其他目标。 |
| Huawei `CDN.0414` | 华为云要求 RSA 私钥，`CDN.0414` 表示私钥格式不是 RSA。请转换为 RSA PEM 后重试。证书链问题会返回其他 `CDN.04xx` 码；插件对 `CDN.0402`–`CDN.0414` 统一映射为 `-32602`（`InvalidParams`），请查看消息中的厂商错误码。 |
| Volcengine 真实推送在上传证书阶段失败 | 账号未开通 CDN 证书托管（`cdn_cert_hosting`）。提交工单开通后重试；试运行不执行上传，仍可能通过。 |
| Fastly 返回 `401` 或 `403` | API Token 缺少 TLS 管理权限；请改用具备 TLS 管理权限的 Token，或换用其他目标。 |
| 试运行成功但真实推送失败 | 试运行只验证凭据和域名存在。真实推送还要求证书链、私钥和证书内容被厂商接受；串行推送在第一个失败域名处停止，查看返回的厂商错误码。 |

## 安全与最小权限

阿里云建议创建专用 RAM 子账号，只授予本插件用到的三个动作，不要使用主账号 AccessKey，也不要使用 `AdministratorAccess`：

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

仅精确域名列表只使用 `cdn:DescribeCdnDomainDetail` 和 `cdn:SetCdnDomainSSLCertificate`；只有通配符展开才需要 `cdn:DescribeUserDomains`。请按账号与地域调整策略，并在 RAM 控制台核对最新动作名。其他厂商同样遵循最小权限：只授予查询域名和更新 HTTPS/证书配置所需的范围，例如 Cloudflare Token 只授予对应 Zone 的自定义证书编辑权限，不要授予全局 API Key 或管理员权限。“厂商权限”一节列出了每个目标的最小动作和官方参考。

- Secret 由 Nginx UI 加密存储；插件进程只在内存中使用解密后的值，不写磁盘、日志或插件 KV 存储。
- `cert.deploy` 会让插件收到证书私钥。请限制 Nginx UI 配置目录、备份和宿主机的访问权限。
- 请只安装可信来源、最好已签名的插件包。

## 厂商权限

`cert.deploy` 和 `network` 是插件权限；CDN 厂商凭据是另一层权限。请为专用身份只授予下列动作，并在厂商控制台核对策略。读动作用于试运行和推送前查询；写动作用于上传证书或绑定 HTTPS。

### 阿里云 CDN

| 动作 | 读写 | 用途 |
| --- | --- | --- |
| `cdn:DescribeUserDomains` | 读 | 拉取账号下的 CDN 域名；仅在展开通配符条目时使用。 |
| `cdn:DescribeCdnDomainDetail` | 读 | 读取域名状态和当前 HTTPS 配置。 |
| `cdn:SetCdnDomainSSLCertificate` | 写 | 上传证书并为域名启用 HTTPS。 |

资源：`acs:cdn:*:*:domain/*`。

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

仅精确域名列表只使用 `cdn:DescribeCdnDomainDetail` 和 `cdn:SetCdnDomainSSLCertificate`；只有通配符展开才需要 `cdn:DescribeUserDomains`。官方参考：

- [DescribeUserDomains](https://help.aliyun.com/zh/cdn/developer-reference/api-cdn-2018-05-10-describeuserdomains)
- [DescribeCdnDomainDetail](https://help.aliyun.com/zh/cdn/developer-reference/api-cdn-2018-05-10-describecdndomaindetail)
- [SetCdnDomainSSLCertificate](https://help.aliyun.com/zh/cdn/developer-reference/api-cdn-2018-05-10-setcdndomainsslcertificate)

### 腾讯云 CDN

| 动作 | 读写 | 用途 |
| --- | --- | --- |
| `cdn:DescribeDomainsConfig` | 读 | 读取域名配置，供试运行和推送使用。 |
| `cdn:UpdateDomainConfig` | 写 | 更新 HTTPS 证书配置。 |

真实推送会先读取域名现有配置再更新，因此用于推送的凭据同时需要读和写动作。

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

官方参考：[CDN 控制台权限说明](https://cloud.tencent.com/document/product/228/41867)

### 华为云 CDN

| 动作 | 读写 | 用途 |
| --- | --- | --- |
| `cdn:configuration:queryDomainList` | 读 | 列出 CDN 域名。 |
| `cdn:configuration:queryDomain` | 读 | 读取单个域名配置。 |
| `cdn:configuration:queryDomains` | 读 | 读取多个域名配置。 |
| `cdn:configuration:ModifyHttpsConf` | 写 | 更新 HTTPS 证书配置。 |

自定义 IAM 策略骨架：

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

官方策略参考：[CDN 策略授权](https://support.huaweicloud.com/api-cdn/cdn_02_0122.html)

### 百度智能云 CDN

| 权限 | 读写 | 用途 |
| --- | --- | --- |
| `QueryDomainCerts` | 读 | 查询域名已绑定的证书。 |
| `UpsertDomainCerts` | 写 | 新增或替换域名绑定的证书。 |

最小权限应创建只包含这两个权限的自定义 ACL。账号还提供系统策略 `CdnReadAccessPolicy`（只读）、`CdnOperateAccessPolicy`（操作）和 `CdnFullAccessPolicy`（完全访问），范围都比本插件所需更宽。

ACL 示例：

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

单域名可把 `domain/*` 换成 `domain/{domainName}`。

官方参考：[CDN 证书 API 权限](https://cloud.baidu.com/doc/CDN/s/zk04vd3kw)

### 火山引擎 CDN

| 动作 | 读写 | 用途 |
| --- | --- | --- |
| `CDN:ListCdnDomains` | 读 | 列出 CDN 域名及其状态。 |
| `CDN:AddCertificate` | 写 | 上传证书到 CDN 证书托管。 |
| `CDN:BatchDeployCert` | 写 | 把证书绑定到域名。 |
| `IAM:Get*`、`IAM:List*` | 读 | 厂商 IAM 授权链路必需。 |

策略 JSON：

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

策略必须包含 `IAM:Get*` 和 `IAM:List*`；受限身份缺少它们时 CDN 调用会失败。该要求来自自定义策略页。官方参考：[火山引擎系统预设策略](https://www.volcengine.com/docs/information-delivery-network/system-pre-set-strategy) 和 [自定义策略](https://www.volcengine.com/docs/information-delivery-network/user-defined-policies)。

### 七牛云 CDN

| 动作 | 读写 | 用途 |
| --- | --- | --- |
| `cdn/GetDomainInfo` | 读 | 读取域名状态和当前 HTTPS 协议。 |
| `cdn/UpdateHttps` | 写 | 绑定证书并启用 HTTPS。 |

使用 QRN 资源把策略限定到目标域名，并在七牛 IAM 控制台核对生成的 QRN。证书上传使用 `POST /sslcert`，其 IAM Action 未在官方 CDN 操作表中公开，所需上传权限未能从官方文档确认；请在七牛 IAM 控制台核对。官方参考：[七牛 CDN 操作](https://developer.qiniu.com/af/12493/cdn-actions)

### UCloud CDN

UCloud 存在 IAM 和 AccessKey 授权模型，但公开的 UCDN 文档没有列出本插件所调用接口（`GetUcdnDomainInfoList`、`AddCertificate`、`UpdateUcdnDomainHttpsConfigV2`）的 IAM Action 名与策略语法。确切的最小权限策略未能从官方文档确认。请使用专用的最小权限子账号，并在部署前于 UCloud 控制台确认其 UCDN 权限。官方参考：[GetUcdnDomainInfoList](https://docs.ucloud.cn/api/ucdn-api/get_ucdn_domain_info_list)

### Cloudflare CDN

为 API Token 授予 Zone 级 `SSL and Certificates` 权限：试运行需要 Read，真实推送需要 Edit。Token 限定到目标 Zone；不需要 Zone:Read 或任何 Account 权限。官方参考：[创建自定义证书](https://developers.cloudflare.com/api/ssl/custom-certificates/methods/create/)

### Bunny CDN

创建 scoped API Key，授予 `PullZone.Read` 和 `PullZone.Update`，并把资源限定到目标 Pull Zone。账号级 API Key 权限过宽，不满足最小权限。官方参考：[Scoped API keys](https://bunny.net/docs/api-reference/scoped-api-keys)

### Fastly CDN

写操作使用带 `tls_admin` 角色的 Token，只读试运行可用 `tls_viewer`；也可使用带 `tls_access:true` 的单角色 Token。Token scope 写为 `global`、只读为 `global:read`；不存在 `tls:read` 或 `tls:write`。官方参考：[User API tokens](https://www.fastly.com/documentation/reference/api/auth-tokens/user/) 和 [Automation Tokens](https://www.fastly.com/documentation/reference/api/auth-tokens/automation/)

## 构建

依赖：

- Go >= 1.27.1（插件 SDK `v0.1.2` 的要求）。
- bash、tar，以及 `sha256sum`（macOS 上没有时，`scripts/pack.sh` 会回退到 `shasum -a 256`）。
- 首次构建需要能下载 Go module；版本已锁定在 `go.mod` / `go.sum`。

构建四个平台：

```bash
bash scripts/build.sh
```

脚本使用 `CGO_ENABLED=0` 交叉编译，参数包括 `-trimpath`、`-buildvcs=false`、`-gcflags=all=-l` 和 `-ldflags "-s -w -buildid="`，输出到：

```text
dist/linux-amd64/aliyun-cdn-cert
dist/linux-arm64/aliyun-cdn-cert
dist/windows-amd64/aliyun-cdn-cert.exe
dist/darwin-arm64/aliyun-cdn-cert
```

可以通过 `GO` 覆盖 Go 可执行文件，例如 `GO=/path/to/go bash scripts/build.sh`。

打包：

```bash
bash scripts/pack.sh
```

脚本从 `plugin.json` 读取 `id` 和 `version`，组装 `package/`（根目录为 `plugin.json`、`README.md`、`README.en.md`、`LICENSE`、`keys/primary.pub`、`keys/README.md` 和 `dist/`），生成：

```text
release/io.github.limuhua.cdn-cert-2.1.1.tar.gz
release/io.github.limuhua.cdn-cert-2.1.1.tar.gz.sha256
```

tar 使用显式文件列表，不产生 `./` 前缀、绝对路径、`..`、符号链接或硬链接；只包含公开的 `keys/primary.pub` 与 `keys/README.md`，不含任何私钥或备份。未签名包共 15 个条目。

签名：

```bash
KEY_DIR=/path/outside/repo SIGNER_DIR=/path/outside/repo bash scripts/sign.sh
```

`KEY_DIR` 必须在仓库外，且包含 `signing.key`；`SIGNER_DIR` 默认等于 `KEY_DIR`，需包含 `plugin.signer` 和 `plugin.signer.minisig`。`scripts/sign.sh` 会先检查 `plugin.signer.minisig` 的 trusted comment 是否包含当前 manifest 的 `signer:<id>`，不匹配时直接失败；然后用 `nginx-ui plugin pack` 输出：

```text
release/signed/io.github.limuhua.cdn-cert-2.1.1.tar.gz
release/signed/io.github.limuhua.cdn-cert-2.1.1.tar.gz.sha256
```

签名包共 20 个条目：未签名载荷之外还有 `keys/` 目录条目，以及 `plugin.signer`、`plugin.signer.minisig`、`plugin.sums`、`plugin.sums.minisig`。`plugin.sums` 列出载荷中的所有普通文件，外加 `plugin.signer` 和 `plugin.signer.minisig`，因此会从 10 行变为 12 行。私钥必须保存在仓库外，绝不提交或发布；`keys/README.md` 记录了密钥认证、重认证命令和 `primary.pub` 信任锚。可用 `NGINX_UI` 指定 nginx-ui 可执行文件。

## 许可证

AGPL-3.0，版权 LiMuhua 2026。见包根目录的 `LICENSE`。
