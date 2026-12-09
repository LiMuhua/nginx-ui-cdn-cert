# CDN 证书部署

> **Warning / 警告**
> 本插件以阿里云 CDN 为主要使用目标；其他厂商适配器基于官方文档实现，属于实验性功能。本次构建没有使用任何真实厂商账号进行 API 验证，请先使用试运行和测试域名验证。
>
> Aliyun CDN is the primary target for actual use. The other provider adapters are experimental and implemented from official documentation. No live vendor account was used to verify any provider API in this build; verify with a dry run and a test domain first.

## 功能

- 作为 Nginx UI 部署插件运行：通过 `cert.deploy` 接收证书、私钥和证书链，再推送到 CDN 加速域名。
- 支持 9 种部署目标：阿里云、腾讯云、华为云、Cloudflare、百度智能云、火山引擎、七牛云、Bunny、UCloud CDN。
- 一个目标可填写 1–100 个加速域名，按换行、英文/中文逗号、分号、顿号、空格或制表符分隔，自动小写化并去重。
- 推送前校验证书与私钥配对，并要求叶证书的 DNS SAN 覆盖每一个域名。
- 支持试运行：只调用只读接口检查凭据和域名，不写入任何 CDN 配置。
- 幂等重试：重试会重新推送整个域名列表，已使用同一证书的域名仍返回成功。
- 证书、私钥和凭据只在部署进程内存中处理，不写入磁盘或插件 KV 存储。

## 支持厂商

| 目标类型 | 厂商 | 状态 | 说明 |
| --- | --- | --- | --- |
| `aliyun-cdn` | Aliyun CDN | 主要目标 | 国内站默认 `cn-hangzhou`；国际站使用 `ap-southeast-1`。本次构建未做真实账号验证。 |
| `tencent-cdn` | Tencent Cloud CDN | 实验性 | 基于官方文档实现，未使用真实账号验证。 |
| `huawei-cdn` | Huawei Cloud CDN | 实验性 | 支持企业项目 ID。证书链或私钥格式被拒绝时返回 `CDN.0414`；部分账号要求 RSA 私钥 PEM，重试前请转换私钥格式。 |
| `cloudflare-cdn` | Cloudflare CDN | 实验性 | 使用 Zone 自定义证书，Zone 需要 Business 或 Enterprise 套餐。 |
| `baidu-cdn` | Baidu AI Cloud CDN | 实验性 | 基于官方文档实现，未使用真实账号验证。 |
| `volcengine-cdn` | Volcengine CDN | 实验性 | 先以 `Source=cdn_cert_hosting` 上传到 CDN 证书托管，再按域名批量部署。 |
| `qiniu-cdn` | Qiniu CDN | 实验性 | 证书上传走 `fusion.qiniuapi.com`，域名绑定走 `api.qiniu.com`。 |
| `bunny-cdn` | Bunny CDN | 实验性 | 每个目标填写一个数字 Pull Zone ID。 |
| `ucloud-cdn` | UCloud CDN | 实验性 | 通过 `GetUcdnDomainInfoList` 按 `PageIndex`（从 1 开始）分页读取全部域名后匹配。 |

所有目标（包括阿里云）都应在测试域名上先试运行、再真实推送，并核对控制台结果。

## 工作原理

1. 证书在 Nginx UI 中签发、续期或手动推送时，Nginx UI 按绑定关系启动插件进程并调用 `deploy.push`。
2. 插件解析目标配置，校验证书与私钥是否配对、证书是否覆盖所有域名；这一步不联网。
3. 对应的 provider 适配器用自己的签名协议调用厂商 CDN API：上传证书、查询域名状态并绑定 HTTPS 配置。试运行只调用只读查询接口；真实推送才会写入。
4. 域名按配置顺序串行处理；第一个失败即停止，返回 `-32003`（`InvalidConfig`）并标注 `entry N of M`，不会继续处理后续域名。
5. Nginx UI 只在自动推送失败后按 30 秒、2 分钟、10 分钟重试；手动按需推送只尝试一次。单次 CDN API 请求超时 30 秒，单次 `deploy.push` 总超时 4 分钟，小于 Nginx UI 的 5 分钟等待。
6. 成功、试运行和错误消息只包含域名数量、到期时间、厂商公开状态与 RequestId；日志只写 stderr，不输出域名、凭据、私钥或证书内容。

## 安装

### 未签名包（需要 DeveloperMode）

未签名包会被 Nginx UI 默认拒绝，只能在测试或受控实例上安装：

1. 打开 **Preferences（偏好设置）> Plugins（插件）> Developer Mode（开发者模式）**。
2. 打开 **Plugins > Install plugin**，上传 `io.github.limuhua.cdn-cert-2.0.0.tar.gz`。
3. 审阅权限列表，批准 `cert.deploy` 和 `network`。
4. 安装完成后启用插件。

也可以使用命令行：

```bash
nginx-ui plugin install ./release/io.github.limuhua.cdn-cert-2.0.0.tar.gz --enable --approve-permissions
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
nginx-ui plugin install ./release/signed/io.github.limuhua.cdn-cert-2.0.0.tar.gz --enable --approve-permissions
```

无效签名（打包后被修改）始终会被拒绝，DeveloperMode 也不会接受。签名包的 `plugin lint` 只有 1 个社区签名 warning（尚未进入官方 catalog），0 error，属预期结果。

### 从旧版升级

v2.0.0 使用新的插件 ID `io.github.limuhua.cdn-cert`，并在 manifest 中声明与旧 ID `io.github.limuhua.aliyun-cdn-cert` 冲突。安装或启用 v2.0.0 前，请先停用并卸载旧插件，避免同一目标类型被两个插件注册。目标代码 `aliyun-cdn` 与既有配置键保持不变，旧目标的阿里云配置可以照原样重新填写。

## 配置

### 通用域名规则

`cdn_domain` 是唯一的多行字段，规则对所有 9 种目标一致：

- 按换行、回车、英文逗号 `,`、分号 `;`、空格、制表符，以及中文逗号 `，`、分号 `；`、顿号 `、` 分割。
- 条目会小写化、去掉首尾空白和尾点；重复项只保留第一次出现的顺序。
- 必须填写 1–100 个域名；本目标只接受主机名，不接受 IP 字面量。
- 每个条目必须是裸主机名，例如 `cdn.example.com`；不能带协议、路径、端口、通配符或方括号。
- 推送前要求叶证书的 DNS SAN 精确匹配每个域名，或由单层通配符覆盖。`*.example.com` 覆盖 `cdn.example.com`，不覆盖裸 `example.com`，也不覆盖 `a.b.example.com`。
- 任一条目不满足时返回 `-32003`，字段为 `cdn_domain`，消息指出 `entry N of M`，不会回显域名值。

Nginx UI 宿主把 `textarea` 固定渲染为 4 行，插件清单也没有 `rows` 或动态列表字段类型，因此本插件只提供一个多行文本框，不支持逐行添加/删除按钮。把域名用上面的任一分隔符写进同一个字段即可。

### 目标凭据

| 目标类型 | 必填字段 | 可选字段 | 字段说明 |
| --- | --- | --- | --- |
| `aliyun-cdn` | `access_key_id`、`access_key_secret` | `cert_region` | 建议使用只授予 CDN 证书权限的 RAM 子账号。 |
| `tencent-cdn` | `secret_id`、`secret_key` | — | 腾讯云 API 密钥。 |
| `huawei-cdn` | `access_key_id`、`access_key_secret` | `enterprise_project_id` | 企业项目 ID 会作为查询参数发送。 |
| `cloudflare-cdn` | `api_token`、`zone_id` | — | Token 需要 Zone 自定义证书编辑权限。 |
| `baidu-cdn` | `access_key_id`、`secret_access_key` | — | 百度智能云 AccessKey。 |
| `volcengine-cdn` | `access_key_id`、`secret_access_key` | — | 火山引擎 AccessKey。 |
| `qiniu-cdn` | `access_key`、`secret_key` | — | 七牛云密钥。 |
| `bunny-cdn` | `api_key`、`pull_zone_id` | — | Pull Zone ID 必须是正整数。 |
| `ucloud-cdn` | `public_key`、`private_key` | `project_id` | 子账号通常需要填写项目 ID。 |

`secret: true` 字段由 Nginx UI 加密存储并在界面遮罩；插件收到的是解密后的字符串。

`cert_region` 仅阿里云使用：留空或 `cn-hangzhou` 使用国内站端点 `cdn.aliyuncs.com`；`ap-southeast-1` 使用国际站端点 `cdn.ap-southeast-1.aliyuncs.com`。国内站和国际站不要混用。

## 权限（Permissions）

插件只请求以下两项权限，原因同时写在 `plugin.json` 的 `permission_reasons` 中，并由 Nginx UI 在安装界面展示：

| 权限 | 用途 |
| --- | --- |
| `cert.deploy` | Nginx UI 在部署时把证书、私钥和证书链交给插件；没有该权限插件无法工作。 |
| `network` | 插件需要调用所选 CDN 厂商的 API，把证书绑定到加速域名。 |

`network_hosts` 声明了全部 11 个端点：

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
```

Nginx UI 不强制限制插件的网络访问；`network_hosts` 只是向安装者展示插件打算访问的主机。安装插件等同于信任发布者，请结合安全说明评估。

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

实验性厂商的步骤相同，只是凭据字段和目标类型不同；务必先试运行并核对控制台。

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
| `-32003`，字段 `cdn_domain` | 列表为空、超过 100 个、条目格式非法（含 IP、scheme、路径、通配符）、域名未加入 CDN/未开启 HTTPS，或叶证书 SAN 不覆盖该条目。消息会指出 `entry N of M`，不回显域名值。 |
| `-32003`，字段 `cert_region` | 阿里云只允许留空、`cn-hangzhou`、`ap-southeast-1`；国内站和国际站不要混用。 |
| `-32000` | 网络、代理、限流、超时或厂商内部错误。消息只保留清洗后的厂商错误码和 HTTP 状态码；单次 API 超时 30 秒，单次推送总超时 4 分钟。检查主机出网与代理设置。 |
| `Invalid params`（`-32602`） | 证书与私钥不匹配、PEM 为空或无法解析，或目标类型不在插件注册表中。重新签发/重新选择证书后重试。 |
| 界面看不到某个 CDN 目标 | 插件未启用、未批准 `cert.deploy` 权限，或 Nginx UI 版本低于 3.0.0。 |
| Cloudflare 自定义证书失败 | Zone 套餐不是 Business 或 Enterprise；升级套餐或改用其他目标。 |
| Huawei `CDN.0414` | 华为云拒绝证书链或私钥格式。部分账号要求 RSA 私钥 PEM，请转换私钥格式后重试，并确认证书链完整。 |
| 试运行成功但真实推送失败 | 试运行只验证凭据和域名存在。真实推送还要求证书链、私钥和证书内容被厂商接受；串行推送在第一个失败域名处停止，查看返回的厂商错误码。 |

## 安全与最小权限

阿里云建议创建专用 RAM 子账号，只授予本插件用到的两个动作，不要使用主账号 AccessKey，也不要使用 `AdministratorAccess`：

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

请按账号与地域调整策略，并在 RAM 控制台核对最新动作名。其他厂商同样遵循最小权限：只授予查询域名和更新 HTTPS/证书配置所需的范围，例如 Cloudflare Token 只授予对应 Zone 的自定义证书编辑权限，不要授予全局 API Key 或管理员权限。

- Secret 由 Nginx UI 加密存储；插件进程只在内存中使用解密后的值，不写磁盘、日志或插件 KV 存储。
- `cert.deploy` 会让插件收到证书私钥。请限制 Nginx UI 配置目录、备份和宿主机的访问权限。
- 插件进程以与 Nginx UI 相同的系统用户运行，没有操作系统级沙箱。请只安装可信来源、最好已签名的插件包。

## 构建

依赖：

- Go >= 1.27.1（插件 SDK `v0.1.2` 的要求；本次构建使用 Go 1.27.4）。
- bash、tar，以及 `sha256sum`（macOS 上没有时，`pack.sh` 会回退到 `shasum -a 256`）。
- 首次构建需要能下载 Go module；版本已锁定在 `go.mod` / `go.sum`。

构建四个平台：

```bash
bash build.sh
```

脚本使用 `CGO_ENABLED=0` 交叉编译，参数包括 `-trimpath`、`-buildvcs=false`、`-gcflags=all=-l` 和 `-ldflags "-s -w -buildid="`，输出到：

```text
dist/linux-amd64/aliyun-cdn-cert
dist/linux-arm64/aliyun-cdn-cert
dist/windows-amd64/aliyun-cdn-cert.exe
dist/darwin-arm64/aliyun-cdn-cert
```

可以通过 `GO` 覆盖 Go 可执行文件，例如 `GO=/path/to/go bash build.sh`。

打包：

```bash
bash pack.sh
```

脚本从 `plugin.json` 读取 `id` 和 `version`，组装 `package/`（根目录为 `plugin.json`、`README.md`、`LICENSE` 和 `dist/`），生成：

```text
release/io.github.limuhua.cdn-cert-2.0.0.tar.gz
release/io.github.limuhua.cdn-cert-2.0.0.tar.gz.sha256
```

tar 使用显式文件列表，不产生 `./` 前缀、绝对路径、`..`、符号链接或硬链接；未签名包共 12 个条目。

签名：

```bash
KEY_DIR=/path/outside/repo SIGNER_DIR=/path/outside/repo bash sign.sh
```

`KEY_DIR` 必须在仓库外，且包含 `signing.key`；`SIGNER_DIR` 默认等于 `KEY_DIR`，需包含 `plugin.signer` 和 `plugin.signer.minisig`。`sign.sh` 会先检查 `plugin.signer.minisig` 的 trusted comment 是否包含当前 manifest 的 `signer:<id>`，不匹配时直接失败；然后用 `nginx-ui plugin pack` 输出：

```text
release/signed/io.github.limuhua.cdn-cert-2.0.0.tar.gz
release/signed/io.github.limuhua.cdn-cert-2.0.0.tar.gz.sha256
```

签名包共 16 个条目（额外包含 `plugin.signer`、`plugin.signer.minisig`、`plugin.sums`、`plugin.sums.minisig`）。私钥必须保存在仓库外，绝不提交或发布；`keys/README.md` 记录了密钥认证、重认证命令和 `primary.pub` 信任锚。可用 `NGINX_UI` 指定 nginx-ui 可执行文件。

## 未包含的厂商

AWS CloudFront、Google Cloud CDN、Azure CDN 和 Akamai 未包含在插件中：它们分别依赖 ACM、证书映射、Key Vault 或 CSR/证书申请流程，无法在一次 CDN API 调用中直接接收原始证书和私钥，需要额外的账号与证书生命周期集成。

## 许可证

MIT，版权 LiMuhua 2026。见包根目录的 `LICENSE`。
