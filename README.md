# CDN 证书部署

[English](README.en.md)

Nginx UI 的 CDN 证书部署插件。Nginx UI 通过 `cert.deploy` 能力把证书、私钥和证书链交给插件，插件再把它们推送到所选 CDN 厂商的加速域名。

当前版本 `1.1.4`，仅发布签名包，要求 Nginx UI ≥ 3.2.0。

## 功能

- `cert.deploy` 集成：证书签发、续期或手动部署时，Nginx UI 按绑定关系启动插件进程并调用 `deploy.push`。
- 支持 10 种部署目标：阿里云、Cloudflare、腾讯云、百度智能云、火山引擎、七牛云、UCloud、Bunny、Fastly、华为云 CDN。
- 一个目标可填写 1–100 个域名条目。10 个 `cdn_domain` 字段使用宿主的 `list` 控件逐项编辑，值以 JSON 数组保存；旧版 textarea 分隔符值仍兼容解析，自动小写化并去重。
- 阿里云 CDN 支持 `*.example.com` 形式的通配符条目：部署前用 `DescribeUserDomains` 拉取账号下的 CDN 域名，展开为匹配的正常状态域名后逐域更新；成功消息和日志中的计数为实际展开的 N。
- 保存时 SAN 校验：目标绑定具体证书（`cert_id != 0`）且宿主提供证书上下文时，`deploy.validate` 检查配置域名被证书 SAN 覆盖；不联网、不检查私钥。`cert_id = 0` 或无证书上下文时跳过。
- 推送时仍校验证书与私钥配对，并要求叶证书的 DNS SAN 覆盖每一个实际域名（阿里云通配符先展开）。
- 支持试运行：只调用只读接口检查凭据和域名，不写入任何 CDN 配置。
- 幂等重试：重试会重新推送整个域名列表，已使用同一证书的域名仍返回成功。
- 证书、私钥和凭据只在部署进程内存中处理，不写入磁盘或插件 KV 存储。
- 界面文案覆盖 15 种语言（英文 msgid + 14 个非英文 PO）；校验错误明细随宿主 `locale` 本地化，试运行/推送成功消息与 stderr 日志仍为英文。

## 支持厂商

| 目标类型 | 厂商 | 必填字段 | 可选字段 | 说明 |
| --- | --- | --- | --- | --- |
| `aliyun-cdn` | Aliyun CDN | `access_key_id`、`access_key_secret` | `cert_region` | 国内站默认 `cn-hangzhou`；国际站使用 `ap-southeast-1`。每个条目支持一个前导 `*.` 通配符，部署前通过 `DescribeUserDomains` 展开；仅精确域名列表不会调用该接口。 |
| `cloudflare-cdn` | Cloudflare CDN | `api_token`、`zone_id` | — | 使用 Zone 自定义证书，Zone 需要 Business 或 Enterprise 套餐。 |
| `tencent-cdn` | Tencent Cloud CDN | `secret_id`、`secret_key` | — | 使用腾讯云 CDN 证书接口。 |
| `baidu-cdn` | Baidu AI Cloud CDN | `access_key_id`、`secret_access_key` | — | 使用百度智能云 CDN 证书接口。 |
| `volcengine-cdn` | Volcengine CDN | `access_key_id`、`secret_access_key` | — | 先以 `Source=cdn_cert_hosting` 上传到 CDN 证书托管，再按域名部署证书。账号需先提交工单开通 CDN 证书托管；未开通时真实推送会失败。 |
| `qiniu-cdn` | Qiniu CDN | `access_key`、`secret_key` | — | 证书上传走 `fusion.qiniuapi.com`，域名绑定走 `api.qiniu.com`。 |
| `ucloud-cdn` | UCloud CDN | `public_key`、`private_key` | `project_id` | 通过 `GetUcdnDomainInfoList` 按 `PageIndex`（从 1 开始）分页读取全部域名。 |
| `bunny-cdn` | Bunny CDN | `api_key`、`pull_zone_id` | — | 每个目标填写一个数字 Pull Zone ID。配置的域名必须已添加到该 Pull Zone；插件只上传并绑定证书，不会自动添加主机名。 |
| `fastly-cdn` | Fastly CDN | `api_token` | `tls_configuration_id` | Token 需要 TLS 管理权限；TLS Configuration ID 留空时使用默认 TLS 配置。 |
| `huawei-cdn` | Huawei Cloud CDN | `access_key_id`、`access_key_secret` | `enterprise_project_id` | `CDN.0414` 表示私钥格式不是 RSA；华为云官方仅支持 RSA 私钥。证书链问题会返回其他 `CDN.04xx` 码；插件对 `CDN.0402`–`CDN.0414` 统一映射为 `-32602`。 |

所有目标都应在测试域名上先试运行、再真实推送，并核对厂商控制台结果。

## 工作原理

1. 保存部署目标时，宿主调用 `deploy.validate`。目标绑定具体证书（`cert_id != 0`）时，宿主附带可选证书上下文（名称、SAN 域名、证书 PEM、到期时间，不含私钥）；插件只在本地校验配置域名被证书 SAN 覆盖，不联网、不检查私钥。`cert_id = 0`（绑定所有证书）或宿主未提供上下文时跳过保存时 SAN 校验。
2. 证书在 Nginx UI 中签发、续期或手动推送时，Nginx UI 按绑定关系启动插件进程并调用 `deploy.push`。
3. 插件解析目标配置。若存在阿里云通配符条目，先调用 `DescribeUserDomains` 拉取账号下的 CDN 域名并展开条目；仅精确域名配置会跳过这次联网。随后校验证书与私钥是否配对、证书是否覆盖所有实际域名；这项校验不联网。
4. 对应的 provider 适配器用自己的签名协议调用厂商 CDN API：上传证书、查询域名状态并绑定 HTTPS 配置。插件不会在厂商侧新增、绑定或删除域名/主机名。试运行只调用只读查询接口；真实推送才会写入。
5. 域名按配置顺序串行处理；第一个失败即停止，不会继续处理后续域名。配置或 CDN 域名错误返回 `-32003`（`InvalidConfig`）；网络与厂商 5xx 错误返回 `-32000`（`Internal`）；证书/私钥无法解析或配对失败、以及未知目标，返回 `-32602`（`InvalidParams`）。失败针对具体条目时，字段为 `cdn_domain` 的 `-32003` 消息会标注 `entry N of M`；展开超过 100 个域名只报展开后的实际数量和 100 上限。
6. Nginx UI 只在自动推送失败后按 30 秒、2 分钟、10 分钟重试；手动按需推送只尝试一次。单次 CDN API 请求超时 30 秒，单次 `deploy.push` 总超时 4 分钟，小于 Nginx UI 的 5 分钟等待。
7. 成功和试运行消息只包含域名数量、到期时间、厂商公开状态与 RequestId。错误消息还可能包含出错字段名、`entry N of M`，以及清洗后的厂商错误码或 HTTP 状态码。消息和日志都不包含域名、凭据、私钥或证书内容；日志只写 stderr。

## 安装

`1.1.4` 只发布签名包，不提供未签名包；要求 Nginx UI ≥ 3.2.0（manifest `min_nginx_ui_version`）。

签名包需要先把 `keys/primary.pub` 中以 `RW` 开头的那一行加入 **Preferences > Plugins > Trusted Publishers**，或在 `app.ini` 的 `[plugin]` 段设置：

```ini
[plugin]
TrustedPublicKeys = <RW...> LiMuhua
AllowCommunityPlugins = true
```

配置完成后，签名包按受信任的社区发布者安装，不需要 DeveloperMode：

```bash
nginx-ui plugin install ./release/signed/io.github.limuhua.cdn-cert-1.1.4.tar.gz --enable --approve-permissions
```

在界面中也可以打开 **Plugins > Install plugin**，上传同一个 `release/signed/io.github.limuhua.cdn-cert-1.1.4.tar.gz`，审阅并批准 `cert.deploy` 和 `network` 后启用插件。

无效签名（例如打包后被修改）始终会被拒绝，DeveloperMode 也不会接受。

旧 `1.1.3`、`1.1.2`、`1.1.1` 签名包仍保留在 `release/signed/`，仅作回退，与 `1.1.4` 使用相同的包结构和条目数。旧 `1.0.0` 包仍保留在 `release/` 与 `release/signed/`，仅作回退：未签名包 17 个条目、签名包 22 个条目（`plugin.sums` 13 行），不含本地化文件，也没有 `list` 控件和保存时 SAN 校验。新版本不再发布未签名包。

## 配置

### 通用域名规则

`cdn_domain` 使用宿主的 `list` 控件逐项编辑：每个条目一个域名，配置值以 JSON 数组字符串保存。精确条目规则对所有 10 种目标一致；通配符条目仅阿里云 CDN 接受：

- 在 **CDN域名** 列表中逐项添加/删除；必须填写 1–100 个条目；本目标只接受主机名，不接受 IP 字面量。
- 旧版 textarea 保存的值仍兼容：去除首尾空白后不以 `[` 开头时，按换行、回车、英文逗号 `,`、分号 `;`、空格、制表符，以及中文逗号 `，`、分号 `；`、顿号 `、` 分割；以 `[` 开头时按 JSON 数组解析，不再按分隔符切分。
- 条目会小写化、去掉首尾空白和尾点；重复项只保留第一次出现的顺序。
- 精确条目必须是裸主机名，例如 `cdn.example.com`；不能带协议、路径、端口、通配符或方括号。
- 只有 `aliyun-cdn` 接受通配符，且只允许条目首 label 为单个 `*.`，例如 `*.example.com`。base 必须是合法裸主机名且至少 2 个 label。裸 `*`、多个通配符、非首 label 通配、单 label base（如 `*.com`）都会被拒绝。其余 9 家厂商明确拒绝通配符条目。
- 阿里云通配符在部署前展开：插件调用 `DescribeUserDomains` 拉取账号下的 CDN 域名，替换为匹配的主机名。只返回正常状态域名；审核中、审核失败、配置失败的域名不会返回，需先在控制台修复。零匹配返回 `-32003`，字段为 `cdn_domain`。
- 展开后最多 100 个实际域名。不含通配符的配置不会调用 `DescribeUserDomains`，精确条目行为不变。
- 推送时要求叶证书的 DNS SAN 精确匹配每个实际域名，或由单层通配符覆盖。`*.example.com` 覆盖 `cdn.example.com`，不覆盖裸 `example.com`，也不覆盖 `a.b.example.com`。
- 单个域名的推送或试运行检查失败且字段为 `cdn_domain` 时，返回 `-32003`，消息指出 `entry N of M`，不会回显域名值。展开后的通配符按展开后的域名列表计数（`expanded entry N of M`），这类逐域失败消息还会以 `expanded from wildcard entry N of M` 标明原始通配符条目。证书 SAN 校验失败只报展开后列表的 `entry N of M`，展开超过 100 个域名只报展开后的数量与 100 上限；两者都不标明原始通配符条目。

### 保存时与推送时的 SAN 校验

保存目标时：

- 仅当目标绑定具体证书（`cert_id != 0`），且宿主能提供证书上下文（名称、SAN 域名、证书 PEM、到期时间，不含私钥）时执行。
- 精确条目必须由叶证书的精确 DNS SAN 覆盖，或由单层通配符覆盖。
- 配置 `*.example.com` 通配符条目时，证书必须包含同名的 `*.example.com` DNS SAN。
- 校验在本地完成，不联网、不读取私钥、不校验证书链；失败字段为 `cdn_domain`，保存操作直接返回错误。
- `cert_id = 0`（绑定所有证书）或宿主未提供上下文时跳过保存时 SAN 校验；域名列表非空和格式仍由 required 与插件自身的配置校验检查。

推送时：

- 先展开阿里云通配符，再要求私钥与叶证书配对，并要求叶证书 SAN 覆盖每个实际域名。
- 保存时通过校验不代表推送一定成功：推送还校验证书与私钥的配对，并按最终实际域名重新检查 SAN。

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
| `linux-amd64` | `dist/linux-amd64/cdn-cert` | 常见 x86_64 Linux 服务器。 |
| `linux-arm64` | `dist/linux-arm64/cdn-cert` | ARM64 Linux 服务器、部分容器环境。 |
| `windows-amd64` | `dist/windows-amd64/cdn-cert.exe` | Windows x64 上的 Nginx UI。 |
| `darwin-arm64` | `dist/darwin-arm64/cdn-cert` | Apple Silicon macOS。 |

四个可执行文件都是 `CGO_ENABLED=0` 的静态二进制，路径与 `plugin.json` 的 `server.executables` 一一对应。Nginx UI 安装插件包时会按清单设置执行权限。

## 本地化（Localization）

插件文案覆盖 15 种语言：英文作为源串（msgid），以及 14 个非英文翻译：`zh_CN`、`zh_TW`、`fr_FR`、`es`、`de_DE`、`ru_RU`、`vi_VN`、`ko_KR`、`tr_TR`、`ar`、`uk_UA`、`ja_JP`、`pt_PT`、`it_IT`。

- 14 个翻译文件位于 `locales/<locale>.po`，清单通过 `content.locales = "locales"` 指向该目录。
- 本地化覆盖目标名称、字段的 `display_name` / `help_text`，以及清单 `i18n` 中的插件名称、描述和权限理由；未提供的语言回退英文。
- `deploy.validate` / `deploy.push` 请求携带宿主界面语言 `Locale`（如 `zh_CN`）；插件只翻译两类固定的 55204 明细：缺少 CDN 域名、证书 SAN 未覆盖第 N 项/共 M 项。语言码按精确值匹配，空、未知或不受支持的值（包括 `zh-CN`）回退英文。
- 试运行/推送成功消息、厂商 API/网络错误、其他动态错误和 stderr 日志仍为英文；宿主自己的模板文案不由插件翻译。

## 快速开始

1. 在证书部署目标页面选择 **Aliyun CDN**（默认列表第一项）。
2. 填写阿里云 AccessKey ID、AccessKey Secret，并在 **CDN域名** 列表中逐条添加域名；国际站账号再填写 `cert_region=ap-southeast-1`。
3. 在目标上选择具体证书或“全部证书”后保存。选择具体证书时，保存会检查证书 SAN 是否覆盖域名；`cert_id = 0`（全部证书）跳过保存时 SAN 检查。
4. 先点 **Dry run（试运行）**，确认凭据可用、每个域名都已加入阿里云 CDN。
5. 试运行通过后再执行真实推送，然后在阿里云 CDN 控制台确认 HTTPS 证书已更新。

其他目标的步骤相同，只是凭据字段和目标类型不同；务必先试运行并核对控制台。

## 验证

### 试运行

试运行只调用只读接口，成功后返回类似（成功消息为英文）：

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
| `-32003`，字段 `cdn_domain`（推送或试运行） | 列表为空、超过 100 个、条目格式非法（含 IP、scheme、路径、其他厂商的通配符、格式错误的阿里云通配符、方括号）、域名未加入 CDN/未开启 HTTPS，或叶证书 SAN 不覆盖该条目。失败涉及具体条目时，消息会指出 `entry N of M`，不回显域名值。 |
| Bunny 推送提示 `pull zone does not contain this CDN domain` | 配置的主机名尚未添加到对应 Pull Zone。插件只上传并绑定证书，不会自动添加主机名；先在 Bunny CDN 控制台把主机名加入 Pull Zone，再重新部署。 |
| 保存目标时返回 `-32003`，字段 `cdn_domain` | 目标绑定的具体证书 SAN 未覆盖某个域名，或通配符条目缺少同名通配符 SAN。检查证书 SAN，或把目标改为绑定所有证书（`cert_id = 0`）。保存时校验不联网、不检查私钥。 |
| `-32003`，阿里云通配符目标上字段为 `access_key_id` | RAM 策略缺少 `cdn:DescribeUserDomains`，通配符展开无法拉取账号域名。按“厂商权限”一节补上该动作。仅精确域名列表不会调用此接口，也不需要该动作。 |
| `-32003`，阿里云通配符目标上字段为 `cdn_domain` | 通配符没有匹配到任何正常状态 CDN 域名，或展开后超过 100 个实际域名。检查 base 与账号、缩小通配范围，或等待新域名进入正常状态。零匹配消息会标明通配符条目，不回显域名；超限消息只报告展开后的实际数量和 100 上限。 |
| 预期域名未被阿里云通配符覆盖 | 审核中、审核失败、配置失败的域名不会被 `DescribeUserDomains` 返回。先在 CDN 控制台修复域名状态，再重新部署。 |
| `-32003`，字段 `cert_region` | 阿里云只允许留空、`cn-hangzhou`、`ap-southeast-1`；国内站和国际站不要混用。 |
| `-32000` | 网络、代理、限流、超时或厂商内部错误。消息可能包含清洗后的厂商错误码或 HTTP 状态码；超时和取消消息不带错误码或状态码。单次 API 超时 30 秒，单次推送总超时 4 分钟。检查主机出网与代理设置。 |
| `Invalid params`（`-32602`） | 证书与私钥不匹配、PEM 为空或无法解析，或目标类型不在插件注册表中。重新签发/重新选择证书后重试。 |
| 界面看不到某个 CDN 目标 | 插件未启用、未批准 `cert.deploy` 权限，或 Nginx UI 版本低于 3.2.0（manifest 的 `min_nginx_ui_version`）。 |
| 保存失败只看到 “Failed to save data” | Nginx UI 3.0.9 的 toast 会覆盖插件的详细错误；3.1.0+ 已修复，升级即可。仅 3.0.9 需要 `patches/nginx-ui-3.0.9-plugin-toast.patch`。 |
| 界面语言已切换，但试运行/推送成功消息仍为英文 | 预期行为：只有校验错误明细（缺少域名、SAN 未覆盖）随 `deploy.validate` / `deploy.push` 的 `locale` 本地化；成功消息、厂商错误和日志仍为英文。若明细也未本地化，确认宿主发送的是精确语言码（如 `zh_CN`，而不是 `zh-CN`）。 |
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
- 保存目标时的 `deploy.validate` 证书上下文只含证书 PEM 和元数据，不含私钥；插件只读取 SAN。
- `1.1.4` 只发布签名包；只安装来自可信发布者的签名包，并核对信任锚。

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

### Cloudflare CDN

为 API Token 授予 Zone 级 `SSL and Certificates` 权限：试运行需要 Read，真实推送需要 Edit。Token 限定到目标 Zone；不需要 Zone:Read 或任何 Account 权限。官方参考：[创建自定义证书](https://developers.cloudflare.com/api/ssl/custom-certificates/methods/create/)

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

### Bunny CDN

创建 scoped API Key，授予 `PullZone.Read` 和 `PullZone.Update`，并把资源限定到目标 Pull Zone。账号级 API Key 权限过宽，不满足最小权限。官方参考：[Scoped API keys](https://bunny.net/docs/api-reference/scoped-api-keys)

### Fastly CDN

写操作使用带 `tls_admin` 角色的 Token，只读试运行可用 `tls_viewer`；也可使用带 `tls_access:true` 的单角色 Token。Token scope 写为 `global`、只读为 `global:read`；不存在 `tls:read` 或 `tls:write`。官方参考：[User API tokens](https://www.fastly.com/documentation/reference/api/auth-tokens/user/) 和 [Automation Tokens](https://www.fastly.com/documentation/reference/api/auth-tokens/automation/)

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

## 构建

依赖：

- Go >= 1.27.1（`go.mod` 要求）；版本锁定在 `go.mod` / `go.sum`。
- bash、tar，以及 `sha256sum`（macOS 上没有时，`scripts/pack.sh` 会回退到 `shasum -a 256`）。
- 首次构建需要能下载 Go module；版本已锁定在 `go.mod` / `go.sum`。

SDK 直接使用上游 `github.com/nginxui/plugin-sdk-go`（`go.mod` / `go.sum` 锁定提交 `9fb1e521`）：`deploy.validate` 的证书上下文与 `locale`、配置表单的 `list` 字段已并入上游，不再维护本地 fork。

构建四个平台：

```bash
bash scripts/build.sh
```

脚本使用 `CGO_ENABLED=0` 交叉编译，参数包括 `-trimpath`、`-buildvcs=false`、`-gcflags=all=-l` 和 `-ldflags "-s -w -buildid="`，输出到：

```text
dist/linux-amd64/cdn-cert
dist/linux-arm64/cdn-cert
dist/windows-amd64/cdn-cert.exe
dist/darwin-arm64/cdn-cert
```

可以通过 `GO` 覆盖 Go 可执行文件，例如 `GO=/path/to/go bash scripts/build.sh`。

打包：

```bash
bash scripts/pack.sh
```

脚本从 `plugin.json` 读取 `id` 和 `version`，组装 `package/`（根目录为 `plugin.json`、`README.md`、`README.en.md`、`LICENSE`、`keys/primary.pub`、`keys/README.md`、`webapp/icon.png`、`dist/` 和 `locales/`），生成：

```text
release/io.github.limuhua.cdn-cert-1.1.4.tar.gz
release/io.github.limuhua.cdn-cert-1.1.4.tar.gz.sha256
```

tar 使用显式文件列表，不产生 `./` 前缀、绝对路径、`..`、符号链接或硬链接；只包含公开的 `keys/primary.pub` 与 `keys/README.md`，不含任何私钥或备份。未签名中间包共 32 个条目（基础载荷 17 + `locales/` 目录 + 14 个 PO），只作为签名输入，`1.1.4` 不发布未签名包。`scripts/pack.sh` 与签名打包建议在 Linux/macOS（或 CI）上执行：Windows 文件系统不保留可执行位，打包后的四个可执行文件会是 0666 并触发 `plugin lint` 警告；仓库的 `.gitattributes` 统一使用 LF 换行。

签名：

```bash
KEY_DIR=/path/outside/repo SIGNER_DIR=/path/outside/repo bash scripts/sign.sh
```

`KEY_DIR` 必须在仓库外，且包含 `signing.key`；`SIGNER_DIR` 默认等于 `KEY_DIR`，需包含 `plugin.signer` 和 `plugin.signer.minisig`（仓库根目录已提交这两个公开证书文件，可设 `SIGNER_DIR=.`）。`scripts/sign.sh` 会先检查 `plugin.signer.minisig` 的 trusted comment 是否包含当前 manifest 的 `signer:<id>`，不匹配时直接失败；然后用 `nginx-ui plugin pack` 输出：

```text
release/signed/io.github.limuhua.cdn-cert-1.1.4.tar.gz
release/signed/io.github.limuhua.cdn-cert-1.1.4.tar.gz.sha256
```

签名包共 37 个条目：未签名中间包 32 个，加 `keys/` 目录条目，以及 `plugin.signer`、`plugin.signer.minisig`、`plugin.sums`、`plugin.sums.minisig`。`plugin.sums` 共 27 行：11 个载荷普通文件 + 14 个 PO，再加 `plugin.signer` 和 `plugin.signer.minisig`。私钥必须保存在仓库外，绝不提交或发布；`keys/README.md` 记录了密钥认证、重认证命令和 `primary.pub` 信任锚。可用 `NGINX_UI` 指定 nginx-ui 可执行文件。

## 许可证

AGPL-3.0，版权 LiMuhua 2026。见包根目录的 `LICENSE`。
