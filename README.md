# CDN 证书部署（Nginx UI 插件）

插件 ID：`io.github.limuhua.cdn-cert`  
版本：`2.0.0`  
能力：`cert.deploy`（目标类型 `aliyun-cdn`）  
作者：LiMuhua  
许可证：MIT

本插件把 Nginx UI 签发或续期的证书推送到 CDN 加速域名。v2.0.0 起采用通用 CDN provider 架构；当前已实测的目标是阿里云 CDN，其他厂商为实验性适配。一个部署目标可以填写 1 到 100 个 CDN 域名，插件会把同一份证书串行推送到每个域名。用户先在 Nginx UI 的证书部署目标里填写 AccessKey 和 CDN 域名列表，再把目标绑定到某个证书或全部证书。之后每次绑定证书签发、续期或手动推送时，Nginx UI 都会启动插件进程并调用 `deploy.push`，插件随后对每个域名调用阿里云 `SetCdnDomainSSLCertificate` 上传证书和私钥。

> 升级提示：v2.0.0 使用新的插件 ID，并在 manifest 中声明与旧 ID `io.github.limuhua.aliyun-cdn-cert` 冲突。安装或启用前请先停用并卸载旧插件；目标代码 `aliyun-cdn` 和既有配置键保持不变，便于迁移。

插件是真正按 Nginx UI v3 插件协议实现的静态 Go 程序，不是脚本：

- 使用官方 `github.com/nginxui/plugin-sdk-go`，通过标准输入输出上的 JSON-RPC 2.0 通信；
- 通过 `deploy.validate` 在保存目标时检查必填项、域名列表格式和证书区域，不联网；
- 通过 `deploy.push` 完成真实推送或试运行；
- 平台、资源和生命周期在 `plugin.json` 中声明，由 Nginx UI 按需启动。

## 兼容性

- Nginx UI 插件系统从 v3.0.0 开始；本插件已用 Nginx UI v3.0.9 的 `plugin lint` 和 `plugin conformance` 验证。
- 目标 CDN 域名（可多个）必须都已经在阿里云 CDN 中添加，并已开启 HTTPS。
- 一个目标支持 1 到 100 个域名；`cdn_domain` 是 textarea，每行一个，也可用英文逗号、分号、空格或中文逗号、分号、顿号分隔。
- 插件是通用的单包多平台插件包，包含 linux-amd64、linux-arm64、windows-amd64、darwin-arm64 四个静态可执行文件。

## 安装

### 未签名包（需要 DeveloperMode）

未签名包会被 Nginx UI 默认拒绝，需要先在测试或受控实例上开启开发者模式：

1. 打开 **Preferences（偏好设置）> Plugins（插件）> Developer Mode（开发者模式）**。
2. 打开 **Plugins > Install plugin**，上传 `io.github.limuhua.cdn-cert-2.0.0.tar.gz`。
3. 审阅权限列表，批准 `cert.deploy` 和 `network`。
4. 安装完成后启用插件。

也可以使用命令行：

```bash
nginx-ui plugin install ./release/io.github.limuhua.cdn-cert-2.0.0.tar.gz --enable --approve-permissions
```

### 签名包（community，需要 Trusted Publishers）

签名流程不生成任何密钥。`KEY_DIR` 必须指向仓库外，且至少包含 `signing.key`；`SIGNER_DIR` 默认等于 `KEY_DIR`，也可以单独指定，需包含 `plugin.signer` 和 `plugin.signer.minisig`。密钥的生成和 `primary.pub` 的注册见 `keys/README.md`。

```bash
KEY_DIR=/path/outside/repo bash sign.sh
nginx-ui plugin install ./release/signed/io.github.limuhua.cdn-cert-2.0.0.tar.gz --enable --approve-permissions
```

`sign.sh` 在未签名包不存在时会先运行 `bash pack.sh`，然后用 `plugin pack ./package ... --key "$KEY_DIR_ABS/signing.key" --signer "$SIGNER_DIR_ABS"` 签名，输出到 `release/signed/<id>-<version>.tar.gz` 和同名 `.sha256`（basename 与 manifest 一致）。签名包会额外包含 `plugin.signer`、`plugin.signer.minisig`、`plugin.sums`、`plugin.sums.minisig`。

把 `primary.pub` 中 `RW` 开头的那一行加入 **Preferences > Plugins > Trusted Publishers**，或在 `app.ini` 的 `[plugin]` 设置 `TrustedPublicKeys = <RW...> LiMuhua` 并保持 `AllowCommunityPlugins = true`，签名包才会被识别为受信任的社区发布者并获得社区信任；否则它仍按 unsigned 处理，只能在开发者模式安装。无效签名（打包后被修改）始终会被拒绝，开发者模式也不会接受。签名包的 `plugin lint` 只会出现 1 个社区签名 warning（尚未进入官方 catalog），0 error，属预期；因为输出 basename 与 manifest 完全一致，不会再有 package-file-name warning。

> 安全提示：插件进程以与 Nginx UI 相同的系统用户运行，没有沙箱。它需要接收证书私钥，因此安装插件意味着信任发布者。请只安装你信任来源的插件包。

## 配置

在 Nginx UI 的证书部署目标页面选择 **Aliyun CDN**，填写以下字段：

| 字段 | key | 必填 | 说明 |
| --- | --- | --- | --- |
| AccessKey ID | `access_key_id` | 是 | 阿里云 AccessKey ID。插件按 `secret: true` 声明，Nginx UI 加密存储并在界面遮罩。 |
| AccessKey Secret | `access_key_secret` | 是 | AccessKey 对应的 Secret。只用于调用阿里云 API，不写入日志或返回消息。 |
| CDN 加速域名 | `cdn_domain` | 是 | textarea，1–100 个。每行一个，也可用英文逗号、分号、空格或中文逗号 `，`、分号 `；`、顿号 `、` 分隔。每个都必须是裸主机名，例如 `cdn.example.com`；不能带协议、路径、端口或通配符，也不能是 IP 字面量。全部域名都必须被证书覆盖。 |
| 证书区域 | `cert_region` | 否 | 留空或 `cn-hangzhou` 使用国内站端点；`ap-southeast-1` 使用国际站端点 `cdn.ap-southeast-1.aliyuncs.com`。 |

保存后把该目标绑定到证书或“全部证书”。绑定证书签发或续期时，Nginx UI 会自动推送；也可以手动触发推送或试运行。

域名校验规则：

- `cdn_domain` 按换行、回车、英文逗号/分号、空格、制表符，以及中文逗号 `，`、分号 `；`、顿号 `、` 分割；条目会小写化、去首尾空白和尾点，重复项只保留第一次出现的顺序。
- 少于 1 个或超过 100 个域名会被拒绝；本目标只接受主机名，不接受 IP 字面量。
- 推送前插件解析叶证书，要求证书覆盖列表中的**每一个**域名：
  - 精确匹配 DNS SAN；
  - 或匹配 `*.` 单层通配（`*.example.com` 匹配 `cdn.example.com`，不匹配 `a.b.example.com`，也不匹配裸 `example.com`）。
- 任一条目不覆盖时返回 `-32003`，字段为 `cdn_domain`，消息指出“entry N of M”；不会带出域名值。

插件是幂等的：所有域名已经在使用该证书时再次推送也会成功；重试会重新推送列表中的全部域名。Nginx UI 只在自动推送失败后按 30 秒、2 分钟、10 分钟重试，每次重试重新读取证书；手动按需推送只尝试一次。单域名 API 读超时 30 秒，单次 `deploy.push` 总超时 4 分钟，小于 Nginx UI 的 5 分钟等待。

试运行（`dry_run: true`）串行对每个域名调用只读接口 `DescribeCdnDomainDetail`，验证凭据和每个域名是否存在，绝不调用 `SetCdnDomainSSLCertificate`，因此不会修改 CDN 上的证书。

## Permissions（权限）

插件只请求以下两项权限，原因也写在 `plugin.json` 的 `permission_reasons` 中：

| 权限 | 用途 |
| --- | --- |
| `cert.deploy` | Nginx UI 在部署时把证书、私钥和证书链交给插件；没有该权限插件无法工作。 |
| `network` | 插件需要访问阿里云 CDN API 的两个端点：`cdn.aliyuncs.com` 和 `cdn.ap-southeast-1.aliyuncs.com`。 |

Nginx UI 不强制限制插件的网络访问；`network_hosts` 只是向安装者展示插件打算访问的主机。安装插件等同于信任发布者，请结合上面的安全提示评估。

## 阿里云 RAM 最小权限

建议创建专用 RAM 子账号，只授予本插件用到的两个 CDN 动作，不要使用主账号 AccessKey，也不要用 `AdministratorAccess`。示例策略（请按账号与地域调整，并在 RAM 控制台核对最新动作名）：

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

- 如果企业策略允许更细的资源范围，请按账号和域名进一步收紧。
- 定期轮换 AccessKey，并只在 Nginx UI 的加密配置中保存；不要在仓库、命令历史或日志中明文保存。
- 出现 `Forbidden` 或 `NoPermission` 时，优先检查 RAM 策略是否授予上述动作，以及 AccessKey 是否属于被禁用的子账号。

## 验证

### 部署前

1. 在证书目标编辑页保存配置；Nginx UI 会调用 `deploy.validate`。缺少 AccessKey、域名列表为空/超限/格式错误、区域非法时会直接拒绝保存，并高亮对应字段。
2. 使用界面上的 **Dry run（试运行）**。插件串行调用 `DescribeCdnDomainDetail`，成功后会返回类似（以 3 个域名、首个域名的状态和 RequestId 为例）：

   ```text
   Dry run: Aliyun CDN credentials and 3 CDN domains verified; would upload the certificate (expires 2027-01-01T00:00:00Z) with SSL enabled; current SSL status is off. No changes were made (RequestId: ...).
   ```

### 部署后

1. 真实推送成功的消息只包含域名数量、到期时间和阿里云 `RequestId`，不包含任何域名、证书名、`cert_region` 或其他 config 值；证书名可能被 Nginx UI 用首域名回填，因此也不回显。例如：

   ```text
   Certificate deployed to 3 CDN domains on the Aliyun CDN target with SSL enabled; expires 2027-01-01T00:00:00Z; RequestId: ...
   ```

2. 在阿里云 CDN 控制台逐个检查这些域名已启用 HTTPS 且证书为预期证书。
3. 也可以从外部验证其中任一域名：

   ```bash
   openssl s_client -servername cdn.example.com -connect cdn.example.com:443 </dev/null \
     | openssl x509 -noout -subject -issuer -dates
   ```

4. 插件包检查：

   ```bash
   nginx-ui plugin lint ./package
   nginx-ui plugin lint ./release/io.github.limuhua.cdn-cert-2.0.0.tar.gz
   ```

   `plugin lint` 检查清单、可执行文件、README/LICENSE 和包结构；可以选做 `nginx-ui plugin conformance`，它会在本机运行插件并检查空配置的 `deploy.validate` / `deploy.push` dry-run 行为，不会访问真实阿里云。

## 构建

依赖：

- Go >= 1.27.1（插件 SDK `v0.1.2` 的要求；本次构建使用 Go 1.27.4）。
- bash 和 tar，以及 `sha256sum`（macOS 上没有 `sha256sum` 时，`pack.sh` 会回退到 `shasum -a 256`）。
- 首次构建需要能下载 Go module（模块已在本仓库的 `go.mod` / `go.sum` 中锁定）。

构建四个平台：

```bash
bash build.sh
```

脚本使用 `CGO_ENABLED=0` 交叉编译，参数包括 `-trimpath`、`-buildvcs=false` 和 `-ldflags "-s -w -buildid="`，输出到：

```text
dist/linux-amd64/aliyun-cdn-cert
dist/linux-arm64/aliyun-cdn-cert
dist/windows-amd64/aliyun-cdn-cert.exe
dist/darwin-arm64/aliyun-cdn-cert
```

可以通过环境变量覆盖 Go 可执行文件，例如：

```bash
GO=/path/to/go bash build.sh
```

打包：

```bash
bash pack.sh
```

脚本从 `plugin.json` 读取 `id` 和 `version`，组装 `package/`（根目录为 `plugin.json`、`README.md`、`LICENSE` 和 `dist/`），生成：

```text
release/io.github.limuhua.cdn-cert-2.0.0.tar.gz
release/io.github.limuhua.cdn-cert-2.0.0.tar.gz.sha256
```

tar 使用显式文件列表，不产生 `./` 前缀、绝对路径、`..`、符号链接或硬链接；打包后会自检并打印 sha256。归档总大小远低于 Nginx UI 的 256 MiB 限制。未签名包共 12 个条目；签名包会额外包含 `plugin.signer`、`plugin.signer.minisig`、`plugin.sums`、`plugin.sums.minisig`。

签名（私钥目录必须在仓库外）：

```bash
KEY_DIR=/path/outside/repo bash sign.sh
```

`sign.sh` 读取 `plugin.json` 的 `id`/`version`；`KEY_DIR` 必须位于仓库外（会解析 symlink 后比较，仓库内路径直接拒绝），且只需包含 `signing.key`；`SIGNER_DIR` 默认等于 `KEY_DIR`，只需包含 `plugin.signer`/`plugin.signer.minisig`。若 `release/<id>-<version>.tar.gz` 不存在就先调用 `bash pack.sh`，然后对 `./package` 签名，输出 `release/signed/<id>-<version>.tar.gz` 和同名 `.sha256`。可用 `NGINX_UI` 指定 nginx-ui 可执行文件。脚本不生成密钥，也不提交 release 产物。签名包 lint 只有 1 个社区签名 warning 是预期结果，错误数应为 0。

## Supported platforms（支持平台）

| 平台键 | 文件 | 说明 |
| --- | --- | --- |
| `linux-amd64` | `dist/linux-amd64/aliyun-cdn-cert` | 常见 x86_64 Linux 服务器。 |
| `linux-arm64` | `dist/linux-arm64/aliyun-cdn-cert` | ARM64 Linux 服务器、部分容器环境。 |
| `windows-amd64` | `dist/windows-amd64/aliyun-cdn-cert.exe` | Windows x64 上的 Nginx UI。 |
| `darwin-arm64` | `dist/darwin-arm64/aliyun-cdn-cert` | Apple Silicon macOS。 |

这四个路径与 `plugin.json` 的 `server.executables` 一一对应。Nginx UI 安装插件包时会按清单为可执行文件设置执行权限。若要发布单平台包，可只保留对应 `dist` 子目录并相应删减 `server.executables` 条目。

## 排错

| 现象 / 错误 | 原因与处理 |
| --- | --- |
| `-32003`，field `access_key_id` | AccessKey ID 为空、格式错误、已禁用，或 RAM 用户没有 CDN 权限。检查 AccessKey 状态和 RAM 策略中是否包含 `cdn:DescribeCdnDomainDetail`、`cdn:SetCdnDomainSSLCertificate`。 |
| `-32003`，field `access_key_secret` | `SignatureDoesNotMatch` 常见于 Secret 不正确或服务器时钟偏差。核对 Secret，并确保系统时间与 NTP 同步。 |
| `-32003`，field `cdn_domain` | 域名列表为空、超过 100 个、某条目格式非法（含 IP、scheme、路径、通配符）、未在阿里云 CDN 中添加/开启 HTTPS，或叶证书不覆盖其中某个条目。消息会指出 `entry N of M`，但不会回显域名值。通配符只覆盖一层；多级子域需要单独的 SAN 或更具体的通配符。 |
| `-32003`，field `cert_region` | 只允许留空、`cn-hangzhou`、`ap-southeast-1`。国内站和国际站不要混用。 |
| `-32000` | 网络、代理、限流、超时或阿里云内部错误。返回消息只保留清洗后的阿里云错误码和 HTTP 状态码，不返回远程 message；单个 API 读超时 30 秒，单次 `deploy.push` 总超时 4 分钟（小于 Nginx UI 的 5 分钟）。Nginx UI 只在自动推送失败后按 30 秒、2 分钟、10 分钟重试，手动推送只尝试一次。检查 Nginx UI 所在主机的出网能力与代理设置。 |
| `Invalid params`（`-32602`） | 证书与私钥不匹配、证书 PEM 为空或无法解析、或目标类型不是 `aliyun-cdn`。重新签发/重新选择证书后重试。 |
| 试运行成功但真实推送失败 | 试运行只验证凭据和每个域名存在，不会上传证书。真实推送还要求证书链、私钥和证书内容被阿里云接受；串行推送在第一个失败域名处停止，查看返回的阿里云错误码。 |
| 界面看不到 Aliyun CDN 目标 | 插件未启用、未批准 `cert.deploy` 权限，或 Nginx UI 版本低于 3.0.0。 |

日志行为：

- 插件日志只写 stderr（由 Nginx UI 收集），stdout 只用于 JSON-RPC 协议；
- 失败时日志只写清洗后的阿里云错误码、HTTP 状态码和用 `sdk.Redact` 遮蔽后的 AccessKey ID 尾部，不写远程 message，也不写域名、区域或任何其他 config 值；
- 成功和试运行日志只写 `domains=N` 和首个 RequestId；
- 试运行消息包含域名数量、到期时间、首个域名的当前 SSL 状态（如果接口返回）和首个 RequestId；真实成功消息只包含域名数量、到期时间和首个 RequestId；两者都不含任何域名、证书名或 config 值，证书名可能等于首域名，因此也不回显；
- `cdn_domain`、`cert_region`、AccessKey 和 Secret、私钥、完整证书及证书链不会出现在返回的 message 或错误文本中，远程 message 也不会被原样或改写后返回。

## 安全说明

- 插件不把证书或私钥写入磁盘、KV 存储或 Nginx UI 数据目录；私钥只在本次 `deploy.push` 的内存中出现，并通过 HTTPS 表单正文直接发送给阿里云 CDN。
- 插件只访问本次配置指定的 CDN 域名列表对应的阿里云 API，不向其他服务发送数据。
- Nginx UI 负责加密存储 `secret: true` 的字段；插件收到的是解密后的字符串。请限制 Nginx UI 配置目录和备份的访问权限。
- 再次强调：插件进程与 Nginx UI 同权限运行，没有操作系统级沙箱。请只安装可信来源、最好已签名的插件包。

## 许可证

MIT，版权 LiMuhua 2026。见包根目录的 `LICENSE`。
