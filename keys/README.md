# 签名密钥说明

本目录只放公开材料和使用说明，**不放任何私钥**。`scripts/sign.sh` 不生成密钥，只读取仓库外的 `KEY_DIR` 进行签名。

## 文件用途

- `primary.pub`：社区插件主密钥的**公开发布者密钥**和信任锚。可以提交、分发或写入 catalog 的 `author_public_key`。插件 ID 从 `io.github.limuhua.aliyun-cdn-cert` 改为 `io.github.limuhua.cdn-cert` 后，主密钥本身没有变化，`primary.pub` 的 key id 保持不变。
- `primary.key`：主私钥，只做离线备份或放进密码管理器，**绝不提交**到仓库、CI 或聊天记录。
- `signing.key`：实际签包用的私钥，放在仓库外的 `KEY_DIR`，**绝不提交**。
- `plugin.signer`、`plugin.signer.minisig`：主密钥认证 `signing.key` 的证书文件（公开，不是私钥），提交在仓库根目录；`SIGNER_DIR` 可直接指向仓库根目录或仓库外的副本（默认等于 `KEY_DIR`），由 `scripts/sign.sh` 的 `--signer` 参数读取。仓库根目录的副本是官方目录（Developer Center）检查 signer 时读取的位置，更新证书时两处都要同步。`plugin.signer.minisig` 的 trusted comment 必须包含 `signer:<plugin.json 中的 id>`；`scripts/sign.sh` 会在打包前检查，不匹配时直接失败。
- `signing.pub`：签名子密钥的公钥，可随该子密钥的证书一起保存，不属于信任锚。

推荐的仓库外目录布局：

```text
/path/outside/repo/
  signing.key
  plugin.signer
  plugin.signer.minisig
  primary.pub   # 可复制一份到本目录公开
  primary.key   # 离线保存
```

## 插件 ID 与密钥重认证

从 1.0.0 起，插件 ID 是 `io.github.limuhua.cdn-cert`，旧 ID `io.github.limuhua.aliyun-cdn-cert` 不再用于新包。现有的 `signing.key` 已用主密钥按新 ID 重新认证，命令为：

```bash
nginx-ui plugin key certify \
  --id io.github.limuhua.cdn-cert \
  --primary <primary.key> \
  --out <SIGNER_DIR> \
  --force <signing.pub>
```

- `--force` 会用新 ID 覆盖 `SIGNER_DIR` 中的 signer 证书；`plugin.signer.minisig` 的 trusted comment 现在是 `signer:io.github.limuhua.cdn-cert`。
- 旧 ID 的 signer 证书已备份到密钥目录的 `backups/<timestamp>-pre-recert-io.github.limuhua.aliyun-cdn-cert/`，仅作本地回滚参考，**不要发布私钥或备份目录**。
- 主密钥未更换，`keys/primary.pub` 仍是唯一信任锚。重认证后重新运行 `bash scripts/sign.sh` 生成指向新 ID 的签名包。

## 注册信任

只签名还不够，Nginx UI 必须信任 `primary.pub`：

1. **界面方式**：打开 **Preferences（偏好设置） > Plugins（插件） > Trusted Publishers（可信发布者）**，粘贴 `primary.pub` 中以 `RW` 开头的那一行。
2. **配置文件方式**：在 `app.ini` 的 `[plugin]` 段设置：

   ```ini
   [plugin]
   TrustedPublicKeys = <RW...> LiMuhua
   AllowCommunityPlugins = true
   ```

3. **catalog 方式**：在 catalog 条目中填写 `author_public_key`，内容同样是 `RW...` 行。

完成后，用仓库外的密钥目录签名：

```bash
KEY_DIR=/path/outside/repo SIGNER_DIR=/path/outside/repo bash scripts/sign.sh
```

`KEY_DIR` 必须在仓库外（脚本会解析 symlink 后比较，仓库内路径直接拒绝）。仓库根目录已有 `plugin.signer` 与 `plugin.signer.minisig`，所以也可以只给 `SIGNER_DIR=.`：

```bash
KEY_DIR=/path/outside/repo SIGNER_DIR=. bash scripts/sign.sh
```

输出为 `release/signed/io.github.limuhua.cdn-cert-<version>.tar.gz` 和同名 `.sha256`，basename 与 manifest 一致。

当前 `1.1.5` 只发布签名包：

- 未签名中间包（仅签名输入，不发布）共 33 个条目：基础载荷 17 个（`plugin.json`、`README.md`、`README.en.md`、`LICENSE`、`keys/primary.pub`、`keys/README.md`、`webapp/` 目录、`webapp/icon.png`、`dist/` 目录，以及 4 个平台目录和对应二进制文件），加 `locales/` 目录和 15 个 PO 文件。
- 签名包共 38 个条目：未签名中间包 33 个，加 `keys/` 目录条目、`plugin.signer`、`plugin.signer.minisig`、`plugin.sums`、`plugin.sums.minisig`。
- `plugin.sums` 共 28 行：11 个载荷普通文件 + 15 个 PO，再加 `plugin.signer` 和 `plugin.signer.minisig`。

`keys/primary.pub` 与 `keys/README.md` 会随包发布，包内没有私钥。签名包 `plugin lint` 仍有社区签名 warning（尚未进入官方 catalog），0 error。旧 `1.1.4`、`1.1.3`、`1.1.2`、`1.1.1` 签名包保留可用，仅作回退，保持原结构（签名包 37 条、14 个 PO），不含 `sv_SE.po`；`1.1.5` 为含 `sv_SE.po` 的新结构（签名包 38 条、15 个 PO）。旧 `1.0.0` 包保留可用：未签名 17 条、签名 22 条（`plugin.sums` 13 行），仅作回退，不含 `locales/`。

## 安全要求

- 私钥（`primary.key`、`signing.key`）绝不提交到 git；`.gitignore` 已忽略 `*.key` 和 `keys/private/`。
- 主私钥泄露后无法撤销已签发包，只能更换主密钥，所有旧包都会失去信任；请离线保存。
- 不要在任何脚本、日志或报告中打印私钥内容，也不要发布 `backups/` 或任何密钥目录。
