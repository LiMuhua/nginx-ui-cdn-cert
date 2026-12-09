# 签名密钥说明

本目录只放公开材料和使用说明，**不放任何私钥**。`sign.sh` 不生成密钥，只读取仓库外的 `KEY_DIR` 进行签名。

## 文件用途

- `primary.pub`：社区插件主密钥的**公开发布者密钥**，可以提交、分发或写入 catalog 的 `author_public_key`。由 `nginx-ui plugin key init --id io.github.limuhua.cdn-cert` 在仓库外生成；现有密钥材料不随插件改名而变化。
- `primary.key`：主私钥，只做离线备份或放进密码管理器，**绝不提交**到仓库、CI 或聊天记录。
- `signing.key`：实际签包用的私钥，放在仓库外的 `KEY_DIR`，**绝不提交**。
- `plugin.signer`、`plugin.signer.minisig`：主密钥认证 `signing.key` 的证书文件，放在仓库外的 `SIGNER_DIR`（默认等于 `KEY_DIR`），由 `sign.sh` 的 `--signer` 参数读取。`KEY_DIR` 只要求 `signing.key`。

推荐的仓库外目录布局：

```text
/path/outside/repo/
  signing.key
  plugin.signer
  plugin.signer.minisig
  primary.pub   # 可复制一份到本目录公开
  primary.key   # 离线保存
```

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
KEY_DIR=/path/outside/repo bash sign.sh
```

`KEY_DIR` 必须在仓库外（脚本会解析 symlink 后比较，仓库内路径直接拒绝）。输出为 `release/signed/io.github.limuhua.cdn-cert-<version>.tar.gz` 和同名 `.sha256`，basename 与 manifest 一致。签名包会包含 `plugin.signer`、`plugin.signer.minisig`、`plugin.sums`、`plugin.sums.minisig`。签名包 `plugin lint` 只有 1 个社区签名 warning（尚未进入官方 catalog），0 error；不会再有 package-file-name warning。

## 安全要求

- 私钥（`primary.key`、`signing.key`）绝不提交到 git；`.gitignore` 已忽略 `*.key` 和 `keys/private/`。
- 主私钥泄露后无法撤销已签发包，只能更换主密钥，所有旧包都会失去信任；请离线保存。
- 不要在任何脚本、日志或报告中打印私钥内容。
