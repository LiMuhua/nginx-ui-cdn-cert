# Nginx UI 主程序（v3.0.9）及协议生态：插件部署链路改进事项与建议方案

> 本文讨论 Nginx UI 主程序及协议生态（host protocol、plugin-spec、前端与 SDK）的改进，供后续按项单独提交 PR。文中不包含账号、真实令牌、真实域名或真实密钥；示例中的值均为占位符（如 `example.com`）。

## 版本基线与取证说明

- 主机源码：Nginx UI **v3.0.9**，commit `cee9d17bf18e995882e8e942869b73ca7809c40d`（`chore: prepare v3.0.9`）。
- 前端依赖：`@uozi-admin/curd` **6.1.1**（`app/package.json:23`；`bun.lock:716` 锁定同版本）。
- 插件侧基线：本仓库 `plugin.json` 的 `version` 为 **2.1.1**，`min_nginx_ui_version` 为 **3.0.0**；`capabilities` 只有 `cert.deploy`，`permissions` 为 `cert.deploy`、`network`（`plugin.json:134-140`）。
- 路径约定：未特别注明时，`api/`、`model/`、`internal/`、`app/`、`docs/` 等路径均相对 Nginx UI v3.0.9 源码根；`plugin.json`、`patches/` 相对本仓库根。
- 取证方式：对 v3.0.9 源码做静态检查、交叉引用和 `git apply --check`；未启动实例做运行时复现。标注“推断”的内容为基于代码结构的判断，不是已复现结论。
- 本文提到的上游 issue `#2214` 按任务提供，未在本地获取其正文；本文只按“插件配置字段缺 `list` 类型”这一主题展开。

## 结论摘要

| 优先级 | 事项 | 主要影响 | 建议 PR |
| --- | --- | --- | --- |
| P0 | 部署目标 `config` 中的 secret 经 API 明文返回 | 已认证用户可直接从 API 响应读到 AK Secret / API Token；主机审计已对现有 `cert_deploy` 路由脱敏，泄露面是 API 响应本身、浏览器内存/开发者工具、反向代理/网关（若记录响应体）与 APM（若采集响应体） | 默认脱敏 + `secret_fields`（`secret_flags_complete` 标记、未知 fail-closed、stale 检查、显式重建）+ 占位符回填/全量重填 + 显式 reveal（审计脱敏）+ dry-run 服务端解析 |
| P1 | Webapp bundle / iframe 权限边界 | `core_api` 未强制；iframe 通过 `postMessage` 拿到完整用户 token；同源页面无 sandbox | 强制 `core_api`、移除完整 token 传递或改 scoped token、隔离 iframe |
| P2 | 插件配置字段缺 `list` 类型（#2214） | 插件只能用 textarea 表达数组，前端无增删行，required 无法按数组语义校验 | protocol/schema/SDK/前端全链路增加 `list` |
| P2 | 全语言 i18n 缺口 | deploy kind 名称、字段 `display_name/help_text`、deploy RPC 错误与消息无法按用户语言本地化 | schema 增加 i18n，RPC 增加 locale，前端用 `localizedText` |
| P3 | 错误 toast 双层 holder | 插件详细校验错误被 curd 的 “Failed to save data” 覆盖 | 上游 curd 接受 App message 或抑制通用 toast；现有补丁可继续作为过渡 |
| P3 | `network_hosts` 只展示不强制 | 安装者可能误以为存在出站白名单 | 明确文档/UI 语义，或单独设计出站限制 |
| P3 | 其他：默认目标、secret 语义、插件日志、离线 validate、iframe | 行为可预期性与可诊断性不足 | 按项拆分，均非阻塞 |

---

## 1. P0：部署目标 secret 经 API 明文返回

### 1.1 现状

部署目标（`model.CertDeployTarget`）把目标表单值统一放在 `config map[string]string` 中，数据库层使用 `json[aes]` 序列化器静态加密。但读接口按普通模型返回，未按字段脱敏，因此 API 响应中的 `config` 是解密后的明文。

涉及端点（全部位于 `/api` 前缀下，挂载见 `router/routers.go:83`）：

- `GET /api/cert_deploy_targets`（列表，cosy `GetList`）
- `GET /api/cert_deploy_targets/:id`（单条，cosy `Get`）
- `POST /api/cert_deploy_targets`（创建，cosy `Create`）
- `POST /api/cert_deploy_targets/:id`（修改，cosy `Modify`）
- `GET /api/cert_deploy_targets/kinds`（kind 与字段 schema，不含目标实例）
- `POST /api/cert_deploy_targets/test`（dry run，接收调用方直接传入的 `config`）

响应中的目标对象形如（字段名来自 `model/cert_deploy.go:17-29`，值以占位符表示）：

```json
{
  "id": 1,
  "name": "example target",
  "kind": "plugin:example-cdn",
  "config": {
    "access_key_id": "<AK ID>",
    "access_key_secret": "<AK SECRET>",
    "cdn_domain": "example.com"
  },
  "cert_id": 0,
  "enabled": true
}
```

`GET /api/certs/:id/deploy_targets` 是例外：它使用 `redactedTarget`，不返回 `config`（`api/cert_deploy/cert_deploy.go:65-82,145-177`），因此不在此泄露路径内。

### 1.2 证据

- 路由与钩子：`api/cert_deploy/cert_deploy.go:37-49` 用 `cosy.Api[model.CertDeployTarget]` 注册 CRUD，只在 `GetListHook`/`GetHook` 中调用 `redactForServiceTokens`；没有面向普通登录用户的默认脱敏。
- 脱敏条件：`api/cert_deploy/cert_deploy.go:84-90` 仅在 `internalmcp.IsServiceTokenRequest(ctx.Context)` 为真时设置 `redactedTarget`；服务 token 判定见 `internal/mcp/context.go:12-19`。普通已认证用户不满足该条件，拿到完整 `config`。
- 字段定义：`model/cert_deploy.go:24`

  ```go
  Config map[string]string `json:"config" cosy:"add:omitempty;update:omitempty" gorm:"serializer:json[aes]"`
  ```

  注释明确说明这些值是凭据，静态加密只保护落盘，不保护 API 输出。
- 静态加密：`internal/crypto/aes.go:67-111` 的 `JSONAesSerializer.Scan` 在读取时 `AesDecrypt`，`Value` 在写入时 `AesEncrypt`；API 层拿到的已经是解密后的 `Config`。
- cosy 序列化：`cosy/item.go:43-50` 在 `transformer == nil` 时直接返回 `c.Model`；`cosy/list.go:112-123` 在无 transformer 时直接返回 `[]*T`。这两个路径都不会因 `json:"config"` 而自动脱敏。
- 写接口响应同样未脱敏：`cosy/create.go:50-54` 与 `cosy/update.go:87-91` 直接 `c.JSON(http.StatusOK, c.Model)`；`POST /api/cert_deploy_targets` 与 `POST /api/cert_deploy_targets/:id` 的响应会回显 `config`。
- secret 字段来源：插件 manifest 的 deploy 字段由 `internal/plugin/capability/deploy.go:63-79` 映射为 `deploy.KindField`，其中 `Secret` 目前只透传给前端（`internal/cert/deploy/registry.go:19-29`）。后端没有用 `Secret` 驱动 API 脱敏。上游文档另有更保守的插件侧建议：把 capability 的每个 `config` 值都当作 secret（`docs/plugin/permissions.md:180-181`），`cert.deploy` 文档也写明“private key 和每个 `config` 值都是 secret”（`docs/plugin/capabilities/cert-deploy.md:100-106`）；这属于插件作者的保守义务，宿主规则仍以 `Secret` 声明清单为准（见 1.4）。
- schema 元数据只在插件启用时可得：`deploy.Kinds()`（`internal/cert/deploy/registry.go:95-113`）汇总每个已注册 source 的 `Kinds()`；cert.deploy source 的 `Kinds()`（`internal/plugin/capability/deploy.go:56-83`）只遍历 `Manager.DeployTargets()` 的条目，而后者只列出已启用、持有 `cert.deploy` 权限且 manifest 有 `deploy` 块的插件（`internal/plugin/manager_capability.go:214-242`）。插件被禁用、卸载或 manifest 过期时，目标行仍在数据库里（`IsValidKind` 的注释明确说目标在插件禁用期间保留 kind，`internal/cert/deploy/registry.go:88-93`），但 `GET` 无法从 `KindField` 得知哪些字段是 secret。
- 已有的同类脱敏先例：插件设置接口 `api/plugin/plugin.go:211-224` 返回的 secret 字段统一替换为占位符；`internal/plugin/manager.go:964-988` 遍历 `settings_schema` 中 `Type == "secret"` 的字段并写入占位符；`internal/plugin/manager_state.go:470-547` 在保存时发现占位符原样返回就保留已存值。占位符常量是 `__NGINX_UI_REDACTED__`（`settings/redacted.go:7`）。这套模式可以直接复用到部署目标。

### 1.3 影响

- 任何持有有效登录态、能够读取部署目标列表的已认证用户，都可以从 `GET /api/cert_deploy_targets` 或单条接口读到明文 AK Secret / API Token。泄露面是 API 响应本身，以及浏览器内存/开发者工具、反向代理或网关的响应记录（若开启响应体记录）、APM/错误上报（若采集响应体）。主机内置审计不是这条路径：`api/audit/sensitive.go:133-140` 已把现有 `cert_deploy` GET/POST 路由列入 `sensitiveRoutes`，审计副本的响应体会整体替换或按凭据字段名脱敏（`api/audit/middleware.go:296-328`）。
- 插件被禁用、卸载或 manifest 过期时，目标仍在数据库并可经 `GET` 返回，而宿主拿不到 `KindField` 元数据；按 `Secret` 做的脱敏会漏掉全部字段。这要求默认脱敏在 `secret_fields` 未知（schema 不可用、尚未回填）时 fail-closed，而不是“没有元数据就原样返回”。
- `secret` 是插件作者声明凭据的唯一依据。若插件漏标，正常路径会把该字段当非 secret 回显；宿主只能按声明脱敏，无法自动识别所有凭据。上游 `docs/plugin/permissions.md:180-181` 建议把每个 `config` 值都当 secret；若产品采纳这种更保守语义，应另列“全量脱敏 + 显式 reveal”方案并单独评估 UX/测试，不能与本文的 `secret_fields` 清单规则混用。
- 上游文档对宿主有一句与现状冲突的承诺：`docs/plugin/permissions.md:190-192` 写 “never sends a stored secret back to the browser”；当前 `GET`/`POST` 路径会直接返回 `config` 明文。同段还有 “never writes secret values to its logs”，在插件日志范围同样超出实现（见 7.3）。修复 P0 时应同步改写这条承诺，明确“`secret_fields` 清单内字段在 API 响应中脱敏、显式 reveal 才返回明文”的实际语义。
- 当前对 MCP 服务 token 已有保护，但对“普通登录用户”没有保护；保护级别不一致，容易被误判为已经安全。
- `POST` 创建/修改的响应回显同样扩大暴露面；即使前端不需要回显 secret，响应体仍包含。
- 该问题是“API 边界未脱敏”，不是“静态加密失效”。静态加密仍然有效，但它无法约束解密后的读取路径。

### 1.4 建议方案

1. **默认脱敏（`secret_fields` 清单 + 不可判定时 fail-closed）**：
   - 元数据列：目标表新增 server-owned `secret_fields`（JSON，可 NULL，`json:"-"`，cosy create/update 不会从请求体绑定，前端也不可见）。
   - 完整性标记（M1）：采用 `DeployTarget.configuration.secret_flags_complete`（bool，默认 false）。只有该标记为 `true` 且每个 configuration field 在原始 manifest JSON 中显式出现 `secret` 键（`true`/`false` 均可）时，才允许计算并写真实清单（可为 `[]`）。示例：

     ```json
     {
       "deploy": {
         "targets": [
           {
             "code": "example-cdn",
             "name": "Example CDN",
             "configuration": {
               "secret_flags_complete": true,
               "fields": [
                 {
                   "key": "access_key_id",
                   "type": "text",
                   "display_name": "AccessKey ID",
                   "required": true,
                   "secret": true
                 },
                 {
                   "key": "cdn_domain",
                   "type": "textarea",
                   "display_name": "CDN domains",
                   "required": true,
                   "secret": false
                 }
               ]
             }
           }
         ]
       }
     }
     ```

     `true` + 任一字段缺 `secret` 键：lint/安装校验拒绝；`false`/缺失/legacy manifest/缺字段定义：写 NULL，不写 `[]`。该标记需同步 plugin-spec JSON Schema、plugin-spec `.proto` 与 pb 重生成（`manifest.pb.go` 的 `ConfigurationSchema`，`:2189-2194`）、宿主 `internal/plugin/protocol/manifest.go:329-331` 与 `alignment_test.go:159`、SDK 结构/常量、lint/安装校验、`min_nginx_ui_version` 与 P0 PR1。
   - 写入判定：manifest 可读、kind 匹配、`secret_flags_complete == true`、每个字段显式带 `secret` 键，同时满足才写真实清单；否则一律写 NULL。运行时 `bool` 无法区分缺键与 `false`，“显式带键”由 lint/安装校验在原始 JSON 上检查，或由协议改为可选/指针类型后直接判断；做不到就保持保守 NULL。
   - 触发点：新建目标（创建请求本身是显式操作）按规则写；已有非 NULL 目标在插件安装/更新/启用时只做 union（见下条）；已有 NULL 目标保持 NULL，除非管理员显式重建。已有行迁移为 NULL。不做启动或 GET 时的自动写清单。
   - stale 前置检查（H2）：插件安装/更新/启用以及每次 GET/创建/修改响应前，必须校验 target `config` 的每个 key 都在当前 manifest 的 `configuration.fields` 中，且该字段的 `secret` 状态明确。出现未声明、已删除、状态不明 key 时，metadata 不可信，按 NULL 处理；并标记该目标需要管理员显式重建。该检查与 NULL 显式重建的 stale 拒绝规则相同。
   - 端点语义：GET、create、modify 的响应统一走同一个脱敏函数；metadata stale/不可信时三者都返回全量占位符。reveal 与 `target_id` dry-run 在 stale 时返回明确错误，不返回任何 `config` 值。
   - create/modify 写路径：stale 判定本身不拒绝写入；现有 `validateTarget`（required + 插件 `deploy.validate`）仍照常执行。required 失败照常拒绝保存。插件 `deploy.validate` 只有 `-32003 InvalidConfig` 拒绝保存；`-32602` 及其他 RPC 错误只记录 warning/按无意见，不可达也无意见（见 7.4 与 `deploySource.Validate` 的 `isUnimplemented`/`invalidConfigField` 分支）。stale 目标若 required 与插件校验都接受当前 config，则写入成功，响应仍走统一脱敏函数并全量脱敏。create 时 manifest 不完整 -> `secret_fields` 写 NULL、响应全脱敏；modify 保留 stale key 时行为同上。注意：本文不承诺 stale/unknown key 一定能写入；若需要保证可写，必须定义在 validate 前剔除 stale key，或插件明确容忍未知 key，作为可选后续。
   - 错误 message 边界：成功响应不序列化模型 `config`；但插件 `deploy.validate` 的错误 `message` 会被宿主原样包装返回。恶意/不合规插件若把 `config` 写进 message，宿主无法保证错误响应不含敏感值。可选加固（后续，不作为 P0 必做/验收）：宿主按已知 secret 值/占位符脱敏插件错误 message，或限制错误长度/字符；若未来让 `-32602` 也拒绝保存，同样单列为可选加固，不混入 P0 必做与验收。
   - 正常路径：`secret_fields` 非 NULL（`[]` 或非空）且 stale 检查通过时，只把清单内字段替换为 `__NGINX_UI_REDACTED__`；非 secret 字段按用户当前值返回，保持可编辑。覆盖 `GET` 列表、`GET` 单条、`POST` 创建/修改响应。
   - fail-closed：`secret_fields` 为 NULL/无法解析（插件禁用、卸载、legacy manifest、kind 已不存在、迁移后未回填），或 stale 检查失败时，整段 `config` 的所有值都脱敏；GET 全量占位符，reveal 与 `target_id` dry-run 拒绝，直到管理员显式重建成功。
   - NULL/不可信恢复（仅显式管理员操作）：提供“重建 secret metadata”操作（独立端点或管理员命令）。仅当当前 manifest `secret_flags_complete == true`、每个字段显式有 `secret` 键、且 target config 的每个 key 都在当前 manifest 中且 secret 状态明确时，才计算并写清单；存在 stale/已删除/未声明 key 时拒绝，保持 NULL 并提示人工确认；成功写清单，失败保持 NULL。不得在启动、GET 或普通后台任务中自动写清单。
   - secret 移除：同一 kind 的插件更新且新 manifest 可判定时，`secret_fields` 取旧清单 ∪ 新清单，只增不减；移除某个字段的 `secret: true` 或删除该字段不会让旧值重新可见。若新 manifest 不可判定，按上面的规则写 NULL（fail-closed），不能写一个更小的清单。若产品要缩短清单，必须显式人工确认/重建目标，不能自动缩短。kind 变化按新 kind 重建，禁止跨 kind 回填。
   - 模型仍保留明文 `Config` 供 `deploy.push`；新增的是 server-owned metadata 列与迁移，不是把 `Secret` 从 `Config` 拆走。`Secret` 由插件作者负责，所有凭据字段必须标 `secret: true`；宿主不对未标字段承担识别责任。
   - 测试：迁移旧行 NULL；旧 manifest 新建目标 -> NULL；完整 manifest 含零个/多个 secret -> `[]`/非空；`secret_flags_complete=true` + 全字段显式 -> 清单；`true` + 缺键 -> 校验拒绝；`false` -> NULL；旧 NULL + 新 complete + stale key -> 保持 NULL；旧 NULL + 所有 key 已声明 -> 可显式重建；旧 list + incomplete new -> NULL；非 NULL + stale key -> GET/create/modify 响应全脱敏；插件更新删除字段 -> 旧值不可见；所有 key 已声明 -> 正常 `secret_fields` 路径；stale 判定单独不拒绝（required 与插件均通过时写入成功 + 脱敏响应）；required 失败 -> 拒绝；插件 `deploy.validate` 返回 `-32003` -> 拒绝；返回 `-32602`/其他 RPC 错误 -> 无意见/不拒绝；不可达 -> 无意见；插件返回含 `config` 的错误 -> 记录现状（响应含 message），不作“不含 config”断言，可选脱敏加固另列；插件禁用；卸载；客户端伪造/提交 `secret_fields` 被忽略；列表/单条/创建/修改；service token 不回归；secret 移除后仍脱敏。
   - 端点矩阵测试：插件安装/更新/启用后目标变 stale，分别断言 GET/create/modify 的 stale/成功响应不返回模型 `config`；reveal 与 `target_id` dry-run 拒绝且不返回 `config`；插件 validation error 的 message 边界见 `:134`，不纳入本矩阵的“无 config”断言。
2. **保存时占位符回填**：
   - `secret_fields` 非 NULL 且 stale 检查通过：清单内字段提交占位符时保留 `OriginModel.Config[field]`；非 secret 字段可编辑；清单内字段只能“替换为新值”或“保留旧值”，不能通过 `secret_fields` 或批量 config 更新绕过。kind 变化时清单按新 kind 重建，禁止跨 kind 回填。
   - `secret_fields` 为 NULL（或 stale 检查失败，等效 NULL）：GET 返回全量占位符；提交时所有占位符（包括非 secret 的 `cdn_domain`）都视为 no-change，统一用 `OriginModel.Config` 回填；用户可用新值替换任意字段。只改名称、只改非 secret、替换任意字段、占位符与新值混合、全量重填都应成功；保存后 `secret_fields` 仍保持 NULL、GET 仍全脱敏，不自动写清单；要恢复正常读取仍需管理员显式重建。
   - 回填必须发生在 `validateTarget` 调用插件 `deploy.validate` 之前（当前校验在 `api/cert_deploy/cert_deploy.go:96-125` 执行），否则插件会收到占位符并报错；创建时没有已存值，占位符应被视为空值并按 required 规则拒绝。
   - 测试：NULL 与 stale 状态只改名称、只改非 secret、替换任意字段、占位符与新值混合、全量重填均成功且保存后仍 NULL/stale、GET 仍全脱敏；显式重建成功 -> 清单；stale key 重建 -> 拒绝并保持 NULL；非 NULL 状态占位符保留、kind 变化重建。
3. **显式 reveal 端点**：新增例如 `POST /api/cert_deploy_targets/:id/reveal`，请求体 `{ "field": "access_key_secret" }`，逐字段返回明文。建议：
   - 复用 `mutationMiddleware`：`RequireInteractiveUser`、`RequireSecureSession`、`RejectInDemo`（`api/cert_deploy/cert_deploy.go:31-35`）。
   - 响应设置 `Cache-Control: no-store`；它只约束 HTTP 缓存，不影响审计采集。
   - 审计必须显式处理：全局 `audit.LoggingMiddleware`（`router/routers.go:54`）采集响应体。handler 调用 `audit.MarkSensitiveResponse(c)`（`api/audit/middleware.go:41-45`）会把整个响应体替换为 `[sensitive response redacted]`；或在 `sensitiveRoutes` 增加 `"POST /api/cert_deploy_targets/:id/reveal": redactResponse`（`api/audit/sensitive.go:34-40,135-140`）。仅靠 `redactCredentialFields` 不够：它只替换“像凭据”的 JSON key（`api/audit/sensitive.go:344-371`），若 reveal 响应是 `{"value":"..."}`，`value` 不在凭据词表中，会原样进入审计副本。代理到远程节点时，本地审计看到的是代理响应，只有路由规则能覆盖；建议 handler 标记与 `sensitiveRoutes` 两者都做。
   - 审计记录至少包含用户、目标 ID、字段、时间与结果；可加频率限制。测试必须在配置审计 sink 时断言审计 entry 的 `resp_body` 为 `[sensitive response redacted]`，且不含明文字段值。
   - 只允许 reveal `secret_fields` 清单内字段；清单为 NULL 或 stale 检查失败时拒绝，避免在不可信状态下变相返回整段 `config`。
   - 建议每字段单独 reveal，不提供“一次返回全部 config”的接口，缩小单次暴露。
   - 取舍：reveal 端点本身是高价值攻击面；若实现，必须配合 secure session、审计与频率限制。若产品不需要“查看已存密钥”，可以不提供 reveal，只保留 dry-run 的服务端解析。
4. **dry-run 支持 `target_id`**：当前 `POST /api/cert_deploy_targets/test` 的 `testTargetRequest` 只有 `kind`、`config`、`cert_id`（`api/cert_deploy/cert_deploy.go:179-185,189-205`），且 `kind` 是 `binding:"required"`（`:181`）；调用方必须把明文 secret 放进请求。增加可选 `target_id` 后，`kind` 应改为条件必填：请求必须提供 `kind` 或 `target_id` 之一，两者都给时校验一致。服务端按 ID 读取目标，并把请求中等于占位符（或缺失）的 secret 字段用已存值替换；非 secret 字段仍可用用户当前输入，便于测试修改。这样普通 dry-run 不需要 reveal，也不需要前端持有明文。`target_id` 路径只在 `secret_fields` 非 NULL 且 stale 检查通过时做替换；清单 NULL 或 stale 时返回明确错误，要求调用方继续使用显式 `kind` + `config`，避免猜测字段。
5. **长期字段级令牌**：如果需要更细的权限，可为每次 reveal 签发短期、绑定用户会话/目标/字段的令牌，或把 secret 从整体 `config` 中拆成独立加密字段，按字段授权读取。取舍：改动数据库结构与协议，成本高；短期令牌比“整目标 reveal”更符合最小权限，但实现复杂度也更高。建议作为后续增强，不阻塞 P0 首版。
6. **兼容性与取舍**：正常路径只改变 `secret_fields` 内字段对普通 API 客户端的返回，非 secret 字段保持当前值；NULL 状态则全量脱敏，所有字段都变成占位符。两者都是破坏性 API 变更，建议在变更日志与 API 文档中明确，并提供 reveal 端点作为受控读取路径；如需更平滑，可按主机版本引入新端点或显式 opt-in。不要为了兼容继续让普通用户读到明文。
7. **文档承诺同步**：P0 落地时同步修改上游文档，避免“实现修了、文档还说相反的话”：`docs/plugin/permissions.md:190-192` 的 “never sends a stored secret back to the browser” 应改为“API 响应按 `secret_fields` 清单脱敏，显式 reveal 才返回明文”；`docs/plugin/capabilities/cert-deploy.md:100-106` 的 “never in a log, an error or the message” 是插件义务，应补上宿主侧 API/审计脱敏的说明；`internal/plugin/protocol/manifest.go:341` 与 `docs/plugin/capabilities/notify.md:63` 的 “never logged” 超出当前实现（见 7.2、7.3），应改成“表单掩码 + 宿主已知字段在 API/审计中脱敏；插件日志由插件负责”。

### 1.5 优先级与 PR 拆分

- **优先级：P0**。这是可直接读取云厂商凭据的机密性缺陷，应最先修。
- **PR 拆分**：
  1. `api/cert_deploy` 响应脱敏 + 目标表 server-owned `secret_fields` 列/迁移 + `DeployTarget.configuration.secret_flags_complete` 标记（plugin-spec JSON Schema、`.proto`/pb 重生成、SDK 结构/常量、lint/安装校验、`min_nginx_ui_version`）+ 不可判定时 fail-closed + stale key 前置检查 + 显式“重建 secret metadata”操作 + 保存占位符回填/全量重填 + 单测（覆盖迁移、旧 manifest 新建目标 NULL、`true`+全显式/`true`+缺键/`false`、旧 NULL+stale、旧 NULL+全声明可重建、旧 list+incomplete new、非 NULL+stale GET/create/modify 全脱敏、插件更新删除字段、所有 key 已声明走正常路径、stale 判定单独不拒绝（required+插件通过时成功写 + 脱敏响应）、required 失败拒绝、插件 `-32003` 拒绝、`-32602`/其他 RPC 无意见、插件错误 message 含 `config` 时记录现状（不承诺脱敏）、端点矩阵（GET/create/modify 成功/stale 响应不含模型 `config`；插件 validation error message 边界另记）、NULL/stale 只改名称/只改非 secret/替换任意/混合/全量重填且保存后仍 NULL/stale、显式重建、secret 移除 union、禁用/卸载、客户端伪造清单、service token 不回归）。
  2. dry-run `target_id` 服务端 secret 解析 + 单测（NULL/stale 时拒绝，不返回任何 `config` 值）。
  3. reveal 端点 + 审计 `MarkSensitiveResponse`/`sensitiveRoutes` + `no-store` + 权限与审计无明文测试（NULL/stale 时拒绝，不返回任何 `config` 值）。
  4. 文档与 changelog（说明破坏性变更、reveal 用法，并同步 permissions/capability 文档措辞）。
- 首版可以只做 1 + 2 止血；reveal 作为 3 尽快跟进，用于受控查看已存值。若产品要求首版即可查看已存值，则把 3 与 1 同版发布。三者的顺序在本文统一为“脱敏 → dry-run → reveal”。

---

## 2. P1：Webapp bundle 与 iframe 的权限边界

### 2.1 现状与证据

这是 P0 的关联风险：即便部署目标 API 做了脱敏，浏览器侧仍有两条绕过路径。

1. **`core_api` 未强制**：`app/src/plugin/coreHttp.ts:15` 明确 `ENFORCE_CORE_API = false`。没有 `core_api` 权限的 bundle 仍拿到可用的 `registry.coreHttp`，只打印一次弃用警告；`window.NginxUI.shared.http` 也仍暴露（`app/src/plugin/shared.ts:56-61`）。即使将来把 `ENFORCE_CORE_API` 置为 `true`，`coreHttpFor` 仍为旧 DNS-01 bundle 保留 `dnsCredentialsShim`（`app/src/plugin/coreHttp.ts:66-88,116`），只放行 `GET /dns_credentials` 且返回不含 secret 的摘要；这是有意的例外，不是完整的 `coreHttp`。文档也明确说明 `core_api` 不是安全边界（`docs/plugin/permissions.md:74-93`）。
2. **iframe 页拿到完整用户 token**：`app/src/views/plugin/IframePage.vue:23` 用同源相对路径加载 `./plugins/<id>/pages/<file>`；`:41-43` 在收到 `nginx-ui:token` 时把 `user.token` 原样 `postMessage` 给 iframe；模板 `:60-67` 的 `<iframe>` 没有 `sandbox` 属性。文档同样说明页面与 Nginx UI 同源，token 可用于调用 Nginx UI API 或插件 HTTP 端点（`docs/plugin/pages.md:5-8,47`）。

另外，bundle 侧 `registry.wsUrl` 也会把 `user.token`、`user.shortToken` 拼进 WebSocket URL（`app/src/plugin/registry.ts:121-129`、`app/src/plugin/wsUrl.ts:15-19`），说明“浏览器侧拿到完整凭据”不是 iframe 独有的问题。

### 2.2 影响

- 恶意或被供应链攻破的 bundle 运行在 Nginx UI 同源页面中，本就可以绕过 `registry.coreHttp` 直接 `fetch` 宿主 API；`core_api` 只能约束诚实插件，不能阻止恶意插件。
- iframe 页即使不写自己的 `fetch`，也能通过 `postMessage` 请求并获得完整登录 token；页面 HTML 由插件包提供，一旦页面被篡改或存在 XSS，token 直接泄露。
- 这些问题不会因为 P0 的 API 脱敏而消失：攻击者仍可用用户会话调用其他管理 API。

### 2.3 建议方案

1. **强制 `core_api`**：在弃用期结束后把 `ENFORCE_CORE_API` 置为 `true`，移除 `window.NginxUI.shared.http` 的保留路径；对未声明 `core_api` 的 bundle，除保留的 `dnsCredentialsShim`（仅 `GET /dns_credentials`、返回不含 secret 的摘要）外，`registry.coreHttp` 直接拒绝。取舍：会影响旧版插件，需要与弃用公告、版本门槛配合；文档已提前说明该计划。
2. **iframe 改为 scoped token**：不要给 iframe 完整 `user.token`。由宿主签发短期、绑定插件 ID、用户、节点、允许端点集合的 token；页面只能用它调用声明过的 API。或者完全移除 `nginx-ui:token`，让页面只调用插件自己的 HTTP 端点，由宿主在边界做鉴权与授权。取舍：需要新的 token 签发/校验协议，插件页面 SDK 要同步升级。
3. **隔离 iframe 来源**：给 `iframe` 增加 `sandbox`，但要注意 `sandbox="allow-scripts allow-same-origin"` 在同源下几乎不提供隔离；更可靠的是把插件页面放到独立 origin（独立域名/端口），配合严格 CSP，再按需放宽。仅加 `sandbox="allow-scripts"` 会让 origin 变为 opaque，页面无法使用同源存储、同源 fetch 和现有 token 通道，需要一起改通信方式。取舍：独立 origin 需要部署配置与证书/DNS 支持，改动大于单纯加属性。
4. **文档不要过度承诺**：在 `core_api` 与 iframe token 的文档中继续明确“这不是安全边界”，并把“安装插件 = 信任发布者”的提示放在显眼位置。不要用“权限”描述让用户误以为浏览器侧被沙箱隔离。

### 2.4 优先级与 PR 拆分

- **优先级：P1**。它是 P0 的同源风险，但不像 P0 那样是单一端点可直接读密钥；若威胁模型只考虑诚实插件，可降为 P2。若把同源 XSS/恶意插件纳入范围，应紧随 P0。
- **PR 拆分**：
  1. 强制 `core_api`、移除 `shared.http`（含插件迁移说明与测试）。
  2. iframe scoped token 或移除 token 通道（含页面 SDK 升级）。
  3. 独立 origin / sandbox 的部署设计（可单独 PR，先做威胁评估）。

---

## 3. P2：插件配置字段缺 `list` 类型（#2214）

### 3.1 现状

使用 `ConfigurationSchema` 的插件能力（notify、probe、storage、deploy、blocklist、discovery 等）的配置字段目前只支持：

- `text`（空 type 视为 text）
- `textarea`
- `number`
- `bool`
- 另有 `secret` 布尔标记，但 `secret` 不是独立的 type，只是前端密码框提示。

没有 `list`。需要数组的插件只能用 `textarea` 让用户按行/分隔符输入，再由插件自己解析。`settings_schema` 则已有完整的 `list` 先例，说明宿主 UI 与存储层并非不能支持数组，而是 capability 的配置字段协议没有补齐。

### 3.2 证据

- 字段类型：`internal/plugin/protocol/manifest.go:334-351`

  ```go
  type ConfigurationField struct {
      Key string `json:"key"`
      Type string `json:"type,omitempty"`
      DisplayName string `json:"display_name"`
      HelpText string `json:"help_text,omitempty"`
      Required bool `json:"required,omitempty"`
      Secret bool `json:"secret"`
  }

  const (
      ConfigurationFieldText = "text"
      ConfigurationFieldTextarea = "textarea"
      ConfigurationFieldNumber = "number"
      ConfigurationFieldBool = "bool"
  )
  ```

- 允许的类型列表：`internal/plugin/manifest.go:101-109` 的 `knownConfigurationFieldTypes` 仅包含 `""`、text、textarea、number、bool；lint 在 `internal/plugin/lint.go:671` 用该列表拒绝未知类型。
- 前端类型：`app/src/api/plugin.ts:132` 的 `ConfigurationFieldType = 'text' | 'textarea' | 'number' | 'bool'`；`app/src/api/plugin.ts:140-149` 的 `ConfigurationField` 没有 list。
- 前端渲染：`app/src/components/PluginConfigForm/PluginConfigForm.vue:47-83` 只处理 `bool`、`number`、`textarea`、`secret`、默认 text；没有 list 的增删行。
- required 语义：`internal/cert/deploy/registry.go:131-143` 用 `strings.TrimSpace(config[field.Key]) == ""` 判断必填；`internal/plugin/conformance.go:892-903` 只找第一个 required 字段的 key。对数组而言，空数组的字符串形式 `"[]"` 不会被视为空。
- 前端 dry-run 的 required 检查：`app/src/views/certificate/components/DeployTargetEditor.vue:62-67` 同样只检查 `!config.value[field.key]`，无法识别空数组。
- 本仓库的实际 workaround：`plugin.json:183-188` 的 `cdn_domain` 使用 `textarea`，`help_text` 要求用户按换行、逗号、分号、顿号或空格输入；插件在 `internal/target/domains.go:20-31` 的 `ParseDomains` 中自行解析（各 provider 复用）。这说明缺少 list 直接导致输入体验和校验逻辑外移。
- `settings_schema` 的 list 先例：
  - `internal/plugin/protocol/manifest.go:376-384` 的 `SettingsField.Type` 注释包含 `list`；`:378` 的类型联合包含 `list`。
  - `internal/plugin/manifest.go:88-90` 的 `knownSettingsTypes` 包含 `settingsTypeList`。
  - `internal/plugin/lint.go:873` 要求 list 的 default 是字符串数组；`:896` 做类型匹配。
  - `internal/plugin/manager_state.go:562-566` 把 list 值规整为字符串数组；`:607-621` 的 `isEmptyList` 识别空数组。
  - 前端 `app/src/views/system/plugins/SchemaForm.vue:64-87` 处理 list 的 required 非空校验，`:146-174` 渲染列表；增删行辅助逻辑在 `:33-62`。
  - 文档 `docs/plugin/manifest.md:255-262` 明确 `list` 字段是“数组字符串、可编辑列表”。

### 3.3 影响

- 插件无法用 schema 表达“这是一个数组”，宿主无法统一渲染增删行、无法按数组语义判断 required、无法在 lint/conformance 中检查类型；`ConfigurationField` 本身也没有 `Default`，所以“字段默认值”目前根本无法表达。
- 用户只能看到一段 textarea 与自由文本说明；不同插件用不同的分隔符，行为不一致，错误只能等 `deploy.validate` 或保存后暴露。
- 由于 `Secret` 只是布尔标记，`secret + list` 的组合（例如多组 token）也无法表达；当前只能整段 textarea 处理。
- 这是协议层缺口，不是某个插件特例；`#2214` 的主题与代码现状一致。

### 3.4 建议方案

1. **协议与 schema 增加 `list`**：
   - 协议源：修改 plugin-spec 的 `.proto`（`proto/nginxui/plugin/v1/manifest.proto` 中 `ConfigurationField.type` 的取值说明）并重新生成 `internal/plugin/protocol/pb/manifest.pb.go`；pb 文件是 spec 仓库的逐字拷贝，不能手改（`internal/plugin/protocol/pb/README.md:1-16`、`pb/regen.sh`）。
   - Go 常量：新增 `protocol.ConfigurationFieldList = "list"`，并把 `knownConfigurationFieldTypes` 加入该值；Go 侧没有名为 `ConfigurationFieldType` 的类型，只有这组常量。同步 `internal/plugin/protocol/pb/manifest.pb.go:2234-2246` 的 `ConfigurationField` 注释；pb 注释只能先改 plugin-spec 的 `.proto` 再运行 `pb/regen.sh` 生成，不能手改 pb。
   - `internal/plugin/protocol/alignment_test.go:106-110,134-172,174-214` 检查 JSON tag 与 proto 字段一致；新增类型/字段后必须让该测试通过。
   - `internal/cert/deploy/registry.go:19-29` 的 `KindField` 注释与类型文档增加 list。
   - 前端 `ConfigurationFieldType` 增加 `'list'`（`app/src/api/plugin.ts:132`）；`DeployTargetKind.fields`（`app/src/api/cert_deploy.ts:17-22`）沿用该类型。
   - plugin-spec 的 JSON Schema 增加 `"list"`；文档 `docs/plugin/manifest.md` 与 capability 文档增加 list 的语义。
2. **保持 `config map[string]string` 不变**：list 的值以 JSON 数组字符串传输，例如 `["a.example.com","b.example.com"]`。这样不破坏现有协议、数据库 `json[aes]` 序列化器和所有已发布插件；SDK 可以提供 `Strings(key)` 之类的访问器，把反序列化细节收进 SDK。`ConfigurationSchema` 被 notify、probe、storage、deploy、blocklist、discovery 共用（`internal/plugin/protocol/manifest.go:215-309,329-331`），因此字段类型扩展会同时覆盖这些能力。取舍：直接改成 `map[string]any` 更自然，但会破坏协议与既有插件，除非提升 `api_version`，不建议在本项中做。
3. **required 语义按类型解析**：宿主在 `ValidateConfig` 中对 list 字段解析 JSON；`""`、`"[]"`、`[""]`、全空白都应视为未填写。前端 dry-run 同样解析后再判断。conformance 的“空配置应被拒绝”测试需要覆盖 list required。
4. **前端渲染**：在 `PluginConfigForm.vue` 增加 list 分支，复用 `SchemaForm.vue` 的增删行实现；`update()` 仍把数组序列化为字符串写入 `config`，保持 `v-model` 类型不变。secret + list 的组合可先不支持，或在 UI 中逐行使用密码框。
5. **同步修改点**：
   - 安装校验：`internal/plugin/manifest.go:720-721` 用 `knownConfigurationFieldTypes` 拒绝未知 type；不加 list 会让新宿主也拒绝安装（旧宿主行为见 3.5）。
   - lint：`internal/plugin/lint.go:671-672` 的 type 校验。`ConfigurationField` 没有 `Default` 字段（`internal/plugin/protocol/manifest.go:334-351`），因此 settings 的 default 类型校验（`lint.go:873,896`）不适用于 capability 字段；若要支持默认值，需要先给 `ConfigurationField` 增加 `Default`。
   - conformance：`internal/plugin/conformance.go:890-903` 的 required 探测。
   - manifest JSON Schema（`plugin-spec` 仓库）与文档；proto/pb 与 `alignment_test.go` 见第 1 点。
   - 前端 `PluginConfigForm` 与类型（`app/src/api/plugin.ts:132,140-149`）。
   - 插件 SDK（Go/Rust）的类型与访问器。
   - 插件 `min_nginx_ui_version` 提升到首个支持 list 的宿主版本；宿主在 `internal/plugin/manager_state.go:454-467` 用 `checkHostVersion` 强制该字段，错误 `ErrHostVersionTooOld` 带 required/current 参数。
6. **DNS-01 不适用**：`DNS01ProviderForm` / `DNS01ProviderField`（`internal/plugin/protocol/manifest.go:158-191`）是独立结构，不复用 `ConfigurationSchema`，也没有 `type` 字段（只有固定文本输入、`Default`、`Secret` 等）；给 `ConfigurationField` 加 list 不会改变 DNS-01 表单，也不应把 DNS-01 列入本项改动点。
7. **测试**：宿主单测覆盖 list 序列化、required 空数组、UI 增删行；conformance 覆盖 list required；插件侧用新 SDK 解析。

### 3.5 优先级与 PR 拆分

- **优先级：P2**。它是明确的可用性/协议缺口，但不涉及凭据泄露，可排在 P0/P1 之后。
- **PR 拆分**：
  1. 宿主 protocol + lint + conformance + 文档；按下面的发布风险，与前端同版本发布或加 feature gate，不单独先合 protocol。
  2. 前端 `PluginConfigForm` 渲染与 required。
  3. 插件 SDK 与 manifest JSON Schema。
  4. 插件侧迁移示例与 `min_nginx_ui_version` 提升。
- **旧宿主行为**：旧宿主对未知 `type` 不是静默忽略；`ValidateManifest` 在安装/打包校验时返回 `ErrManifestInvalid`，错误文本包含 `has unknown type "list"`（`internal/plugin/manifest.go:720-721`；调用点 `internal/plugin/package.go:90`、`internal/plugin/packages.go:371`）。因此 `min_nginx_ui_version` 的作用是提前给出清晰的“宿主版本过低”错误（`internal/plugin/manager_state.go:454-467`），不是阻止静默降级。旧宿主 `json.Unmarshal` 会忽略新增 JSON 字段，但这只影响 i18n 这类纯新增可选字段，不影响 list（list 会因 type 未知而安装失败）。
- **发布风险**：如果 PR1（protocol/lint/conformance）先合而前端未更新，`/kinds` 会返回 `type:"list"`，旧 `PluginConfigForm` 的 `v-else` 会把它当单行 text input（`app/src/components/PluginConfigForm/PluginConfigForm.vue:47-83`），不会崩溃但体验退化。建议 protocol 与前端同版本发布，或用 capability/版本 gate 在 `/kinds` 中暂不下发 list，避免中间版本窗口。

---

## 4. P2：全语言 i18n 缺口

### 4.1 现状

manifest 的 `i18n` 只覆盖顶层 `name`、`description`、`permission_reasons` 和 `screenshot_captions`。deploy target 的 kind 名称、配置字段的 `display_name` / `help_text` 没有 i18n 结构；前端直接渲染这些字符串，没有走 gettext。deploy RPC 参数没有 locale；宿主不把用户 locale 注入插件：`host.i18n.locale` 与 `HostInfo.Locale` 恒为 `en`，宿主只追加固定的插件变量；插件进程继承父环境，但宿主不会注入用户 locale（`internal/plugin/supervisor.go:62-74,785-825`）。浏览器侧的 `registry.host.locale` 是当前用户语言的唯一现成来源，但 deploy RPC 没有用户身份，服务端无法据此本地化。

需要区分：`model.CertDeployTarget.Name` 是用户给目标起的名称，属于用户数据，不应由插件 i18n 翻译；缺少 i18n 的是 manifest 中 `deploy.targets[].name`（kind 的显示名）以及字段的 `display_name` / `help_text`。

这不是“翻译文件不够”的问题，而是协议/schema 没有承载字段级翻译，RPC 没有承载调用级 locale。当前插件因此无法做到全语言。

范围说明：本节的协议改动以 deploy 为切入点。`ConfigurationSchema` 被 notify、probe、storage、deploy、blocklist、discovery 共用（`internal/plugin/protocol/manifest.go:215-309,329-331`），因此给 `ConfigurationField` 增加 i18n 会同时让这些能力的字段标签可翻译；但这些能力的 kind/channel/provider/backend 名称位于各自结构（`NotifyChannel:220-226`、`ProbeKind:233-239`、`StorageBackend:246-252`、`BlocklistSource:275-285`、`DiscoveryProvider:298-304`），若只改 `DeployTarget`，其他 kind 名称仍无 i18n。本文只承诺 deploy；若要把“全语言”覆盖到所有能力，需同时给这些结构加名称 i18n。DNS-01 是另一条路径：`DNS01ProviderField.Label/Help` 是英文 msgid，由宿主 gettext 翻译（`manifest.go:175-185`），不需要新 i18n map。

### 4.2 证据

- manifest i18n 范围：`internal/plugin/protocol/manifest.go:15-19` 的 `I18n` 字段；`:49-58` 的 `ManifestI18n` 只有 `Name`、`Description`、`PermissionReasons`、`ScreenshotCaptions`。文档 `docs/plugin/manifest.md:30,77-99` 明确写的是翻译 `name`、`description`、`permission_reasons` 和截图说明。
- deploy kind 名称无 i18n：`internal/plugin/protocol/manifest.go:260-266` 的 `DeployTarget` 只有 `Code`、`Name`、`Configuration`；`ConfigurationField` 只有 `DisplayName`、`HelpText`（`:334-351`）。
- 前端直接渲染：
  - `app/src/components/PluginConfigForm/PluginConfigForm.vue:48-53` 直接把 `field.display_name` / `field.help_text` 放给 `AFormItem`。
  - `app/src/views/certificate/components/DeployTargetEditor.vue:34-39` 直接使用 `item.name` 作为 kind 选项 label。
  - `app/src/views/certificate/deployTargets.ts:32-35` 的 `deployKindLabel` 直接返回 `findDeployKind(kind)?.name`。
- deploy RPC 无 locale：`internal/plugin/protocol/deploy.go:4-19` 的 `DeployValidateParams` 只有 `kind`、`config`；`DeployPushParams` 只有 `kind`、`config`、`certificate`、`dry_run`。宿主调用处 `internal/plugin/capability/deploy.go:102-133`（validate）与 `:136-177`（push）没有 locale 参数。
- protobuf 镜像：deploy 的线协议在 `internal/plugin/protocol/pb/deploy.pb.go` 有对应消息：`DeployValidateRequest`（`:25-31`）只有 kind/config；`DeployPushRequest`（`:117-130`）才有 kind/config/certificate/dry_run；manifest 的 `DeployTarget` 与 `ConfigurationField` 镜像在 `internal/plugin/protocol/pb/manifest.pb.go:1827-1836` 与 `:2234-2246`。`internal/plugin/protocol/alignment_test.go:106-110,134-172,174-214` 强制手写类型的 JSON tag 与 proto 字段一致；改协议必须同时改 plugin-spec 的 `.proto` 并重新生成 pb（`internal/plugin/protocol/pb/README.md:1-16`、`pb/regen.sh`），不能只改 Go 手写结构。
- `host.i18n.locale` 恒 `en`：`internal/plugin/backend.go:25-28` 的 `defaultLocale = "en"`，`:162-164` 的 `Locale()` 直接返回它；`internal/plugin/hostapi.go:166-167` 的 `host.i18n.locale` 返回 `backend.Locale()`。`HostInfo.Locale` 在 `internal/plugin/supervisor.go:553-558` 由 `s.cfg.Locale` 填充，而该值来自 `internal/plugin/manager_state.go:184-192` 的 `backend.Locale()`，同样恒 `en`。
- 宿主不注入用户 locale：`internal/plugin/supervisor.go:62-74` 列出的环境变量只有 `NGINX_UI_PLUGIN_ID`、`NGINX_UI_PLUGIN_API_VERSION`、`NGINX_UI_PLUGIN_DATA_DIR`、`NGINX_UI_VERSION`、`NGINX_UI_PLUGIN_HTTP_SECRET`、`NGINX_UI_DEMO`；`env()` 在 `:785-825` 只追加这些固定变量；其余父环境原样继承，但不会注入用户 locale。
- 浏览器侧语言：`app/src/plugin/registry.ts:47-60` 的 `PluginHostState` 用 `gettext.current` 作为 `locale`；这是当前用户界面语言的可靠来源。`app/src/main.ts:85` 用 `settings.language` 初始化 `gettext.current`。
- 服务端多用户：`model/user.go:44` 的 `User.Language` 是每用户字段，`api/user/current_user.go:94-116` 允许每个用户单独更新语言。因此 node 级 locale 无法代表所有用户；`defaultLocale = "en"` 的注释也明确说明“Nginx UI 按用户保存界面语言，不按节点”。
- 自动任务无用户：`internal/cert/deploy/runner.go:73-99` 由 `cert.issued` / `cert.renewed` 事件触发，`:173-231` 在后台重试并调用 `Push(ctx, target.Kind, target.Config, ...)`；这条链路没有用户身份。`model/cert.go:51-81` 也没有证书归属用户字段，因此“证书所属用户语言”目前不可得（推断：若未来引入 owner，可作为回退来源）。
- API 调用链没有把当前用户语言传下去：`api/cert_deploy/cert_deploy.go:189-226` 的 `testTarget`、`deployTarget`、`deployCertificate` 只传 `c.Request.Context()`，没有读取 `api.CurrentUser(c).Language` 或把 locale 放进 `deploy` 参数。
- 15 种语言的实际代码：`app/i18n.json` 与 `app/src/language/LINGUAS` 列出 `en`、`zh_CN`、`zh_TW`、`fr_FR`、`es`、`de_DE`、`ru_RU`、`vi_VN`、`ko_KR`、`tr_TR`、`ar`、`uk_UA`、`ja_JP`、`pt_PT`、`it_IT`。常见的简称 `fr/es/de/ru/vi/ko/tr/uk/ja/pt/it` 在代码中实际对应带地区后缀的代码。
- 本仓库的 manifest 已翻译顶层字段（`plugin.json:10-123`），但 `deploy.targets[].name` 与字段 `display_name/help_text` 仍是英文（`plugin.json:159-491`），正好印证 schema 缺口。

### 4.3 影响

- 在 15 种界面语言下，deploy target 的选择项、字段标签、帮助文本和插件返回的错误/结果消息都只能是英文；用户看到的是“界面已本地化、插件表单仍是英文”的割裂体验。
- 由于 `deploy.validate` 的错误消息是插件生成的，宿主只做透传；没有 locale，插件无法按用户语言返回“哪个字段为什么不合格”。
- `CertDeployment.Message` 会被记录并在证书页面展示；没有 locale 时只能存英文，或者由插件自行猜测语言（不可靠）。
- 多用户环境下不能通过新增一个 node 级 locale 来修；那会让所有用户看到同一种语言，仍然不是“全语言”。

### 4.4 建议方案

1. **schema 增加可选 i18n map**：
   - `DeployTarget` 增加 `i18n`，至少翻译 `name`。
   - `ConfigurationField` 增加 `i18n`，翻译 `display_name`、`help_text`。
   - 形状建议按 locale 分组，和现有 `ManifestI18n` 风格一致，例如：

   ```json
   {
     "code": "example-cdn",
     "name": "Example CDN",
     "i18n": {
       "zh_CN": { "name": "示例 CDN" }
     },
     "configuration": {
       "fields": [
         {
           "key": "access_key_id",
           "display_name": "AccessKey ID",
           "help_text": "AccessKey ID of a RAM sub-account.",
           "i18n": {
             "zh_CN": {
               "display_name": "AccessKey ID",
               "help_text": "建议使用仅授予 CDN 证书权限的 RAM 子账号。"
             }
           }
         }
       ]
     }
   }
   ```

   语义：缺省回退到顶层英文；`i18n` 可选，不改变旧 manifest。若担心结构膨胀，也可以复用现有 `ManifestI18n` 的“locale -> 字段”风格，但 deploy 字段需要能表达 `display_name/help_text`，不能只复用 `name/description`。
2. **`GET /api/cert_deploy_targets/kinds` 返回 i18n**：`deploy.TargetKind` / `KindField` 增加 i18n 字段，前端用 `localizedText`（`app/src/api/plugin.ts:454-465`）按 `gettext.current` 选择。`DeployTargetKind` 类型在 `app/src/api/cert_deploy.ts:17-22` 增加可选 i18n 字段；`ConfigurationField` 类型在 `app/src/api/plugin.ts:140-149` 增加 i18n。`localizedText` 的选择顺序是 exact → base → en → fallback → any（`plugin.ts:454-465`），后端回退应使用同一规则。这样翻译在浏览器侧完成，符合“语言是每用户”的模型，不需要服务端猜语言。
3. **RPC 增加可选 locale**：`DeployValidateParams` 与 `DeployPushParams` 增加 `Locale string`（可选）。宿主在 API 入口从 `api.CurrentUser(c).Language` 读取并校验为支持的语言；自动任务回退 `en`（因为当前没有证书归属用户，见 `model/cert.go:51-81`）。后台任务若未来有 cert owner，可用 owner 的语言作为第二优先级。协议链路同步修改：
   - proto：在 plugin-spec 的 `.proto` 中给 `DeployValidateRequest`/`DeployPushRequest` 增加 `locale`，给 `DeployTarget`/`ConfigurationField` 增加 i18n map；重新生成 pb（`internal/plugin/protocol/pb/deploy.pb.go:25-31,117-130`、`pb/manifest.pb.go:1827-1836,2234-2246`）。pb 文件是逐字拷贝，不能手改（`pb/README.md:1-16`、`pb/regen.sh`）。
   - 手写类型与测试：`internal/plugin/protocol/deploy.go:4-19` 同步 `Locale`；`internal/plugin/protocol/alignment_test.go:106-110,134-172,174-214` 会检查 JSON tag/形状，漏改即失败。
   - locale 校验：宿主只接受 `translation.IsLanguage` 认可的码（`internal/translation/translation.go:64-72`），空值/未知值回退 `en`。manifest 的 i18n key 复用现有语言码规则（`internal/plugin/manifest.go` 的 `validateI18n`、`internal/plugin/lint.go:173-185` 的 `lintI18n`），或抽出通用 helper；这两个函数只接受 `ManifestI18n`，不能直接套到字段级 i18n 上。非法语言码报错，当前宿主不支持的语言报 warning 并显示英文。
   - plugin-spec 的 JSON Schema 增加 i18n/locale 定义；文档同步。
4. **SDK 注入 context**：`deploy.validate` / `deploy.push` 的 SDK 把 locale 放进 `context.Context`，新增类似 `LocaleFromContext(ctx)` 的访问器，默认回退 `en` 或 `host.i18n.locale`。这样插件不需要改每个 handler 签名。
5. **消息本地化**：插件按传入 locale 生成本地化的 `message` 和 `-32003` 错误文本；`CertDeployment.Message` 记录该次调用的本地化结果。取舍：同一个目标在自动任务（en）和用户手动推送（用户语言）下记录的消息语言可能不同；如果希望记录稳定，可改为记录英文并同时返回错误 key/字段，由前端本地化。后者需要协议增加错误码/翻译 key，工作量更大，建议作为长期方案。
6. **前端 gettext 约定（替代方案）**：如果不想扩展 schema，可以要求插件把 `display_name` / `help_text` 写成 gettext 源字符串，宿主对插件提供的文本调用 `$gettext`。`settings_schema` 已这样做（`app/src/views/system/plugins/settingsForm.ts:29-33` 的 `translatePluginText`）。但 deploy 表单当前没有调用，且 gettext 翻译依赖插件 bundle 的 `registerTranslations`，纯服务端插件没有 bundle 时无法生效。取舍：改动小，但覆盖不全，不能替代字段级 i18n。
7. **iframe 页语言**：如果保留 iframe 页，可在 `postMessage` 协议中增加 `nginx-ui:locale`，或在页面 URL 上带 locale；否则页面只能靠浏览器 `navigator.language`，与用户在 Nginx UI 中选的语言可能不一致（推断）。
8. **测试验收**：`localizedText` 覆盖 exact → base → en → fallback → any 的选择顺序；未知/当前宿主不支持的 locale 回退英文；`/kinds` 返回 i18n 后前端能渲染 kind 名称与字段标签；pb alignment 覆盖新增 i18n/locale 字段；manifest 语言码 lint 对非法码报错、对宿主不支持语言给 warning。

### 4.5 优先级与 PR 拆分

- **优先级：P2**。功能完整性和用户体验问题，不涉及凭据泄露；但它是“插件无法全语言”的根本原因，应在 list 之后尽快做。
- **PR 拆分**：
  1. 宿主 protocol + `TargetKind/KindField` i18n + `/kinds` 返回 + 前端 `localizedText`；同步 plugin-spec `.proto`、重新生成 pb、更新 `alignment_test.go` 与 JSON Schema。两层结构要对应：manifest 的 `DeployTarget`/`ConfigurationField` 经 `internal/plugin/capability/deploy.go:63-79` 映射为运行时 `deploy.TargetKind`/`KindField`（`internal/cert/deploy/registry.go:19-29,32-39`），i18n 字段需同时加到两层。
  2. `DeployValidateParams` / `DeployPushParams` 增加 locale（含 pb deploy 消息与 alignment 表），API 入口从当前用户填充，自动任务回退 `en`。
  3. SDK `LocaleFromContext` 与消息本地化示例；插件提升 `min_nginx_ui_version`。
  4. 可选：错误码/翻译 key 方案，或 iframe locale 消息。

---

## 5. P3：错误 toast 双层 holder

### 5.1 现状

保存部署目标时，HTTP 拦截器已经把插件返回的详细错误显示出来，但 `@uozi-admin/curd` 的保存失败分支随后又弹一条通用的 “Failed to save data”。两条消息使用不同的 message holder，后一条会覆盖/遮挡前一条，用户看不到具体是哪个字段、什么原因。

标注：覆盖关系为静态代码路径推断（版本见 `bun.lock:716`），未在本机启动 v3.0.9 实例复现。复现步骤：让插件 `deploy.validate` 返回 `-32003` 并保存目标，观察是否连续出现两条 toast。

### 5.2 证据

- 宿主错误显示：`app/src/lib/http/error.ts:61-75` 的 `useMessageDedupe.error` 使用 `useGlobalApp().message`；`app/src/composables/useGlobalApp.ts:1,8-17` 优先取 App context 的 message，否则回退静态 `antMessage`。HTTP 拦截器在 `app/src/lib/http/interceptors.ts:280-282` 调用 `handleApiError`，因此插件详细错误走的是 App holder。
- curd 通用 toast：`@uozi-admin/curd@6.1.1`（`bun.lock:716`）的 `dist/index.js:4863` 在保存失败分支执行 `qe.error("Failed to save data")`；`qe` 是模块顶部从 `antdv-next` 导入的静态 `message`，不经过宿主 App context。
- 现有补丁：本仓库 `patches/nginx-ui-3.0.9-plugin-toast.patch` 把 `error.ts` 的 `useGlobalApp().message` 改为静态 `message`，让宿主错误与 curd 通用错误共用同一个 holder。补丁 README 明确说明这是“详细错误被通用消息覆盖”的过渡修复（`patches/README.md`）。已在 v3.0.9 源码上执行 `git apply --check`，补丁可干净应用。
- 触发链路：`app/src/views/certificate/DeployTargets.vue:143-148` 使用 `StdCurd` 管理部署目标；保存失败时 curd 的 catch 分支弹通用消息。插件 `deploy.validate` 返回的 `-32003` 细节由宿主 API 层透传，先由 HTTP 拦截器显示。

### 5.3 影响

- 用户看不到插件返回的字段级原因（例如 AccessKey 无效、域名不在账号内），只能看到 “Failed to save data”，排障成本高。
- 现有补丁能缓解，但需要每个部署维护补丁；上游不修则会持续分叉。

### 5.4 建议方案

1. **上游 curd 支持注入 message**：让 `StdCurd` 接受 App context 的 `message` 实例，或增加 `onSaveError` / `showSaveError: false` 配置。宿主传入 `useGlobalApp().message`，两条消息自然共用 holder。
2. **或抑制 curd 的通用保存 toast**：保存失败时只让 API 层显示详细错误，curd 不再弹 “Failed to save data”；这需要 curd 暴露选项或宿主在调用处关闭。
3. **过渡方案**：继续使用现有补丁，统一为静态 holder。取舍：静态 holder 不经过 App context，可能失去主题/容器配置；但它实现最小，能立即消除覆盖。长期仍建议统一到 App holder。
4. **验收标准与测试**：保存失败时只出现一条详细错误（含插件返回的字段级原因），成功时仍出现 curd 的成功提示；多条错误能堆叠而不是替换。手工复现按 5.1 的步骤，自动化可在 HTTP 层拦截错误消息与 `StdCurd` 的 catch 分支，断言 message holder 的调用次数与内容。

### 5.5 优先级与 PR 拆分

- **优先级：P3**。不影响数据安全，但直接影响插件错误可诊断性。
- **PR 拆分**：先向上游 `@uozi-admin/curd` 提 feature PR；宿主侧在升级 curd 后移除本地补丁。若上游不接受，再考虑在宿主长期维护补丁并在 README 标注。

---

## 6. P3：`network_hosts` 只展示不强制

### 6.1 现状与证据

`network_hosts` 在 manifest 中声明，宿主只把它展示给安装者，不做任何出站限制：

- 文档明确说明它是信息性的：“Nginx UI shows the list to the person installing the plugin. It is informational: nothing blocks other hosts.”（`docs/plugin/permissions.md:120-129`）。
- `docs/plugin/manifest.md:46` 同样描述为“Hosts the plugin intends to contact, shown to the person installing it.”。
- 代码侧只有 `internal/plugin/manager.go:90` 把 `NetworkHosts` 放进插件 `Info`，并在 `:733-734` 从 manifest 写入该字段供 UI 展示；`internal/plugin/protocol/manifest.go:29` 是 manifest 字段定义。没有发现其他强制逻辑。
- 插件进程与 Nginx UI 使用同一 OS 用户，宿主没有沙箱（`docs/plugin/permissions.md:8-13`），因此仅靠 manifest 无法限制网络访问。

### 6.2 影响

- 安装者可能把 `network_hosts` 误解为出站白名单，从而高估隔离效果；实际插件可以访问任意主机。
- 对本仓库这类需要访问多个云厂商 API 的插件，列表本身也只是“声明”，不是运行时约束。

### 6.3 建议方案

1. **短期**：保持信息性语义，但在 UI 安装确认页和文档中用更明确措辞（“声明，不强制”），避免安全承诺误导。验收标准：安装确认页与 `docs/plugin/permissions.md:120-129`、`docs/plugin/manifest.md:46` 都明确写“informational / nothing blocks”；代码中不存在运行时按 `network_hosts` 阻断出站的路径；文案测试用 UI 快照或字符串断言，不把发现“没有强制”当作测试失败。
2. **中期（可选）**：如果要提供出站限制，可在支持的平台使用网络命名空间/防火墙/宿主代理白名单；插件 HTTP 请求统一走宿主代理并按 `network_hosts` 校验。取舍：跨平台实现复杂，且插件可能使用 SDK 之外的网络库；这属于独立的安全设计，不建议和 P0/P1 混在一个 PR。
3. **不建议**：仅凭 manifest 字段在应用层做域名匹配来“阻止”出站；插件进程可以直接建连，应用层拦截不可靠。

### 6.4 优先级与 PR 拆分

- **优先级：P3**。当前文档已经说明不强制；先做措辞/UI 澄清，出站限制另立设计。
- **PR 拆分**：文档与安装 UI 文案单独 PR；出站限制如要做，单独 RFC/设计 PR。

---

## 7. P2/P3：其他事项

### 7.1 部署目标无默认选中机制（P3）

**现状**：`model.CertDeployTarget` 只有 `Enabled`，没有 `default` / `primary` 字段（`model/cert_deploy.go:17-29`）。事件触发（`cert.issued` / `cert.renewed`）会把证书推送到**所有**启用且绑定该证书的目标，按 ID 排序（`internal/cert/deploy/runner.go:276-280`）。手动触发是两条不同路径：`deployTarget`（`POST /api/cert_deploy_targets/:id/deploy`）对一个目标推送其绑定的所有证书，即使目标已禁用也会执行（`runner.go:292-316`）；`deployCertificate`（`POST /api/certs/:id/deploy`）对一个证书推送到所有启用且绑定它的目标（`runner.go:320-333`）。两者都由 `api/cert_deploy/cert_deploy.go:208-226` 转发。

**影响**：如果产品希望“同一证书只推一个主目标”或“UI 默认选中某个目标”，当前模型无法表达；但这也会改变现有“全部启用目标都推送”的语义。

**建议**：仅在确有产品需求时增加 `Primary bool` 或每证书 `default_target_id`，并明确它与 `Enabled` 的关系（是“只推 primary”还是“primary 仅用于 UI 默认选中”）。取舍：前者是行为变更，后者可以只在前端保存偏好，不必改模型。**优先级 P3**。

**验收标准**：不改模型时，现有事件/按目标/按证书三条路径的推送集合与顺序保持不变；若加 `Primary`，单测覆盖三条路径的“只推 primary”语义，并明确禁用目标的手动推送是否仍允许；若只做前端偏好，测试只验证 UI 默认选中，不触碰后端行为。

### 7.2 `secret` 仅驱动前端密码框，不驱动 API 脱敏/日志（P3，与 P0 同源）

**现状**：`ConfigurationField.Secret` 只被透传到 `deploy.KindField.Secret`（`internal/plugin/capability/deploy.go:77`、`internal/cert/deploy/registry.go:27`），前端据此渲染 `AInputPassword`（`app/src/components/PluginConfigForm/PluginConfigForm.vue:72-77`）。后端没有用该标记做响应脱敏，也没有用它过滤插件日志。文档对 `secret` 的承诺分散且超出实现：`internal/plugin/protocol/manifest.go:341` 与 `docs/plugin/capabilities/notify.md:63` 写 “masked in forms and never logged”；`docs/plugin/capabilities/cert-deploy.md:100-106` 要求插件把每个 `config` 值都当 secret（插件侧保守义务，宿主规则见 1.4）；`docs/plugin/permissions.md:190-192` 甚至承诺宿主 “never sends a stored secret back to the browser” 且 “never writes secret values to its logs”。宿主目前只兑现“表单掩码”；API 明文（P0）不受该标记保护，插件 stderr（7.3）也不受约束。主机审计对现有 `cert_deploy` 路由另有按路由的脱敏（见 1.3），但同样不读取 `Secret` 标记。

**影响**：插件作者和安装者可能以为宿主会自动保护 secret；实际上 API 明文（P0）和插件 stderr 日志（7.3）都不受该标记约束。

**建议**：P0 的脱敏逻辑应以 `Secret` 为输入之一，并配合持久化清单与 fail-closed；同时把该标记接入 SDK 的日志脱敏辅助与 lint 提示。若宿主无法保证“never logged”，应修正文档措辞，区分“宿主已知字段在 API/审计中脱敏”与“插件日志由插件负责”，并让 `docs/plugin/permissions.md:190-192` 的宿主承诺与实际边界一致。**优先级 P3**（脱敏部分随 P0 做）。

**验收标准**：`Secret` 字段在 API 响应中为占位符（`secret_fields` 为 NULL 时按 P0 的 fail-closed 规则处理）；文档不再出现无法兑现的 “never logged / never sends” 绝对承诺；测试覆盖 API 脱敏，并用一个故意打印 secret 的测试插件确认宿主不会错误地声称已过滤其日志。

### 7.3 插件日志原样回显 stderr，宿主无法脱敏（P3）

**现状**：`internal/plugin/supervisor.go:728-740` 的 `readStderr` 逐行读取插件 stderr，原样放入 ring buffer（`:737`）；`api/plugin/plugin.go:272-296` 的 `GetPluginLogs` 原样返回这些行。宿主 logger 也在 `supervisor.go:738` 原样记录 `[plugin:<id>] <line>`。宿主不知道哪一行包含 secret，无法可靠脱敏。

**影响**：插件如果把 `config` 中的 AK Secret 打进日志（例如调试时打印请求参数），日志页面和宿主日志都会保留明文；这与 `secret` 字段的文档承诺不一致。

**建议**：明确“插件日志由插件负责脱敏”；SDK 提供按 `secret` 字段注册的 redaction helper；lint 对声明了 secret 但未使用 SDK 日志 helper 的插件给出警告（推断：需要 SDK 侧配合，宿主 lint 只能做启发式检查）。宿主侧不建议做通用正则脱敏，误杀和漏杀都不可靠。**优先级 P3**。

**验收标准**：SDK redaction helper 的单测证明注册值在 stderr 输出中被替换；lint 对“声明 secret 但未调用 helper”的插件给出 warning（允许启发式误报）；文档明确宿主不解析插件日志内容；宿主侧不应新增按字段值匹配的正则过滤。

### 7.4 插件离线时 validate 被视为“无意见”（P3）

**现状**：保存目标时，宿主先检查 required 字段（`internal/cert/deploy/registry.go:131-143`），然后调用插件的 `deploy.validate`。如果插件**已启用但当前不可达**（启动失败、RPC 失败等），`internal/plugin/capability/deploy.go:115-118` 的 `Acquire` 失败分支会记录 warning 并返回 `nil`，把“无法验证”当成“无意见”；只有 `-32003` 才会拒绝保存。若 kind 对应的插件被禁用，该插件不出现在 `deploySource.Kinds()` 中，owner 解析（`capability/deploy.go:86-96`）返回 `ErrDeployKindUnavailable`，`deploy.ValidateConfig` 的 `sourceFor` 会向上返回该错误，保存会被拒绝（`internal/cert/deploy/registry.go:117-126`）。

**影响**：目标可以保存成功，但后续 `deploy.push` 才失败；失败会记录到 `CertDeployment` 并按 `DefaultRetrySchedule` 重试（`internal/cert/deploy/runner.go:173-231`）。用户在保存时看不到“未验证”的状态，容易误以为配置已通过校验。

**建议（可选后续，不改变 P0 规则）**：P0/主规则保持现状：只有 `-32003` 拒绝保存；`-32601`、`-32602`、其他 RPC 错误与不可达都按无意见。若要更严格，可后续对不可达单独设计：

- 选项 A：拒绝保存并提示“插件暂不可用，无法验证”；
- 选项 B：允许保存，但在目标上记录 `validation_status = unverified` 并在 UI 明示，推送失败时给出更明确的提示。

取舍：选项 A 更严格但会阻止用户在插件暂时故障时保存；选项 B 更符合现有“稍后重试”的模型。**优先级 P3；A/B 是可选加固，不混入 P0 必做或验收**。

**验收标准（P0 现状）**：required 失败拒绝；`-32003` 拒绝；`-32601`、`-32602`、其他 RPC/启动错误、不可达均按无意见、不拒绝保存。测试用 mock caller 分别返回 `-32003`、`-32602`、`-32601`、超时/网络错误，断言保存结果与 UI 状态；若未来采纳 A/B，再单独更新验收标准。

### 7.5 iframe 同源无 sandbox、token 暴露（P1，见第 2 节）

该问题已在第 2 节展开：`app/src/views/plugin/IframePage.vue:23,41-43,60-67` 与 `docs/plugin/pages.md:5-8,47`。此处不重复。

---

## 8. 建议 PR 拆分顺序

按依赖与风险排序：

1. **P0 脱敏 + dry-run `target_id` + reveal**
   - 先做响应脱敏（`secret_fields` server-owned 列/迁移 + `secret_flags_complete` 协议/JSON Schema/SDK/lint 链路 + 不可判定时 NULL/fail-closed + 非 NULL stale key 前置检查 + 显式重建 + secret 移除 union）和保存占位符回填（含 NULL/stale 全占位符 no-change）/全量重填；测试覆盖 GET/create/modify 的 stale 脱敏、reveal/target_id 拒绝矩阵；显式重建可先用管理员命令实现，后续再暴露端点。
   - 再加 dry-run 的 `target_id` 服务端解析，保证脱敏后普通 dry-run 仍可用、前端不需要明文。
   - 再加 reveal（secure session、`MarkSensitiveResponse`/`sensitiveRoutes`、`no-store`、频率限制）与审计无明文测试。
   - 同步更新 API 文档/changelog、`permissions.md` 与 capability 文档措辞。
2. **P1 权限边界**
   - 强制 `core_api`、移除 `shared.http`。
   - iframe scoped token / 移除完整 token 传递。
   - 独立 origin/sandbox 作为后续设计，不与前两步绑死。
3. **P2 `list` 类型（#2214）**
   - 宿主 protocol（plugin-spec `.proto` + pb 重生成 + `alignment_test.go`）+ lint + conformance + 文档。
   - 前端渲染 + required；与 protocol 同版本发布或加 feature gate。
   - SDK/JSON Schema + 插件 `min_nginx_ui_version` 提升。
   - DNS-01 的 `DNS01ProviderForm/DNS01ProviderField` 不在改动范围。
4. **P2 i18n schema + locale**
   - schema i18n（deploy target + configuration field）与 `/kinds` 返回、前端 `localizedText`；同步 `.proto`/pb 与 JSON Schema。
   - RPC locale（当前用户语言；后台回退 `en`）；同步 pb deploy 消息与 alignment 表。
   - SDK `LocaleFromContext` 与消息本地化。
   - 错误码/翻译 key 作为可选后续。
5. **P3 toast**
   - 上游 curd 接受 App message 或抑制通用保存 toast。
   - 宿主升级后移除 `patches/nginx-ui-3.0.9-plugin-toast.patch`；若上游不接受，保留补丁并标注长期维护。
6. **P3 其他（可各自独立 PR）**
   - `network_hosts` 文档/UI 措辞。
   - 离线 validate 语义（拒绝或标记 unverified）。
   - 插件日志脱敏 SDK/lint。
   - 默认目标（仅在产品确认需要时）。

每个 PR 建议各自带单测与文档。旧宿主对新 manifest 字段的行为不同：`list` 会因 `knownConfigurationFieldTypes` 不认识该 type 而在安装/打包校验时报 `ErrManifestInvalid`（`internal/plugin/manifest.go:720-721`），不是静默忽略；`min_nginx_ui_version` 的作用是给出清晰的版本错误。只有 i18n 这类新增可选 JSON 字段会被旧宿主的 `json.Unmarshal` 静默丢弃（`internal/plugin/packages.go:367-369`），因此 i18n 插件更应提升 `min_nginx_ui_version`，否则翻译不生效但不报错。
