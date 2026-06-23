# 管理会话投影

P02 提供 `internal/platform.Sessions` 和显式 `AdminSessionDTO`。真实 HTTP 认证、API 路由、页面、DOM 与复制行为由 P07 / FR-012 负责，本阶段不声称后台已实现。

JSON 字段严格为 `display_id`、`version`、`os`、`arch`、`state`、`target_channels`、`relay_streams`、`status_stale`、`rx_bytes`、`tx_bytes`。没有嵌入 RouteRecord、自由属性、原始路由查询或序列化回退。路由 ID、公钥授权、网关标识、票据、邀请、内层身份/pin、私钥、地址、命令/内容/历史及账号摘要均不进入投影。

`display_id` 是中继独立生成的随机展示标识，不能连接会话。OS/arch/version/channels 是 **authenticated target-reported** 数据，不是硬件证明。OS 仅 darwin/windows/linux，arch 仅 amd64/arm64。版本长 1..32 ASCII 字节，字符限定字母、数字、点、加号、连字符。METADATA 负载是 OS u8、arch u8 和版本原始字节，版本边界由 frame payloadLen 给定，不重复附加长度字段。

目标在收到成功 ACCEPT 后发送一次 METADATA；每个新认证连接独立发送。重复、错误角色、旧 owner、错误枚举/字符/长度被拒绝。STATUS 是 seq u64 与 channels u32，无时间戳或字符串；seq 必须非零，旧序号丢弃但仍消耗速率预算。两秒窗口最多两次上报用于容忍计时调度抖动；正常 sender 每两秒发送，首次立即发送。有效 channel 上限是配置的连接数乘每连接 channel 上限，并受 65536 wire hard cap 约束。

接收时刻来自 relay 的单调时钟。四秒未更新或断线立即 `target_channels: null`、`status_stale: true`。P02 当前拒绝执行 channel，sender 默认零；`Identity.ReportChannels` 是 P06 实际执行 channel census 的有界接口。绝不拿 `AuthenticatedConnections` 或 `relay_streams` 冒充 channel 数。

`relay_streams` 是中继当前持有的 mux transport 数量。`rx_bytes` / `tx_bytes` 以目标为参照，分别表示目标接收/发送的内层 SSH transport 字节，其中包含初始 SSH 版本协商、banner、公钥交换以及后续加密记录。命令与文件内容仍端到端加密；平台不解析、持久化或向管理面暴露内层主机身份材料。在 target WSS mux 边界，完整写成功的 DATA 与合法、活动流上处理成功的入站 DATA 各计一次；不计 frame header、control、WSS/TLS/外层网关开销、已退役流迟到 DATA 或全机流量。成功送入 mux 接收缓冲不保证应用已消费；部分网络写失败不计该不完整 frame。

计数随保留的 route record 在重连中延续，旧 generation 回调不能修改新 owner。回收断线路由或平台进程重启后，恢复 ticket 可重新创建 record，同时新建 display_id、计数从零开始。不持久化计数或历史。溢出采用饱和到 MaxUint64，表示“至少该值”，不绕回、不终止授权、不引入字节生命周期限额。

两个 byte totals 在 JSON 中使用规范十进制字符串，避免浏览器 Number 超过 2^53 丢失精度。P07 应用 BigInt 或有界十进制解析，再计算显示；不可直接 Number() 作为精确累计值。其余有界整数为 JSON number。

测试 `tests/contract.TestP02AdminDTO` 使用真实 TLS/WSS、RouteIdentity 签名与实际路由记录，递归检查字段白名单及编码/嵌入敏感值 canary。协议测试另覆盖边界、速率、旧 generation、计数饱和和保留/回收生命周期。此证据不代替 P07 HTTP/DOM 验收。

## P09 协助方密钥、开关与 TOTP（2026-11-05）

以下接口都在已登录的管理会话内，写请求同样要求精确 Origin、`application/json` 与 CSRF。JSON 为封闭字段集合，未知或缺失字段返回 400；协助方用 OpenSSH `SHA256:` 指纹在请求体中标识，从不放进 URL。任何 DTO 都不含会话编号、连接命令、被控端主机密钥或协助方公钥原文。

### `/api/helpers` 与 `/api/switches`

`GET /api/helpers` 返回完整视图，字段严格为：

| 字段 | 含义 |
|---|---|
| `revision` | 当前持久化配置 revision，每次修改须作为 `expected_revision` 提交 |
| `helpers[]` | 每项只有 `name`、`fingerprint`、`enabled`、`added_at`（RFC 3339 UTC） |
| `key_changes[]` | 最近 50 条变更，新的在前；每条只有 `time`、`action`（`add`/`disable`/`enable`/`delete`）、`fingerprint` |
| `last_key_change` | 最新一条的时间，没有记录时为 null；后台首页显示它 |
| `require_invitation`、`show_helpers` | 两个开关的当前值 |
| `degraded` | 配置耐久结果未知时为 true，写入冻结 |

| 请求 | 必填字段 |
|---|---|
| `POST /api/helpers` 添加 | `expected_revision`、`name`、`public_key`、`current_password` |
| `PATCH /api/helpers` 启用/停用 | `expected_revision`、`fingerprint`、`enabled`、`current_password` |
| `DELETE /api/helpers` 删除 | `expected_revision`、`fingerprint`、`current_password` |
| `PATCH /api/switches` | `expected_revision`、`require_invitation`、`show_helpers`、`current_password` |

与改密码相同，登录 cookie 加 CSRF 不够：先校验 `current_password`，缺失或错误返回 403，校验通过后才考虑修改内容。之后的拒绝带固定 `{"error":"..."}`：400 `invalid_name`/`invalid_key`（只接受 `ssh-ed25519` 与至少 3072 位的 `ssh-rsa`，不带选项与注释）、409 `duplicate`/`limit`（最多 256 把）/`conflict`（revision 不符）、404 `not_found`、503 不可发布。成功返回新的完整视图；没有实际变化时不写入。每次提交后立即把配置推给中继：停用或删除的指纹的网关连接当场关闭，在线被控端收到新名单后关闭对应内层连接。

### TOTP

| 请求 | 说明 |
|---|---|
| `GET /api/totp` | 只返回 `revision`、`enabled`、`degraded` |
| `POST /api/totp/setup` | 请求体 `{}`；生成 160 位密钥，只在内存保留 10 分钟、只绑定当前登录，一次性返回 `secret`（base32）和 `otpauth_uri` 文本（`otpauth://totp/...?algorithm=SHA1&digits=6&period=30`），不生成二维码，响应 `no-store`；已开启时 409 `already_enabled` |
| `POST /api/totp/enable` | `expected_revision`、`code`、`current_password`；确认待定密钥后持久化 |
| `POST /api/totp/disable` | `expected_revision`、`code`、`current_password` |

开启与关闭都需要当前密码和有效动态码，任一错误都是 403；409 `setup_expired`（待定密钥过期或不属于本次登录）、`not_enabled`、`conflict`。成功返回 204，并像改密码一样推进 auth epoch，所有后台登录（包括当前这次）失效。动态码按 RFC 6238：HMAC-SHA1、30 秒、6 位、前后各容忍一个步长；同一密钥已接受的步长及更早步长不再接受（内存记录，重启后清空）。

`POST /api/login` 的请求体为 `password` 与可选 `code`。TOTP 开启而请求没有 `code` 时，直接返回 401 `{"error":"code_required"}`，不校验密码，也不消耗限速额度；密码错误、动态码错误或重放都是同一个空 401。设备丢失时在服务器本机运行 `syt-server admin reset`，它重置密码并清除 TOTP。

### 实施默认（不是用户逐项决定）

- 校验 `current_password` 成功时退还本次占用的登录限速额度，失败才持续消耗，所以日常密钥管理不会像猜密码那样被限速。TOTP 开启/关闭在密码和动态码都通过时才退还。
- `code_required` 会让未登录的请求方知道该平台开启了 TOTP。
- 修改管理员密码（`POST /api/password`）不要求动态码。

测试 `tests/contract` 的 `admin_helpers_dto_test.go` 与 `admin_totp_test.go` 递归检查字段白名单与禁值；`internal/admin` 覆盖 RFC 6238 测试向量、时间窗、重放、限速与 `admin reset` 清除。
