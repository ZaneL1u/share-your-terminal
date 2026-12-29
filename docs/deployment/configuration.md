# 平台配置与本机启动

配置采用 schema 1 TOML，当前 Go 工具链为 1.26.12。Unix 配置目录为当前用户拥有的 0700 目录，配置为 0600；Windows 校验 owner/DACL。容器必须挂载整个可写配置目录，单个文件或只读目录不能完成同目录原子替换。CLI/env 只影响有效快照，不写回磁盘。

## P09 新增配置

| 配置 | 默认 | 说明 |
|---|---|---|
| `[[helpers]]` | 空 | 每项 `name`、`public_key`（规范 authorized_keys 文本，只接受 `ssh-ed25519` 与至少 3072 位的 `ssh-rsa`，不能重复）、`enabled`、`added_at`；最多 256 把。通常在后台“协助方密钥”页面维护 |
| `registration.require_invitation` | `false` | 关闭时被控端无需邀请即可注册，速率与并发上限照旧；打开时沿用邀请流程 |
| `launch.notice_zh` / `launch.notice_en` | 空 | 同意提示第一行之后的授权说明（各一句，≤200 字，无换行）；空时显示“本次仅授权 平台域名 进行远程协助”。后台“平台设置”可改，立即用于之后生成的一行启动脚本 |
| `target.show_helpers` | `false` | 打开后被控端显示协助方名称和指纹；关闭时只推送指纹 |
| `admin.totp_secret` | 空 | 可选 TOTP 密钥（base32），由后台开启流程写入，`admin reset` 清除 |
| `[[admin.key_changes]]` | 空 | 最近 50 条密钥变更，只有 `time`、`action`、`fingerprint`，由平台维护 |
| `infrastructure.host_ca_private_key` | `admin init` 生成 | 主机证书签发私钥（规范 base64 Ed25519），属于平台基础设施身份，不能与网关或票据签名密钥相同 |

P09 之前创建的配置没有 `host_ca_private_key`，`serve` 启动时通过正常的原子配置写入自动补上，不打印也不记录；在此之前 `/ssh/known_hosts` 返回 503。旧配置的 `launch.registration = "invite"` 仍可加载，但读取时被丢弃、写回时省略，不会映射成 `require_invitation`；是否需要邀请只由 `registration.require_invitation` 决定。

一行启动：`launch.release_directory`（相对路径相对配置文件所在目录）放 `publisher.pem`、`<os>-<arch>.manifest`、`<os>-<arch>.manifest.sig` 和 manifest 列出的资产，全部平铺在同一目录。`serve` 启动时校验 publisher 公钥、每个 manifest 签名、资产大小与 SHA-256，所有 manifest 必须是同一 publisher 与版本，任何失败都整体不提供；此时 `GET /win`、`GET /mac` 返回 503，平台其余功能照常。通过校验后文件以 `/releases/<os>-<arch>/{manifest,signature,<资产名>}` 提供。脚本只使用配置的 `public_url`，不使用请求的 Host 或转发头；`public_url` 不能是 IPv6 字面量。`launch.consent = "skip"` 时脚本带 `--yes` 并显示警告。

## 密码转换与恢复

正常 Load/Encode 拒绝 `password_plaintext`。部署者可在受保护文件的 `[admin]` 临时增加该字段，长度 12–1024 字节，禁止控制字符、encoded Argon2id hash 和未知字段。完整配置及覆盖值通过校验后才 hash 一次，唯一 writer 先写回摘要并移除明文，再发布账号。失败不生成默认账号。外部编辑须原子保存并提高 revision，明确执行刷新，不安装 watcher。

`serve` 启动使用受控转换。认证后的 `POST /api/config/check` 是明确授权的刷新，要求 exact Origin、cookie、CSRF；`GET /api/config` 只读。密码修改、刷新与恢复共用账号发布锁。hash/username 变更须推进 auth epoch，回退旧 epoch 被拒绝；撤销后台登录不影响被控授权。

提交顺序为校验、CAS、独占临时文件、全量写、file sync/close、最后 CAS、replace、耐久屏障、快照发布。replace 前失败保留原文件与运行态。replace 后同步失败返回 `CONFIG_DURABILITY_UNKNOWN`，保留旧账号、readiness 503，并冻结写入/reload。`POST /api/config/recover` 仅在精确 pending digest、原权限、无明文和同步通过后发布。外部非协作编辑器仍可能在最后 CAS 后竞争，不声称数据库隔离、断电耐久测试或零残留。

## 热更新与重启

配置 DTO 仅返回 revision、persisted/effective 的 consent/language/show_tui/notice_zh/notice_en、restart_required 字段组及 degraded。persisted 来自 DiskValues，effective 保留覆盖；没有 hash、密钥、监听地址、路由、连接模板或会话内容。

未来新进程的 consent/language/show_tui，以及登录/注册每来源速率上限支持热更新。协助方密钥与两个开关经后台提交后立即生效：密钥变化推送到中继和在线被控端，`require_invitation` 作用于之后的新注册，已注册的会话不受影响。缩小登录上限保留已消费额度，注册上限拒绝新的超限准入，不终止现存传输。其它预算、listen/public origin、TLS/代理信任、基础设施身份、发行目录/通道、传输探测和其它目标默认值明确需要重启。当前 listener 使用启动快照。没有业务 TTL、空闲到期或周期重授权。

`PATCH /api/config` 采用封闭 JSON，必须包含 expected_revision、consent、language、show_tui、notice_zh、notice_en、login_limit、registration_limit（notice 可为空字符串）。consent 为 prompt/skip，language 为 auto/zh-CN/en，速率为 1–65536。非法输入 400、CAS 冲突 409、未认证 401、同源/CSRF 403、额度 429、不可发布 503。配置更新不执行被控命令。

## TLS 与单跳代理

direct 模式独立加载 TLS 证书/私钥、路由签名与 SSH 网关基础设施密钥；它们不属于用户会话身份或 publisher 身份。管理入口要求真实 TLS、精确公示 Host/Origin，拒绝所有 forwarding identity。原生 WSS 要求真实 TLS、无 Origin，客户端验证 HTTPS 主机。为保持已有数据面合同，direct WSS 不把 HTTP Host 当额外认证身份。

reverse_proxy 只在配置的可信 immediate-peer CIDR 后提供 HTTP backend，必须至少一个 canonical CIDR。代理保留公示 Host，先删除客户端 Forwarded、X-Real-IP、X-Forwarded-*，再**覆盖**三个单值头：

- X-Forwarded-Proto 精确为 https
- X-Forwarded-Host 精确为公示 HTTPS authority，包括端口与 IPv6 方括号
- X-Forwarded-For 为实际客户端的 canonical IP，无端口、zone、IPv4-mapped IPv6 或逗号链

不信任多级链。后端拒绝未知 forwarding 头、多值/空白/逗号、错误 Origin、不受信任 peer 和不规范 IP。验证后的 source 进入真实 admin/target 准入，不伪造 r.TLS、不改写 RemoteAddr。后端端口应仅允许指定代理访问，代理关闭访问/内容日志。生产组装使用严格的 NewConfiguredService；旧 NewService/WithClock 仅保留显式 direct TLS 合同，已弃用，不能用于配置模式的部署。共享 listener 保留 ConnState/socket/pending 预算；管理请求独立有界读写，长 WSS 没有整体时限。

## 健康探测

`GET /live` 检查存活，`GET /health` 检查 readiness。成功 HTTP 200、Content-Type text/plain、精确 `ok` 加 LF；停止/degraded 为 503 与空 body。没有账号、配置、会话量、路径或日志。拒绝 query/body/Origin/forwarding identity。

`share-your-terminal-server health --config FILE [--tls-ca-file FILE]` 成功退出 0，stdout/stderr 均为空；失败非零并输出固定安全错误。预算四秒，进程五秒内退出；拒绝重定向、不完整/过长响应、错误 CA。direct 探测公示 HTTPS，验证系统或明确受保护 CA。reverse_proxy 仅探测配置 loopback backend 的 HTTP `/health`，通配监听映射同族 loopback；非 loopback 或反代模式 CA 被拒绝。独立 health 通道不使 admin/WSS 接受无 TLS 或无代理证明的请求。

## 被控本机未来启动（固定摘要的启动文件）

平台自己的 `/win`、`/mac` 更简单，但脚本完整性依赖平台。`share-your-terminal-server launch` 是更严格的可选方式：明确调用的本机可信发行工具，永远不挂载到管理 API。它读取受保护配置的未来启动设置和独立 publisher 公钥、版本、平台、资产、已审阅渲染脚本 digest，将 launcher 写入显式私有本机文件。用户在被控电脑审阅后有意执行。仅读取公开 publisher 公钥，不读取用户 SSH 私钥。当前 Unix bootstrap 通过 argv 转交，PowerShell 通过 Arguments 数组与原生 quoting；脚本先校验固定 digest，再验证签名 manifest 和 binary。

```sh
share-your-terminal-server launch --config /private/local/config.toml \
  --publisher-key /private/local/publisher.pem --publisher trusted-publisher \
  --publisher-mode production --script /private/local/bootstrap.template \
  --script-sha256 REVIEWED_RENDERED_SCRIPT_SHA256 --version 1.2.3 \
  --os darwin --arch arm64 --asset share-your-terminal-darwin-arm64.tar.gz \
  --script-url https://release.example/1.2.3/bootstrap \
  --release-url https://release.example/1.2.3 \
  --relay https://relay.example \
  --output /private/local/reviewed-launcher.sh
```

大写占位值须从独立可信资料替换，不是可直接执行的发行命令。公钥与模板放受保护本机目录。平台要求邀请时可加 `--invitation-file`，邀请内容不进 argv。prompt 不加入 --yes；skip 明确加入 --yes，并在本机文件保留警告。show_tui=false 仍为前台进程，不隐藏、不装持久服务。启动快照不可变，默认变更不改变正在运行的 ConsentGrant，网络恢复沿用当前授权。

合成签名和本机自动测试不证明正式 publisher、公网部署、Windows 普通账号桌面交互、其它架构或真实 24 小时会话已验收。原生发行矩阵及正式身份仍由 P08 绑定冻结候选验证。
