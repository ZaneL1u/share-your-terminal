# 管理后台

管理页面随 `syt-server` 的 Go 二进制嵌入，固定入口为配置中的 HTTPS origin 的 `/`。自 P10 起页面由 React、shadcn（Base UI 版本）和 Tailwind CSS v4 实现，构建产物随源码提交并内置；`/` 返回 `index.html`，脚本和样式从 `/assets/` 下带内容哈希的文件名加载（一个 JS、一个 CSS），只返回内置产物中确实存在的 `.js`、`.css` 文件，其余路径 404。原来的 `/admin.css`、`/admin.js` 已删除。运行平台仍不需要 Node、CDN、字体服务或遥测，部署方式、配置和端口都不变。目标 TUI 保持深色，管理页面只有浅色，只提供简体中文。

## 页面

登录页要求管理员密码；开启两步验证后还要 6 位动态码。登录后从侧栏进入下列页面（宽度 ≤850px 时侧栏改为“打开导航”抽屉）：

| 页面 | 作用 |
|---|---|
| 在线协助 | 当前在线数量和累计 RX/TX 汇总，每 2 秒更新；可暂停与继续、按系统或展示编号筛选。表格列出展示编号、目标自报系统、状态、目标自报通道、中继流和中继观测累计字节；底部是当前运行策略和最近一次协助方密钥变更时间 |
| 协助方密钥 | 已登记密钥列表；添加、停用、启用、删除；两个访问开关；最近 50 条变更记录。每次变更都在对话框里重新输入当前密码 |
| 启动与平台设置 | 新启动会话的默认设置（首次授权、目标语言、是否显示目标 TUI、同意提示中的中英文授权说明）和每来源登录/注册速率上限；保存、取消、核验本地配置、写入状态未知时恢复；“当前生效”与“已保存”对比和需要重启的提示 |
| 两步验证 | 生成一次性密钥并显示 base32 与 `otpauth://` 文本，确认开启或关闭 |
| 修改密码 | 成功后回到登录页，要求用新密码重新登录 |

任何请求返回 401 都回到登录页；退出登录后清空页面状态。密码框在提交后立即清空，对话框关闭后清空其中的密码，离开两步验证页面后清除密钥；密码、CSRF 令牌和 TOTP 密钥只在页面内存中，不写入 URL、`localStorage` 或 `sessionStorage`。状态消息在页面上的 `aria-live` 区域播报。各页面的视觉与布局见 [DESIGN.md](../../DESIGN.md) 的“P10 管理后台实现”；接口不变，见[管理 DTO](../protocol/admin-dto.md)。

## 本机初始化与领取

平台配置必须由部署者放在受保护目录中。部署者准备基础设施签名与网关密钥、明确直接 TLS 或可信反向代理策略，并配置本地 invitation issuer；账号密码摘要和基础设施身份属于平台配置，不属于协助会话身份。

新配置可用 `syt-server admin init --config FILE` 创建；在本机完成基础设施和 TLS 配置后，通过 `syt-server serve --config FILE --issuer ENDPOINT --bootstrap ADMIN_ENDPOINT` 启动。issuer 与管理员 bootstrap 是两个不同的本地端点。

初次账号自动准备随机密码并只保存 Argon2id 摘要。部署者从运行服务的本地受保护端点领取一次，使用 `syt-server admin claim --bootstrap ADMIN_ENDPOINT --output PRIVATE_FILE` 或 `--tty`。不得把密码放在 URL、argv、环境变量、截图或日志中。领取成功后不能再次读取；领取后的交付失败需要显式本机重置，不应重试领取。Unix socket 及父目录验证当前用户和权限；Windows named pipe 验证当前用户访问边界，跨编译不能证明 Windows 原生行为。

重置使用 `syt-server admin reset --config FILE --password-file PRIVATE_FILE` 或 `--stdin`，同时关闭 TOTP。离线重置先停止 serve。密码修改完成耐久发布后使全部旧后台登录失效，不要求运行中的目标重新同意。本机同用户的其他进程属于共享信任边界。

## 协助方密钥、开关与两步验证（P09）

“协助方密钥”页面管理能连进被控电脑的公钥：名称、公钥、启用/停用、添加时间和指纹。只接受 `ssh-ed25519` 与至少 3072 位的 `ssh-rsa`，同一公钥不能重复登记，最多 256 把。添加、启用、停用、删除以及修改两个开关（“注册需要邀请”、“向用户展示协助方名单”，默认都关闭）每次都要重新输入当前密码。停用或删除立即断开该密钥已有的网关连接，在线被控端同时断开对应的内层连接。

页面列出最近 50 条变更记录，每条只有时间、动作（添加、停用、启用、删除）和指纹，不含会话、地址或内容；首页显示最近一次变更时间。页面和 API 都不显示协助方公钥原文、会话编号或连接命令。

可选开启管理员 TOTP：页面一次性显示 base32 密钥和 `otpauth://` 文本（不生成二维码），输入当前密码和一个有效动态码后才保存；关闭同样需要密码和动态码。开启或关闭后所有后台登录失效。开启后登录需要密码和动态码；只填密码时页面提示需要动态码。修改密码不要求动态码。设备丢失时在服务器本机运行 `syt-server admin reset --config FILE (--password-file FILE | --stdin)`，它重置密码并同时关闭 TOTP。接口细节见[管理 DTO](../protocol/admin-dto.md)。

## 页面与请求边界

登录页面公开，但经过与管理 API 相同的真实 TLS 或单跳可信代理验证。固定根与资源只支持 GET；未知路径、转义路径、查询参数、错误 Host、歧义/伪造转发头都拒绝。页面设置严格 CSP、no-store、no-referrer 和 nosniff；配置和状态不进入公开 HTML。P10 没有放宽 CSP：产物不含内联脚本或样式、`data:` URL 和外部资源，运行时也不插入 `<style>` 元素。

登录使用 secure、HttpOnly、SameSite=Strict cookie；登录凭据只以摘要保留在有界内存。所有写请求同时要求真实认证、精确 Origin、application/json 与当前登录的 CSRF。只读 GET 可省略 Origin 以支持浏览器原生同源 fetch；提供的 Origin 必须唯一且精确匹配，跨站 Sec-Fetch-Site 拒绝。客户端界面不能替代服务端认证或 CSRF。

服务通过监听前一次性 typed binding 将管理处理器绑定到同一个 relay Authority。未绑定的状态请求返回 503；重复、监听后或无有效 binder 的装配使管理和 readiness 失败关闭，不伪造空列表。管理请求有独立有界生命周期，不给 SSH/WSS 流添加 HTTP 整体超时或协助会话期限。

## 状态含义与隐私

`GET /api/session-status` 只返回 `display_id`、`version`、`os`、`arch`、`state`、nullable `target_channels`、`relay_streams`、`status_stale`、十进制字符串 `rx_bytes` 和 `tx_bytes`。展示编号独立于路由身份。版本、系统、架构和通道来自已认证目标自报，不能视为硬件证明。目标状态超过 4 秒未更新或断线时，通道为未知。

计数边界为 relay 转发的内层加密 DATA 载荷，RX 为目标下载，TX 为目标上传；不含 SSH 内容、WebSocket framing、协议控制消息或整机网络。计数按保留的路由记录累计，重连保留；重启或回收后为新展示编号和新计数。数字使用字符串保持 uint64 精度。后台没有 RTT、会话时长、连接命令、SSH 复制模板、host pin、路由 ID、grant、文件路径、内容、访问日志或会话历史功能。

页面每 2 秒发起一个有界请求，不重叠轮询；导航、隐藏页面、暂停、取消和退出停止当前请求。请求超时会显示明确错误；没有新状态的缓存通道显示未知，暂停状态不伪装实时数据。筛选只处理允许的展示文本，React 以文本节点渲染，不插入 HTML。页面不使用 localStorage/sessionStorage 保存身份或会话信息。只有浏览器原生文本选择/复制，没有应用连接信息导出操作。

## 配置、错误与恢复

启动设置提供首次授权（默认询问，提示中初始选中 YES）、语言和目标 TUI，以及每来源登录/注册限额。界面分别显示当前生效与已保存的启动设置。环境或 CLI 覆盖不会写回；需要重启的运行设置给出本机安排重启的指导，未知操作不得自动重放。现有目标授权不被静默更改。

修改用 revision/CAS；冲突要求重新加载。耐久结果未知时冻结后续写入并显示 degraded，部署者先核验本地配置后恢复；不能把未确认的磁盘修改报告为成功。后台不显示配置路径、密码摘要或基础设施私钥。

## 验证方式与限制

`go test -p=1 -count=1 -race -timeout=10m ./internal/admin ./internal/platform` 验证处理器、绑定、只读策略和白名单。`go test ./tests/e2e/admin` 的通用模式运行编译后的生产服务，验证本机 claim、真实目标 WSS、动态字段、字节边界、stale、重连与真实进程重启后的空列表/新展示编号；Unix-domain fixture 的 Windows 运行明确未验证；`TestP07AdminDOMPrivacy` 在未显式选择浏览器模式时只验证关闭的 dispatcher/proof 合同，不能作为浏览器通过证据。

P10 新前端的浏览器端到端用的是可移植浏览器路径（`npm run test:browser`，默认 Playwright Chromium）。2026-11-07 在本机对真实 `syt-server` 跑过一次并通过，整轮没有 CSP 违规，记录见 P10 浏览器记录；Firefox、WebKit 和下面的 Ego 路径这次都没有运行。下面两段描述的是 P07 的 Ego 检查合同。其中窄屏表格的横向滚动、滚动提示和可聚焦区域属于旧前端；新前端在 ≤540px 下把表格改为带标签的字段块，Ego 驱动已按新页面改写，但还没有在新前端上运行过。

严格浏览器检查为 `env SYT_P07_BROWSER_ACCEPTANCE=1 go test -p=1 -count=1 -timeout=10m ./tests/e2e/admin -run '^TestP07AdminDOMPrivacy$'`。宿主需提供本次 `SA_VERIFY_OUTPUT_DIR`（宿主管理的输出父目录，可为 0755）及 `SA_VERIFY_WAVE_ID`。测试以排他创建方式在其中创建当前用户保护的 0700 子目录 `p07-admin-browser`，所有浏览器证明、句柄和截图只写入该子目录；已有同名目录或符号链接一律拒绝，不修改宿主父目录权限或全局 umask。每次调用须提供新的输出父目录，可提供稳定的 `SYT_P07_BROWSER_STATE_DIR` 保留同一个 QA TaskSpace 与受保护的合成 TLS 身份/loopback origin；其中没有用户证书、会话密钥或历史。跨轮次仍构建新进程、nonce 和证明，绝不复用旧 PASS。测试直接把本次 checked-in driver 字节通过 stdin 交给 `ego-browser nodejs`，启动本次编译生产服务、私有合成 TLS 与本地 fixture channel；结果必须匹配本次 nonce、source/asset/binary 摘要、PID、wave 和完整观察集合，不读取既有 PASS 代替执行。

浏览器测试只操作该 QA TaskSpace，桌面/移动视口各一轮截图，必要修正后只追加一轮确认。协议证明输出修正后的复验可设置 QA 专用 `SYT_P07_BROWSER_SCREENSHOTS=0`，避免第三轮截图；仍执行真实响应式/横向键盘检查，并核对已审阅截图的嵌入资产摘要未变。窄屏表格提供滚动提示和可聚焦的命名区域，实际 Tab 检查区域可达、受信任方向键产生横向移动，窄屏原生横向手势检查最后一列可达。表格区域本身聚焦时，左右方向键滚动，Home/End 到首/末列；后代控件与组合键保持原有行为。各系统完整键盘验收仍需原生验证；各输入前核对真实视口、像素比和表格中心位置。合成密码仅走受限本地 channel 和真实登录，不打印。隐藏属性、页面 JS、状态/配置响应、console、storage 和实际键盘选择/复制使用真实合成禁值验证；复制测试暂停当前表格更新、明确聚焦页面，只选择允许的展示文字，并恢复只保存在内存中的原剪贴板。拒绝时只记录异常类别与页面焦点状态，不记录剪贴板内容。最终行为及截图审阅完成后，宿主对同一个 TaskSpace 调用一次 finish。浏览器权限/证书提示交给用户，测试不安装全局 CA、忽略证书错误、切换用户 profile 或清理其他页面数据。需要用户操作时，同一 TaskSpace 和 fixture 进程保留到有界等待结束；私有 `handoff.json` 记录确切 HTTPS origin 和 space ID。用户确认后由宿主在同一输出目录写入匹配 nonce 的 `resume.json`（`user_confirmed: true`）继续；有界等待已结束时，必须在用户明确确认后才以 `SYT_P07_BROWSER_RESUME=1` 启动新的严格检查，重新取得同一 Space。超时、缺少信任/控制/剪贴板能力均失败，不 skip 或假通过。

测试 owner 在成功、失败或超时后取消并 join 自己的浏览器与服务子进程、HTTP channel 和连接，删除合成运行目录。成功才 finish QA TaskSpace；中断或用户接管不自动关闭用户现场。浏览器 DOM 自动化是当前 macOS Web 行为证据，不等于人工桌面验收、Windows console 原生验收、长会话或生产发布。跨编译、静态扫描和历史结果不补齐这些边界。
