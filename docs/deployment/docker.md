# Docker 本地部署

容器分发仍是纯 Go。镜像由固定 Go 1.26.12 builder 构建静态 `share-your-terminal-server`，最终 scratch 文件系统只复制服务器、CA 和 passwd/group。CA 来源是固定 distroless 镜像。2026-10-15 通过 registry manifest inspection 核对的多架构摘要（Go builder 于 2026-12-13 随 Go 1.26.12 重新核对）见仓库根 Dockerfile，代理镜像摘要见 `deploy/compose.proxy.yaml`。摘要锁定的是本次选择；升级必须重新验证，不能自动追随 mutable tag。

OrbStack 会在容器启动时自动注入自己的 CA，本镜像以局部 `dev.orbstack.add-ca-certificates=false` label 禁止这一隐式 trust-store 修改，不改宿主或全局 daemon 设置。依据 [OrbStack 官方文档](https://docs.orbstack.dev/features/https)。测试比较创建时和结束时的 writable-layer 差异，不能笼统放行额外文件。

本步骤只建立本地容器，不发布镜像或部署生产环境。需要 Linux Docker daemon、BuildKit 和支持 `!override` 的 Compose。所有命令在仓库根运行。

```sh
docker build --build-arg VERSION=private-candidate --build-arg REVISION="$(git rev-parse HEAD)" -t share-your-terminal-server:private-candidate .
export SHARE_YOUR_TERMINAL_IMAGE=share-your-terminal-server:private-candidate
docker compose -f deploy/compose.yaml create
```

固定版本或 digest 才用于后续升级。示例 CPU 1、内存 512 MiB、PID 64、5 秒停止宽限是实现默认，不是用户逐项确认或容量承诺。连接、握手和 relay buffer 的预算另由类型化配置校验。容器以 65532:65532 运行，root filesystem 只读、capabilities 全部删除、启用 no-new-privileges。临时 socket 目录是 16 MiB、0700 的 tmpfs；没有宿主网络、特权、Docker socket 或宿主 SSH 目录。

## 配置和凭据准备

新 named volume 从镜像继承 `/var/lib/syt` 的 65532:65532、0700。整个目录可写，供配置 writer 同目录加锁和原子替换。不能只挂 `config.toml`。镜像不自动生成基础设施身份，也不会递归 chown 外部挂载。bind mount 应由部署者预先准备成 65532:65532、目录 0700、文件 0600；rootless/user namespace 下使用实际映射的宿主 UID/GID。

复制并修改 `deploy/config.example.toml` 到部署者私有目录，填入两组独立、canonical base64 Ed25519 平台基础设施私钥。它们分别用于 gateway host identity 和 routing ticket signing，不能复用管理员密码摘要或目标/主控的 session key。配置和证书私钥通过文件传入，禁止放到 ENV、argv、URL 或构建上下文中。密码初始化使用 `bootstrap_pending=true`、空 password hash，启动时生成只驻内存的初始密码。

直接 TLS 的配置例值是 `public_url="https://relay.example:8080"`、`http_listen="0.0.0.0:8080"`、`ssh_listen="0.0.0.0:2222"`、`tls.mode="direct"`，certificate/private_key 文件设为 `/var/lib/syt/cert.pem` 和 `/var/lib/syt/key.pem`。额外准备 `/var/lib/syt/ca.pem`。certificate 必须验证 public hostname。容器 health 命令使用配置的 HTTPS origin，因此该 hostname 必须在容器内解析到可达的本机服务；本地样例可在 Compose server 中显式加 `extra_hosts: ["relay.example:127.0.0.1"]`。端口须与 public URL 一致，不能静默跳过 CA 验证。

向已创建但未运行的容器复制文件时，使用只含 config.toml、cert.pem、key.pem、ca.pem 的 tar stdin，条目 UID/GID 都为 65532、mode 0600，然后 `docker cp -a - CONTAINER:/var/lib/syt/`。tar 源目录本身须私有；不要将 archive 写入日志或源码。Docker 管理员能够读取这些文件，是部署信任边界的一部分。

```sh
docker compose -f deploy/compose.yaml start
# 密码只交给当前明确打开的本地终端，不进入主进程 stdout/Docker logs。
docker compose -f deploy/compose.yaml exec server /usr/local/bin/share-your-terminal-server admin claim --bootstrap /tmp/syt/admin.sock --tty
```

领取只能成功一次。尚未领取就重启会生成新密码并替换摘要，已领取账号重启保持摘要和配置。关闭终端丢失领取结果时应停止服务后使用文档化 `admin reset --password-file FILE` 或 `--stdin` 本地恢复；重复 claim 不会再次交付。受保护输入文件和 TTY 的清理由部署者负责，密码明文不能保留在 shell history 或截图。

## 单可信代理

`compose.proxy.yaml` 是同一服务的另一个传输模式，须先把配置改为 `tls.mode="reverse_proxy"`、`trusted_proxy_cidrs=["172.29.67.3/32"]`、`public_url="https://relay.example:8443"`。backend 仍监听 8080，不向宿主发布，只有此独立 bridge 的单一代理地址受信任。若网段冲突，必须同时调整 network 和精确 CIDR。

```sh
docker compose -f deploy/compose.yaml -f deploy/compose.proxy.yaml up -d
```

把证书和私钥放在 `deploy/secrets/` 下（不提交 Git），Compose secrets 以文件挂载。Compose 本地文件 secret 的 uid/mode 可能取决于原文件，请预先确保代理 UID 101 可读取且非授权用户不可读取，不能假定 YAML 改写宿主权限。反向代理覆盖 Host 和三个 X-Forwarded 头，清除 Forwarded/X-Real-IP。产品还会拒绝未知 forwarded header、链式来源、错误 Origin、非可信 peer，不能添加第二层代理。代理禁 access/error/content 日志，应用 logging driver 为 none；宿主、外部代理和 Docker 自身审计不由应用消除。

## 健康、升级与停止

`/live` 仅表示进程存活，`/health` 表示可用，正常都是精确 `ok` 加换行；degraded readiness 返回空体 503。两个端点都不披露会话量、身份或配置。Go `health` 命令成功 stdout 为空，非零退出表示失败。直接 TLS 使用挂载 CA；proxy 模式从容器 loopback 探测 backend，不能携带 forwarded headers。

```sh
docker compose -f deploy/compose.yaml exec -T server /usr/local/bin/share-your-terminal-server health --config /var/lib/syt/config.toml --tls-ca-file /var/lib/syt/ca.pem
docker compose -f deploy/compose.yaml stop
# 显式选择新的不可变 SHARE_YOUR_TERMINAL_IMAGE，保留同一个 state volume。
docker compose -f deploy/compose.yaml up -d --no-deps server
```

代理模式省略 `--tls-ca-file`，并加上 proxy override 文件。升级/重启保留账号摘要和配置，在线会话清单仅在内存中，不恢复历史；传输断开不表示未知命令可以重放。停止宽限用于关闭监听、join 流与进程资源，不是业务 session 到期。不要使用 `down -v` 来升级，除非确实要删除账号/配置。

## 实际容器验收

```sh
go test -p=1 -count=1 -timeout=15m ./tests/integration -run '^TestP07ContainerLifecycle$'
```

测试在真实 Linux Docker daemon 构建两个本地版本，核对 named-volume UID/mode、有效隔离、一次领取、pending/claimed restart、密码和原子配置事务、只读/单文件挂载拒绝、升级、Docker health 配置读取失败/恢复、真实 WSS/SSH 连续输出中的停止、单可信代理 admin/WSS 和无日志/秘密泄露。Docker 不可用属于失败，不能 skip 成通过。资源使用每次独立随机名称及 wave label，只删除测试自己创建的容器、卷和 image tag，绝不 prune 其他任务资源。当前 wave 的源摘要、image ID、实际大小、daemon OS/arch 写到 `SA_VERIFY_OUTPUT_DIR` 的私有子目录；密码和连接材料只在内存中使用。

平台压缩镜像目标是 40 MiB。验收记录实际 binary、image inspect 和 gzip rootfs 字节数，超预算明确报告；本地 gzip export 不是 registry 压缩层大小的同义词。Docker daemon 原生 Linux 架构验收不能冒充 Windows/macOS 原生支持、另一架构原生支持或生产签名/发布验证。应用不能承诺完美零残留、完整文件系统审计或抵御恶意端点/Docker 管理员；系统缓存、swap、宿主审计和供应者 secret 文件仍需由部署者管理。
