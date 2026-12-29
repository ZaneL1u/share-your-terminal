# 部署与配置

最快的方式是下面的一键 Docker 部署。也可以用 [GitHub Releases](https://github.com/ZaneL1u/share-your-terminal/releases) 里的二进制或镜像自行部署，或从源码构建。

## 一键 Docker 部署（推荐）

准备一台 Linux 服务器：装好 Docker（带 Compose 插件），一个域名已解析到这台服务器，开放 80、443 端口和协助方用的 SSH 端口（默认 2222）。然后运行：

```sh
curl -fsSL https://raw.githubusercontent.com/ZaneL1u/share-your-terminal/main/deploy/docker/install.sh | sh -s -- --domain relay.example.com
```

脚本会在当前目录建 `share-your-terminal/`，下载该版本的 `compose.yaml`、`Caddyfile` 和签名过的客户端发行包，逐个核对 `SHA256SUMS`、固定的发布者公钥和每份清单签名，再启动三个容器：

- `init`：首次启动时运行 `share-your-terminal-server admin init`，写入配置并生成网关主机密钥、路由票据签名密钥和主机证书签发密钥；以后每次启动都保留已有配置（`--if-absent`）。
- `server`：平台本体，只读根文件系统、去掉全部 capability、不写容器日志；SSH 网关映射到 `SHARE_YOUR_TERMINAL_SSH_PORT`。
- `caddy`：唯一受信任的反向代理，自动申请 Let's Encrypt 证书，清除客户端发来的转发头。

启动后按脚本提示做三件事：

```sh
cd share-your-terminal
docker compose exec server share-your-terminal-server admin claim --bootstrap /tmp/syt/admin.sock --tty   # 领取管理员密码，只显示这一次
```

1. 用领到的密码登录 `https://<域名>`，在“协助方密钥”页面添加团队成员的 SSH 公钥。
2. 每位协助方执行一次 `curl -fsSL https://<域名>/ssh/known_hosts >> ~/.ssh/known_hosts`。
3. 被协助的人运行 `curl -fsSL https://<域名>/mac | sh` 或 `irm https://<域名>/win | iex`。

升级：在同一目录重新运行脚本并加 `--version X.Y.Z`（不加则取最新版本）；配置、密钥和管理员账号都在 Docker 卷里，不受影响。不想用脚本时，可以手工复制 [`deploy/docker`](https://github.com/ZaneL1u/share-your-terminal/tree/main/deploy/docker) 里的文件，按 `.env.example` 写 `.env`，把发行资产放进 `releases/`，再 `docker compose up -d`。

端口 22 通常已被服务器自己的 sshd 占用，所以默认用 2222，协助方的命令是 `ssh -J <域名>:2222 <会话编号>`。若要用 22，需要先把系统 sshd 改到别的端口或只监听内网地址。

下文是手工部署与配置的细节。

## 推荐独立的小服务器

平台是“谁能连进用户电脑”的信任根（2026-11-05 用户决定第 7 条）。请把 `share-your-terminal-server` 放在一台独立的小服务器上，不和其他服务共用，只开放 HTTPS 与 SSH 网关两个端口，并限制能登录这台服务器的人。

**平台被攻破的后果，如实说明**：攻击者可以登记自己的协助方公钥，连进之后新启动的会话，也可以连进正在运行的会话（新公钥推送到在线被控端后即被接受）；还可以为伪造的会话编号签发主机证书，冒充被控端。平台仍然拿不到协助方私钥，也解不开正常会话的内层 SSH；平台运营者如果没有登记过的密钥，就不能连进用户电脑。一行启动脚本（`/win`、`/mac`）也由平台提供，平台被攻破时可以改发脚本。安全靠把平台本身做完善来保证，被控端不另做一套名单校验。详见[安全边界](../security/model.md)。

## 准备

先阅读[平台配置](../deployment/configuration.md)、[配置合同](../engineering/configuration.md)和[Docker 规范](../engineering/docker-release.md)。`deploy/config.example.toml` 是完整配置参考，必须替换为自己的受保护配置和基础设施身份。配置使用 schema 1，未知字段拒绝；CLI > 环境变量 > TOML > 默认值，覆盖只在内存中生效。

基础设施身份（网关主机密钥、路由票据签名密钥、主机证书签发密钥、TLS）、管理员密码摘要与被控端会话密钥彼此分离。`share-your-terminal-server admin init` 创建新配置时一并生成网关主机密钥、路由票据签名密钥和主机证书签发密钥（三把互不相同，不打印），并可用 `--public-url`、`--ssh-advertise-host`、`--ssh-advertise-port`、`--tls-mode`、`--trusted-proxy`、`--release-directory` 等参数直接写入部署值，`--if-absent` 在配置已存在时什么也不改；P09 之前创建的配置在 `serve` 启动时自动补上这把密钥，走正常的原子配置写入，不打印、不记录。管理员初始化/认领使用本机 `share-your-terminal-server admin init`、`admin claim` 帮助所述的受保护入口，密码不放 URL、argv 或普通环境变量。

## 网络

- **HTTPS**：被控端注册（WSS）、管理后台、`GET /ssh/known_hosts`、`GET /win`、`GET /mac` 与 `/releases/*`。
- **SSH 网关**（`server.ssh_listen`，对外公布为 `ssh_advertise_host:ssh_advertise_port`）：协助方必须能直接访问。只放行 HTTPS 的网络不再支持，P09 删除了经 HTTPS/WSS 接入协助方的方式。公布端口为 22 时被控端显示的命令里省略端口。
- `public_url` 必须是主机名，一行启动脚本不接受 IPv6 字面量地址。

## 首次设置

1. 启动 `serve`，领取管理员密码并登录浅色后台。
2. 在“协助方密钥”页面输入当前密码，添加团队成员的公钥（`ssh-ed25519`，或至少 3072 位的 `ssh-rsa`，同一公钥不能重复登记）。停用或删除立即断开该密钥已有的网关连接与内层连接。页面保留最近 50 条变更记录（只有时间、动作、指纹），首页显示最近一次变更时间。
3. 把 `share-your-terminal-server helper known-hosts` 的两行（或 `https://<域名>/ssh/known_hosts`）交给协助方。
4. 把发行目录放到 `launch.release_directory`：`publisher.pem`、每个目标的 `<os>-<arch>.manifest` 与 `<os>-<arch>.manifest.sig`，以及 manifest 中列出的资产。`serve` 启动时校验全部签名与摘要，任何一项失败就不提供 `/win`、`/mac`（返回 503）。
5. 可选：开启管理员 TOTP；按需打开“注册需要邀请”（`registration.require_invitation`，默认关闭）或“向用户展示协助方名单”（`target.show_helpers`，默认关闭）。两个开关和每次密钥变更都要求重新输入当前密码。见[管理后台](../deployment/admin.md)。

旧配置里的 `launch.registration = "invite"` 现在被忽略，读取时丢弃、写回时省略；是否需要邀请只看 `registration.require_invitation`。

## Docker

上面的一键部署使用发布在 `ghcr.io/zanel1u/share-your-terminal:<版本>` 的官方镜像（与 GitHub Release 中的 `share-your-terminal-server-linux-<arch>.oci.tar` 是同一份构建）。下面的 `deploy/compose.yaml` 是另一条路：用仓库 Dockerfile 本地构建并记录不可变 image ID；它要求显式 `SHARE_YOUR_TERMINAL_IMAGE`，不自动拉取未验证的 latest。

```sh
docker build -t share-your-terminal-local:development .
SHARE_YOUR_TERMINAL_IMAGE=share-your-terminal-local:development docker compose -f deploy/compose.yaml config
```

运行前按部署合同准备 state volume、配置权限和 TLS。Compose 使用 uid/gid 65532、只读根文件系统、关闭容器日志驱动、丢弃能力和受限 tmpfs；不要把生产秘密构建进镜像。示例 Compose 只把 8080 与 2222 绑定到 127.0.0.1，供本机验证；对外服务时需要由部署者自行决定如何公开 HTTPS 与 SSH 网关端口。直接 TLS 与 trusted reverse proxy 是不同模式，后者只信任明确列出的紧邻代理，不能任意接受转发头。详见 [Docker 本地部署](../deployment/docker.md)。

## 升级与签名

升级先验证新的签名 manifest、归档和二进制摘要，保留正在运行版本的缓存锁。回滚同样验证旧资产及来源，不能复用改变后候选的验收证据。系统代码签名与公证是可选项；不做时 SmartScreen、Gatekeeper 或杀毒软件可能告警。生产 publisher 密钥与公网域名需要部署者自行配置。
