# 部署与配置

下面是自托管部署说明。请在自己的服务器上构建和部署；项目暂不提供官方镜像。

## 推荐独立的小服务器

平台是“谁能连进用户电脑”的信任根（2026-11-05 用户决定第 7 条）。请把 `syt-server` 放在一台独立的小服务器上，不和其他服务共用，只开放 HTTPS 与 SSH 网关两个端口，并限制能登录这台服务器的人。

**平台被攻破的后果，如实说明**：攻击者可以登记自己的协助方公钥，连进之后新启动的会话，也可以连进正在运行的会话（新公钥推送到在线被控端后即被接受）；还可以为伪造的会话编号签发主机证书，冒充被控端。平台仍然拿不到协助方私钥，也解不开正常会话的内层 SSH；平台运营者如果没有登记过的密钥，就不能连进用户电脑。一行启动脚本（`/win`、`/mac`）也由平台提供，平台被攻破时可以改发脚本。安全靠把平台本身做完善来保证，被控端不另做一套名单校验。详见[安全边界](../security/model.md)。

## 准备

先阅读[平台配置](../deployment/configuration.md)、[配置合同](../engineering/configuration.md)和[Docker 规范](../engineering/docker-release.md)。`deploy/config.example.toml` 是完整配置参考，必须替换为自己的受保护配置和基础设施身份。配置使用 schema 1，未知字段拒绝；CLI > 环境变量 > TOML > 默认值，覆盖只在内存中生效。

基础设施身份（网关主机密钥、路由票据签名密钥、主机证书签发密钥、TLS）、管理员密码摘要与被控端会话密钥彼此分离。`syt-server admin init` 创建新配置时生成主机证书签发密钥；P09 之前创建的配置在 `serve` 启动时自动补上这把密钥，走正常的原子配置写入，不打印、不记录。管理员初始化/认领使用本机 `syt-server admin init`、`admin claim` 帮助所述的受保护入口，密码不放 URL、argv 或普通环境变量。

## 网络

- **HTTPS**：被控端注册（WSS）、管理后台、`GET /ssh/known_hosts`、`GET /win`、`GET /mac` 与 `/releases/*`。
- **SSH 网关**（`server.ssh_listen`，对外公布为 `ssh_advertise_host:ssh_advertise_port`）：协助方必须能直接访问。只放行 HTTPS 的网络不再支持，P09 删除了经 HTTPS/WSS 接入协助方的方式。公布端口为 22 时被控端显示的命令里省略端口。
- `public_url` 必须是主机名，一行启动脚本不接受 IPv6 字面量地址。

## 首次设置

1. 启动 `serve`，领取管理员密码并登录浅色后台。
2. 在“协助方密钥”页面输入当前密码，添加团队成员的公钥（`ssh-ed25519`，或至少 3072 位的 `ssh-rsa`，同一公钥不能重复登记）。停用或删除立即断开该密钥已有的网关连接与内层连接。页面保留最近 50 条变更记录（只有时间、动作、指纹），首页显示最近一次变更时间。
3. 把 `syt-server helper known-hosts` 的两行（或 `https://<域名>/ssh/known_hosts`）交给协助方。
4. 把发行目录放到 `launch.release_directory`：`publisher.pem`、每个目标的 `<os>-<arch>.manifest` 与 `<os>-<arch>.manifest.sig`，以及 manifest 中列出的资产。`serve` 启动时校验全部签名与摘要，任何一项失败就不提供 `/win`、`/mac`（返回 503）。
5. 可选：开启管理员 TOTP；按需打开“注册需要邀请”（`registration.require_invitation`，默认关闭）或“向用户展示协助方名单”（`target.show_helpers`，默认关闭）。两个开关和每次密钥变更都要求重新输入当前密码。见[管理后台](../deployment/admin.md)。

旧配置里的 `launch.registration = "invite"` 现在被忽略，读取时丢弃、写回时省略；是否需要邀请只看 `registration.require_invitation`。

## Docker

Docker 使用仓库 Dockerfile 本地构建并记录不可变 image ID；Compose 要求显式 `SYT_IMAGE`，不自动拉取未验证的 latest。

```sh
docker build -t syt-local:development .
SYT_IMAGE=syt-local:development docker compose -f deploy/compose.yaml config
```

运行前按部署合同准备 state volume、配置权限和 TLS。Compose 使用 uid/gid 65532、只读根文件系统、关闭容器日志驱动、丢弃能力和受限 tmpfs；不要把生产秘密构建进镜像。示例 Compose 只把 8080 与 2222 绑定到 127.0.0.1，供本机验证；对外服务时需要由部署者自行决定如何公开 HTTPS 与 SSH 网关端口。直接 TLS 与 trusted reverse proxy 是不同模式，后者只信任明确列出的紧邻代理，不能任意接受转发头。详见 [Docker 本地部署](../deployment/docker.md)。

## 升级与签名

升级先验证新的签名 manifest、归档和二进制摘要，保留正在运行版本的缓存锁。回滚同样验证旧资产及来源，不能复用改变后候选的验收证据。系统代码签名与公证是可选项；不做时 SmartScreen、Gatekeeper 或杀毒软件可能告警。生产 publisher 密钥与公网域名需要部署者自行配置。
