# Docker、构建与发布规范

## 平台容器

- 多阶段构建：固定 Go patch 版本的 builder、精简 runtime；锁定最终采用镜像 digest 并记录来源。
- runtime 不含 Go、Node、shell 包管理器或构建缓存。静态构建优先，使用 scratch/distroless 前验证 CA、DNS、用户与所需系统能力。
- 以非 root UID/GID 运行，监听 8080/2222 等高端口；由 Docker/反代映射公网 443。
- 默认 `read_only: true`、`cap_drop: [ALL]`、`no-new-privileges:true`，不给 privileged、host network、宿主 SSH 目录、Docker socket。
- 独立可写配置目录 `/var/lib/syt`，整个目录挂载以支持原子替换；临时数据用有大小上限的 tmpfs。
- 镜像内预置配置目录 UID/GID，让新 named volume 继承正确权限；bind mount 按部署者实际 UID/GID 准备，文档说明权限问题，不启动时递归 chown 任意挂载。
- 设置 CPU/memory/PID/连接上限和优雅停止宽限；宽限是服务关闭行为，不是会话 TTL。
- `HEALTHCHECK` 使用 Go 二进制自带 health 子命令；区分 liveness/readiness，不为探测加入 curl。
- HTTP health 仅给最小无敏感状态；后台和管理 socket 按授权边界保护。
- 不将随机初始密码写 stdout/Docker logs。示例禁用应用 logging driver 和反代访问/内容日志；宿主外部审计不承诺由本应用消除。
- Compose secrets 用文件挂载，不用 ENV；TLS 证书也可由外部反代管理，但明确信任的代理 CIDR 与 forwarded header 策略。

## 镜像与发行

- `.dockerignore` 默认全部排除，只放行 Go 构建输入：`go.mod`、`go.sum`、`cmd/`、`internal/` 和 `scripts/bootstrap/`（`internal/release` 以 `go:embed` 嵌入一行式引导模板）；其中的 `*_test.go`、`testdata/`、密钥、证书、日志和 `config.toml` 仍被排除。Git、开发工具状态、真实配置、凭据、截图、规范草案、其他脚本和构建产物都不进入构建上下文。Dockerfile 的 build 阶段在 `go build` 之前复制这些目录。
- builder 用依赖缓存 mount，不把 cache 搬进最终镜像；`go.sum` 校验，模块代理/工具版本可追溯。
- 发布镜像标签不可变，OCI labels 包括 version/revision/source；不以 mutable latest 作为可复现安装依据。
- 平台目标 linux/amd64、linux/arm64；客户端目标 darwin/amd64、darwin/arm64、windows/amd64、windows/arm64、linux/amd64、linux/arm64。
- 原生支持须逐目标建立证据；未知 Windows ARM64/企业策略环境不能被交叉编译成功代替。
- 产品发行独立于内部里程碑编号；公开镜像、站点与正式发行分别单独决定。

## 二进制体积与供应链

- 初始工程预算（待首个完整构建校准）：客户端未压缩不超过 20 MiB、下载包不超过 8 MiB；平台镜像压缩不超过 40 MiB。这是设计目标，不是已测量结果。
- 每个目标记录字节数、依赖、工具链、构建参数和与前版差异；超预算必须分析具体依赖，不能静默改门槛。
- 可评估 `CGO_ENABLED=0`、`-trimpath`、`-ldflags='-s -w'`，不以破坏平台能力/调试可诊断性换体积。
- 默认不 UPX 压缩可执行文件；传输用常规归档压缩，避免增大 AV/签名/兼容问题。
- 签名发行清单绑定版本、平台、架构、摘要和大小；缓存复用重新验证实际内容与可信发行身份。
- 生成 SBOM、漏洞扫描和构建来源证明；GitHub Actions 固定 commit SHA，权限 read-only，发布权限只在受控发布 job 放开。
- 开发工具可以依赖 npm/Python，但这些不能出现在产品容器或客户启动依赖里。

依据：[Docker build best practices](https://docs.docker.com/build/building/best-practices/)、[Compose secrets](https://docs.docker.com/compose/how-tos/use-secrets/)。


## 候选资产与信任门禁

P05先实现synthetic publisher签名夹具与OS原生执行前验证；P08先生成不可变候选，后原生验收同一manifest/script/asset/binary SHA256。签名覆盖manifest原始bytes，archive和解包binary各自验hash/size。正式publisher私钥不进入仓库/relay/CI日志，test identity不允许production build。正式密钥缺失只可标记private test candidate。

维护MIT许可、第三方license清单、SBOM/provenance、漏洞结果与实际构建体积。VitePress Node/npm仅研发构建文档使用，锁定package-lock，不进Go runtime或容器；不把有Node的开发机验收当作目标需要Node。
