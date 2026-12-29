# 不可变候选工具

本工具只在发行开发机运行。产品客户端与服务器仍是纯 Go。`candidate` 子命令没有发布、注册表推送、购买证书、提交 KYC 或上传到签名供应商的默认动作。生产签名、默认防护、各架构原生、真实长跑及公开批准分别验收，私有候选不代表 public-ready。

## 干净来源与构建顺序

协调者先接纳 T003，再对接纳后的确切干净提交执行以下结构化参数。路径为绝对路径，输出目录必须不存在。先在同一 checkout 用 `npm ci`、`npm run docs:build` 构建文档，Node 仅是研发依赖。`CA_FILE` 是协调者选定的公共 PEM CA bundle，绝不是私钥；其原始摘要进入构建输入。环境和 harness 摘要由显式验收上下文产生，禁止最新文件搜索。

```sh
go run ./scripts/release candidate inspect-source --source "$ACCEPTED_CHECKOUT" --commit "$ACCEPTED_COMMIT"
# 上一条 JSON 的 harness_sha256/environment_sha256 是下述显式值。
go run ./scripts/release candidate prepare \
  --source "$ACCEPTED_CHECKOUT" --commit "$ACCEPTED_COMMIT" \
  --version 0.1.0-private --output "$NEW_CANDIDATE_DIR" \
  --documentation "$ACCEPTED_CHECKOUT/docs/.vitepress/dist" \
  --ca-roots "$CA_FILE" --wave "$WAVE" \
  --harness-sha256 "$HARNESS_SHA256" --environment-sha256 "$ENVIRONMENT_SHA256"
```

prepare 要求实际 HEAD、Git 状态和文件内容均属于该提交，使用精确 Go 1.26.12、`-mod=readonly -trimpath -buildvcs=true -ldflags='-s -w'`、`CGO_ENABLED=0`。六份客户端和两份 Linux server 都重读 Go build info，核对 VCS commit、modified=false、OS/arch、Go patch 与 CGO。Windows 在签名前添加真实 PE `.rsrc` 版本资源，原始编译 bytes 与版本转换后的 bytes 分别保留。该转换由 Go 工具实现，不依赖客户机资源编译器。它不等于 Authenticode 或 Windows 原生运行证据。

`build-record.json` 保留候选 ID、完整产品构建输入、文件模式、参数、公共 CA、文档 build digest 和待签名二进制摘要。产品输入闭包包含 cmd/internal 非测试文件、bootstrap/release 工具、全部文档及依赖锁、部署/发行文件；tests、spec tracking 与 checker 属于独立 harness。后续测试改动可重验原提交 Git objects 与当前产品输入；产品、用户指南、嵌入资产或依赖发生变化必须重新构建，不能改旧报告标签。

## 原生签名适配器

系统代码签名是可选的（用户 2026-11-05 决定）：不提供签名证明时，freeze 与 `verify --production` 都不会因此拒绝，候选记录写入“no optional OS code signature”限制。提供了签名证明时，下列校验全部照常执行。

签名只接受受保护构建记录中精确匹配的 staging 二进制。始终创建新的 `--signed-binary`，保留 prepare 的原始输入；私钥不通过参数、URL 或日志传递。公开 OS policy 也是私有文件，字段为 `identity`（既有 schema1 P08SigningIdentity）、`tool`、`verifier`、`timestamp_url`、`keychain_profile`、`container`，没有口令/令牌字段。Windows 使用已有证书存储或由存储提供者桥接的 HSM，macOS 使用本机已有 keychain profile，不自动申请服务。

```sh
go run ./scripts/release candidate sign-windows \
  --signing-policy "$OS_POLICY" --build-record "$NEW_CANDIDATE_DIR/build-record.json" \
  --artifact-id windows-amd64 --binary "$NEW_CANDIDATE_DIR/share-your-terminal-windows-amd64.exe" \
  --signed-binary "$PRIVATE_SIGNING_DIR/share-your-terminal-windows-amd64.exe" --output "$PRIVATE_SIGNING_DIR/windows-proof.json"
```

SignTool 结构化 argv 为 `sign /sha1 <public-thumbprint> /fd SHA256 /tr <HTTPS timestamp> /td SHA256 <file>`，随后 `verify /pa /all /v /tw <file>`，另用独立 PowerShell `Get-AuthenticodeSignature` 的 Authenticode/WinVerifyTrust 策略核对有效性、精确 subject/thumbprint 和时间戳存在，保存 policy、实际观察 UTC、leaf NotAfter 及工具版本。SignTool `/pa /all /v /tw` 成功提供带时间戳语义的原生链/撤销策略验证；不再用默认今天时间的 X509Chain.Build 覆盖其结果，也不设置 IgnoreNotTimeValid。原生策略返回 Valid 且可信时间戳存在时，签名 leaf 今天已过期本身不会错误拒绝；撤销、invalid、unknown、缺时间戳仍拒绝。fake-system 回归覆盖此分支，真实生产签名与过期证书本机验证仍待凭据/原生任务。`/sha1` 是证书定位符，不是产物摘要算法。provider 为 `certificate-store` 或 `hsm`；HSM 由证书关联的 Windows CSP/KSP 处理，不接收来自 PR 的任意 flags。工具路径须为发行者配置的本机绝对路径。失败或未知状态不自动重签。

macOS `sign-macos` 以 codesign Developer ID、runtime 和 timestamp 签 CLI，再创建 ZIP，通过 xcrun notarytool submit 提交一次。必须显式提供 `--notary-container` 与 `--request-ledger`。先持久化 unknown ledger，已有 ledger 阻止重发。成功返回的 provider request ID 另存 `.provider`；网络失败后只能人工核对现有请求并 query，不能靠重新运行 submit 恢复。下面的 query 不接受文件作为提交替代。

```sh
go run ./scripts/release candidate query-notary --signing-policy "$OS_POLICY" \
  --notary-id "$EXISTING_ID" --output "$PRIVATE_SIGNING_DIR/notary-query.json"
go run ./scripts/release candidate verify-macos --signing-policy "$OS_POLICY" \
  --build-record "$NEW_CANDIDATE_DIR/build-record.json" --artifact-id darwin-arm64 \
  --binary "$PRIVATE_SIGNING_DIR/share-your-terminal-darwin-arm64" --proof "$PRIVATE_SIGNING_DIR/mac-submission.json" \
  --notary-result "$PRIVATE_SIGNING_DIR/notary-query.json" --output "$PRIVATE_SIGNING_DIR/mac-proof.json"
```

选择 `container=zip-online-ticket`，不对 standalone CLI/ZIP 执行 staple，也不声称离线票据。verify-macos 要求 notarytool info 的 Accepted、codesign strict 验证、精确签名身份和 timestamp，最后以真实 spctl 对最终 CLI 执行在线 Gatekeeper assessment。现有 ZIP bootstrap 合同保持；需要在线票据的条件保留在 sidecar。若将来需要 DMG/PKG/app staple，必须由 bootstrap owner 协同增加支持；当前工具明确不接受该分支。

单独 `RemoteSigner.Submit`/`RemoteSigner.Query`（以及底层 `RequestLedger`/`QueryRequest`）API 支持可替换远程签名服务的结构化 `query --request-id ID --input-sha256 HASH`，unknown 只能查询，不能重发。尚未配置真实服务，不自动上传二进制。离线 fake-system 单测与本机 OS 证明分开；fixture provider 被 production 拒绝。

## 最终冻结

每个 Windows/macOS production 资产通过受保护 `--signing-import` map 提供 `{binary,proof,identity}`，键为精确 OS-arch。导入 bytes 必须匹配原始 input digest、精确 build binding、独立 policy 和最终签名验证证明。缺生产 OS 证明立即失败。私有测试 publisher 可明确保留 unsigned/test 原生状态为 pending，并被 production verify 拒绝。

```sh
go run ./scripts/release candidate freeze --directory "$NEW_CANDIDATE_DIR" \
  --policy "$PUBLISHER_POLICY" --private-key "$PROTECTED_PKCS8_KEY" \
  --closed-test-candidate --base-url https://release.example.invalid/private \
  --wave "$WAVE" --harness-sha256 "$HARNESS_SHA256" --environment-sha256 "$ENVIRONMENT_SHA256"
go run ./scripts/release candidate verify --directory "$NEW_CANDIDATE_DIR"
```

生产入口省略 closed-test-candidate，并增加 `--signing-import "$PROTECTED_IMPORT"`；独立 `verify --production --commit "$ACCEPTED_COMMIT"` 强制真实 production publisher/OS policy。P05 的严格 11 行 manifest 完全不变。owned candidate/build metadata 另有 2 MiB 严格 decoder，以容纳完整输入清单，仍拒绝缺失、未知、重复和 case alias；共享 P08Handoff 的 128 KiB 限制保持。原始系统工具输出/DER 只在独立、有界签名证据 wrapper，绝不向构建清单内联程序或私钥。每份目标分别生成 manifest、384 byte RSA signature、bootstrap 和可信 launcher；manifest-index 只是 schema1 证据的索引，不能替代个别下载清单签名。分发服务须将每个目标的 `manifest`、`signature` URL 映射到对应 `.manifest`/`.manifest.sig`，并按 P05 bootstrap 参数提供对应 BaseURL 与资产。可信 launcher 中的 script hash 固定，不能从下载站点自行获取信任根。

六个 ZIP 分发包中只有相应 `share-your-terminal` 或 `share-your-terminal.exe`。两份 `.oci.tar` 是实际 OCI image-layout，含静态 server、明确 CA 和 nonroot 65532:65532 config；不推 registry。部署方仍按部署规范挂载私有配置目录及有界 tmpfs。image_digests 是实际 OCI manifest 摘要，tar 自身也有独立物理尺寸和摘要。`sbom.json`、`licenses.json`、`provenance.json`、文档归档和每份资产/脚本/清单均有实际尺寸/hash。`candidate.json` 最后排他创建；`freeze-started` 防止失败后悄悄续写。失败保留部分输出，另选新目录重建，不覆盖旧候选。

## OCI 容器健康检查

两架构 Go OCI 配置均包含 Docker 识别的 `config.Healthcheck` 扩展，与当前 Dockerfile 的 exec-form 声明一致。`Test` 为以下结构化 argv，不依赖 shell 或 curl。

```text
CMD /usr/local/bin/share-your-terminal-server health --config /var/lib/syt/config.toml --tls-ca-file /var/lib/syt/ca.pem
```

`Interval=2000000000`、`Timeout=5000000000`、`StartPeriod=5000000000` 的单位为纳秒，`Retries=2`，分别对应 2s、5s、5s 和两次失败。2s 仅为容器健康探测间隔，不改变会话生命周期或目标同意。部署者按现有部署合同挂载真实配置和 CA 文件；直接 TLS 的 `public_url` hostname/端口必须能从同一容器访问其监听端口，health 使用该 origin 并验证 CA，不做 insecure 回退。

开发回归用独立标准库解析实际 OCI index、manifest、config、层及全部摘要/尺寸/diffID，并核对 Dockerfile 命令、路径和选项。合成归档与元数据探针只证明开发合同，不能声明实际产品镜像 healthy、原生或公开就绪。实际候选必须以 `docker load` 返回的 Loaded image ID（实际 manifest image ID，不能替换成 config blob digest）执行 `docker image inspect`，核对 `.Config.Healthcheck`，再挂载实际配置/CA 运行并观察 Docker health 状态；外部 TLS readiness 不能替代内部探测。

缺失健康元数据的旧冻结候选已被拒绝最终交付，保留原始版本、字节、摘要、历史原生记录与失败证据。接纳修复后从新的确切干净提交生成新的不可变候选版本，重新核对全部八份实际二进制 VCS/许可和归档，再运行同一新资产的实际 Docker、原生与安全验收；不修改旧版本或将旧通过记录重标为新摘要。

## SDK verification_prepare 合同

协调者配置的唯一 hook argv 如下，cwd 为当前待测 checkout。工具不调用 Spec Autonomous SDK、不改账本/checkbox/commit/config。SDK 提供 `SA_VERIFY_OUTPUT_DIR` 与 `SA_VERIFY_WAVE_ID`；缺任一、上下文缺失、未选候选或显式验收缺 handoff 均失败。

```sh
go run ./scripts/release candidate prepare-handoff --context /absolute/private/context.json
```

context 是原生 owner/DACL 或 Unix 0700 父目录、0600 文件的严格 JSON，所有字段必需，无未知/重复键。owner_token 为协调者生成的 32–128 字符随机公开所有权标记，不是会话或签名秘密。handoff_path 是协调者明确允许替换的绝对私有 envelope 槽，不能指向 candidate.json 或其它 frozen 文件。首次 expected_prior_slot_sha256 是 `absent`，或经协调者审阅的精确先前 slot hash。

```json
{
  "schema_version": 1,
  "mode": "isolated-fixture",
  "candidate_directory": "",
  "expected_build_commit": "",
  "handoff_path": "/absolute/private/current-candidate-handoff.json",
  "owner_token": "coordinator-generated-at-least-32-characters",
  "expected_prior_slot_sha256": "absent"
}
```

隔离 fixture 在 SDK 父目录新建自己的私有随机 child，创建带显著 marker 的最小 Git 仓库，真实编译六目标、两个 OCI server、签测试清单；不会对 dirty 产品 checkout 构建或提交。其 clean=true 只描述该合成仓库。它与真实产品候选在 Record 的 isolated_fixture 和 handoff selection mode 明确区分，production/final readiness 不可使用。

同一波次已存在且经完整当前源码/环境/候选校验的 slot 幂等返回；新波次保留旧的 immutable per-wave envelope/proof，串行持有 context 锁，核对 owner marker 和上次记录的 slot hash，原子替换唯一 slot envelope。未知/外来 slot、symlink、错误权限、owner/hash 不匹配或崩溃后不一致都失败关闭，不猜测恢复。不会 chmod SDK 父目录。`SYT_P08_HANDOFF_CANDIDATE` 必须由协调者静态配置为此精确 handoff_path。

T003 接纳、协调者从真实干净接纳提交 prepare/freeze 后，将同一 protected context 改为 `mode=accepted-product`，明确 candidate_directory 与 expected_build_commit。hook 只重验现有 candidate 与原始 Git objects/当前产品输入，不重建、不改 frozen 资产或 source label；handoff 的新 harness/environment/wave 属于本波验收，原 candidate binding 保留。新的验收上下文不构成旧原生/安全/长跑证明复用，这些阶段必须交叉核对相同实际 candidate ID 和资产。产品输入变化必须新候选并重跑受影响验收。当前证据文档分类仅为 `docs/testing/`、`docs/security/acceptance/`、`docs/release/acceptance/` 与 `docs/release/status.md`，后续这些报告可更新并进入独立 harness/source snapshot；它们不会被说成重新进入已冻结文档包。原构建的完整文档 source hash 仍从原提交 Git objects 重建，原文档包 bytes/摘要不变；其它用户指南、架构、签名工具文档仍比较当前工作树并在变化时拒绝旧候选。

当前候选阶段十项合同只证明实现及明确所选候选的完整性。真实产品冻结在 T003 接纳之后由协调者执行；缺生产身份、其它 native/默认防护/托管 CI/实际长跑仍是 pending，不是本工具代签自称通过。


## 受保护 GitHub workflow

`.github/workflows/signing.yml` 只接受 main 上手动 workflow_dispatch，精确 accepted_commit 必须已在 protected main 历史中。先读取 release-signing 环境的真实 required-reviewers 与 protected-branch policy，未配置即失败；签名 job 另外等待该环境批准。运行于单独 syt-release-signing self-hosted runner group，PR/fork 没有 job 入口、环境凭据或签名权限。组织/仓库环境与 runner 的实际配置仍待维护者完成，本次没有配置服务、执行签名 workflow 或消耗托管 CI 预算。

默认 operation=verify-production 只核验显式生产候选/commit。未来明确批准的 sign-windows、submit-macos、verify-macos 分支调用上述结构化工具，所有 staging/policy/output/proof 都来自受保护 runner 上维护者配置的明确路径，每次运行排他创建新输出。macOS submit 不等待或自动重发，后续 verify 必须显式给出现有 request ID 和原始 proof/binary 路径。尚未批准供应商二进制上传，当前没有运行 submit-macos。workflow 没有公开发布、Pages、GHCR、部署或 visibility 修改步骤。


时间戳策略依据 Microsoft 的 [Authenticode timestamp 说明](https://learn.microsoft.com/en-us/windows/win32/seccrypto/time-stamping-authenticode-signatures)、[SignTool verify 策略](https://learn.microsoft.com/en-us/windows/win32/seccrypto/signtool) 与 PowerShell 官方 [Authenticode 实现](https://github.com/PowerShell/PowerShell/blob/master/src/System.Management.Automation/security/Authenticode.cs)。文档依据不等于当前生产身份的原生证据。


GitHub 的 [environment REST 权限/计划说明](https://docs.github.com/en/rest/deployments/environments#get-an-environment) 要求读取环境的 job 具有 Actions read；此权限只授予 authorize job。当前私有仓库若没有支持 required-reviewers 的计划或实际受保护环境，该流程保持 blocked。工具不会改 visibility、升级套餐或创建替代审批来绕过保护。

## Go 模块图与实际分发许可

`sbom.json` 的 `modules` 保留完整只读 `go list -m all` 声明图，以路径排序。`distributed` 明确标识主模块及六份最终客户端、两份 server 的 Go build info 并集；主模块另记录这八份程序共同的实际 `binary_version`。图中未参与分发的节点始终为 `distributed=false`，其 `sum` 只来自原始 `go.sum` 的完整模块条目，没有该条目时为空；模块缓存目录与缓存是否已预热不会改变这些字段，也不会因此收集其许可或下载未分发模块。

冻结使用版本资源转换后的 Windows 文件及已选择的最终系统签名导入 bytes；独立验证从最终 artifact 对应文件重建同一闭包。每份二进制仍需精确 Go patch、clean VCS commit、OS/arch 与 CGO 身份。已分发依赖的 path/version/sum 必须同时匹配只读模块图、`go.sum` 和真实 build info，替换模块与冲突被拒绝。主项目许可只从经过校验的绝对源码目录读取；第三方模块目录必须是当前明确 GOMODCACHE 内对应 path/version 的规范绝对目录，空目录、相对目录、别的模块目录和 symlink 均拒绝。

第三方许可来自原始模块 ZIP 与其解压目录，所有 ZIP 文件按 Go 的 h1 算法重新计算，并直接与锁定 checksum 核对，不信任可修改的 `.ziphash` 替代此检查。解压文件逐个与 ZIP 原始 bytes 比较，许可文本与 SHA256 因而绑定真实模块输入。缺 ZIP、缺真实已分发目录、缺许可、错误 checksum 或篡改文件立即失败，不用工作目录中的本项目 MIT 补填，也不修改源码或锁文件。Go runtime/标准库仍读取实际 GOROOT LICENSE；文档依赖及第三方 notice 闭包保持独立核对。

本地回归使用真实 Git 仓库、受控文件模块 proxy 和隔离模块缓存，真实编译八份合成程序，覆盖冷/热未分发节点不变、依赖许可缺失/篡改、错误目录/版本/checksum、最终文件变化与冻结 inventory 篡改。这些是开发夹具证明。T010 接纳后仍由协调者从新的确切干净提交构建新版本，重新审核八份实际产品闭包、模块图和原始许可，并以 `accepted-product` handoff 跑真实 candidate 验收；被拒绝旧候选保持不可变，不能用于原生或交付。
