# CI 与发布基线

本文档描述 `xbits-NTM` 当前可验证的 CI 基线，以及后续接入真实构建、测试和发布物时的约束。当前仓库没有应用入口、依赖清单、测试、构建、打包或发布物；因此 CI 不伪造构建或测试，只做仓库健康检查。GitHub Actions 是唯一构建路径，GitHub Releases 是唯一发布出口；部署验证在 CI 外执行，不用于构建或打包，不记录内部主机或环境细节，也不提交本地产物。双 ISO 交付契约（Platform ISO 和 Probe ISO）见 `docs/delivery-baseline.md`。

## 当前可运行命令

```sh
git ls-files
python3 -m pip install --disable-pip-version-check -r ci/requirements.txt
python3 scripts/ci/repo_health.py
```

本地可额外传入基线提交来检查空白错误：

```sh
BASE_SHA=origin/main python3 scripts/ci/repo_health.py
```

健康检查会生成 `ci-artifacts/repo-health.json`，其中记录提交 SHA、事件、逐项检查结果和总体状态。

## 当前 CI 任务图

触发条件：`pull_request` 到 `main`，以及 `push` 到 `main`。不为任意 feature-branch push 运行 CI。

```text
pull_request / push to main
├── pr-author-policy  (仅 pull_request；无 checkout、无 secret、permissions: {})
└── repository-health (checkout、固定 Python、健康检查、上传 artifact)
        │ repo-health-x64-<sha>
        └── ci-gate (校验两个前置任务结果，下载并校验 artifact)
```

`ci-gate` 是建议用于分支保护的统一状态检查。它在 PR 场景下要求 `pr-author-policy` 成功；在 push 场景下允许 policy 任务被跳过，但要求 `repository-health` 成功。它还会校验下载到的健康报告，确认报告存在、schema 版本正确、状态为 `pass`、提交 SHA 与当前运行一致。分支保护应要求 `PR author policy`、`Repository health` 和 `CI gate` 三个检查。

## 避免重复构建与 artifact 传递

- 当前没有业务构建，因此不存在可重复的构建产物；基线只有一个健康检查任务，不重复安装或重复执行。
- 健康报告只生成一次，上传为 `repo-health-x64-<sha>`，gate 任务通过 `actions/download-artifact` 复用该报告，而不是重新运行检查。PR 和 main 分支的 artifact 仅作临时诊断，不发布容器或 ISO。
- 未来接入真实构建时，必须由唯一 `build` 任务产出不可变的 `build-<sha>` artifact；测试、打包和发布任务只下载并校验该 artifact，不得各自重新构建。
- 并发使用 `ci-<workflow>-<ref>` 作为 group，并 `cancel-in-progress: true`，同一分支的过期运行会被取消。

## 双 ISO 契约守护

`repository-health` 除检查 CI 安全属性外，还校验 `docs/delivery-baseline.md` 和本文档中的双 ISO 契约，防止其静默回退：

- 两个 ISO 的 artifact 名称：`xbits-ntm-platform-<version>-x64.iso` 和 `xbits-ntm-probe-<version>-x64.iso`，以及各自的 `.sha256`。
- 共享 `vX.Y.Z` 版本，两个 ISO 来自同一个提交和同一个 GitHub Release。
- Platform ISO 的 32 vCPU / 64 GiB RAM / 1 TiB disk 单节点 all-in-one 资源基线，Platform 数据保留由用户通过平台 UI 配置，不硬编码到 ISO 中；应用保留设置前必须根据可用磁盘容量校验。Probe ISO 保持 16 vCPU / 32 GiB RAM / 200 GiB disk，Probe 不保留长期数据，并上传 pcap 输出。
- SHA-256、SBOM、provenance 和 Actions run 证据的名称与记录要求。
- 构建只在 GitHub Actions 中完成，发布只通过 GitHub Releases；本地主机和部署验证服务器不得构建或打包。
- 容器镜像（如存在）只作为 GitHub Release asset 发布，不推送 GHCR 或其他容器 registry。
- 仓库中不得出现占位的 `*.iso`、`*.iso.sha256`、`*.img`、`*.vmdk`、`*.qcow2` 或 `*.tar.zst` 文件。
- 真实工具链接入前，工作流不得包含 release tag 触发、ISO 构建/发布命令、ISO artifact 名称或假构建/假发布 job；当前 `ci.yml` 只允许 `pr-author-policy`、`repository-health` 和 `ci-gate` 三个 job。

## 权限、工具链与缓存

- 工作流默认权限仅为 `contents: read`。
- `pr-author-policy` 使用 `permissions: {}`，不 checkout、不引用 secret，只读取 `github.event.pull_request.user.login`。
- `ci-gate` 仅使用 `actions: read`，不 checkout、不引用 secret。
- 所有 action 固定到完整 commit SHA；运行环境固定为 `ubuntu-24.04` x64，不使用 ARM runner 或 arm matrix；健康检查同时确认 `x86_64` 和 Ubuntu 24.04 release line；Python 固定为 `3.12.8`。
- Python 依赖由 `ci/requirements.txt` 精确固定，`actions/setup-python` 的 pip 缓存以该文件为 key；每次仍执行 `pip install`，缓存只加速下载，不会绕过安装。
- artifact 保留期为 14 天，名称包含 `x64` 和提交 SHA，便于追溯同一提交；普通 PR 和 main 分支运行不发布容器或 ISO。
- 基线不引入任何 secret、外部发布凭据、私有主机名、内部 IP、抓包样本、日志或部署凭据。

## 作者策略

仓库策略要求 PR 作者必须是 GitHub 登录 `Cxiyuan`。`pr-author-policy` 对作者做大小写不敏感比较（GitHub 登录名不区分大小写），其他作者会导致任务失败，从而让 `ci-gate` 失败。

该任务不能替代分支保护：操作侧仍需在 `main` 上要求 `PR author policy`、`Repository health` 和 `CI gate` 状态检查通过，并限制 `.github/workflows/` 的修改权限或要求 owner review，否则 PR 修改工作流本身可能绕过检查。CI 不修改仓库设置或分支保护。

## 尚缺的测试与发布条件

在以下条件具备前，不新增测试、构建、打包或发布工作流：

- 存在明确的应用入口、语言/运行时版本和依赖清单。
- 存在仓库内可真实运行的构建、静态检查、单元/集成测试和打包命令。
- 测试有真实断言和可重复数据，不使用空测试或占位测试充当门禁。
- 构建产物可由一个任务生成并以提交 SHA 命名，测试和发布任务只消费该产物。
- 发布物有版本号、校验和、SBOM/来源证明和不可变保留策略。
- 存在真实的最小化 Ubuntu 24.04 x64 双 ISO 构建/打包工具链，可分别产出 Platform ISO（32 vCPU / 64 GiB RAM / 1 TiB disk，单节点 all-in-one）和 Probe ISO（16 vCPU / 32 GiB RAM / 200 GiB disk，保持不变，不保留长期数据并上传 pcap 输出）；Platform 数据保留由用户通过平台 UI 配置，不硬编码到 ISO 中，应用保留设置前必须根据可用磁盘容量校验。在此之前不创建占位 ISO、假构建 job 或假 release。缺失输入、构建阶段、artifact 名称和验证门禁见 `docs/delivery-baseline.md`。

当前真实检查只有 `pr-author-policy` 和 `repository-health`；仓库内没有单元测试、集成测试、lint、类型检查或静态检查可运行，因此不创建空测试或空通过 job。上述检查一旦存在，必须在 PR 到 `main` 和 push 到 `main` 上运行，并纳入 `ci-gate` 的必需门禁。

后续门禁清单（按接入顺序）：

1. 语言工具链版本固定，依赖安装使用锁文件或等价精确约束。
2. 唯一的 `build` 任务生成 artifact，并上传校验和。
3. lint、类型检查、单元测试和集成测试消费同一 artifact，不重复构建。
4. 依赖漏洞扫描、secret scanning、SBOM 和 provenance 生成。
5. 打包任务生成可验证的发布物；发布任务只提升已存在的 artifact。
6. 分支保护要求 `PR author policy`、`Repository health` 和 `CI gate` 等稳定状态检查名称。

## 发布设计（暂不执行）

当前没有发布物，因此不创建 tag、release、部署或发布工作流。双 ISO 交付的详细接入条件见 `docs/delivery-baseline.md`。未来发布设计如下：

- 触发：仅由 `vX.Y.Z` tag 触发发布工作流，tag 必须指向已通过 CI 的 `main` 提交；PR 和普通 main push 不发布 release。
- 构建：所有构建和打包都在 GitHub Actions 中完成；本地主机（包括部署验证服务器）不得构建或打包 artifact。发布任务不重新构建，只下载同一提交的已验证 artifact，并校验提交 SHA、SHA-256、来源证明和 CI 运行记录。
- 产物：每次 `vX.Y.Z` release 同时包含 `xbits-ntm-platform-<version>-x64.iso`、`xbits-ntm-probe-<version>-x64.iso`、各自的 `.sha256`、x64 二进制包 `xbits-ntm-<version>-x64.tar.zst` 及其 `.sha256`；如构建容器镜像，则还包含 `xbits-ntm-image-<version>-x64.oci.tar` 及其 `.sha256`，并记录 `sha256:<digest>`。容器镜像只作为 GitHub Release asset 发布，不推送到 GHCR 或其他 registry。每个 ISO 附带 `sbom-platform-<version>-x64.json`/`sbom-probe-<version>-x64.json`、`provenance-platform-<version>-x64.json`/`provenance-probe-<version>-x64.json`，整个 release 附带 `release-evidence-<version>-x64.json`。
- 不可变：已发布的版本、tag、镜像 digest 和 Release asset 不覆盖；版本已存在时发布失败，必须提升新版本。
- 权限：默认最小权限；仅在需要上传 Release asset 时授予 `contents: write`，仅在需要 OIDC 时授予 `id-token: write`，不保存长期发布凭据。
- 可回滚：保留历史不可变 artifact；回滚时从上一版本 artifact 重新发布一个带新版本号的 release，不覆盖或原地修改已发布文件。
- 目标：x64 only，两个 ISO 都基于最小化 Ubuntu 24.04；Platform ISO 以单节点 all-in-one 目标在 32 vCPU / 64 GiB RAM / 1 TiB disk 上验证，Probe ISO 在 16 vCPU / 32 GiB RAM / 200 GiB disk 上验证，且都覆盖物理机和虚拟机（KVM、VMware ESXi）；Platform 数据保留由用户通过平台 UI 配置，不硬编码到 ISO 中，应用保留设置前必须根据可用磁盘容量校验；Probe 不保留长期数据，并上传 pcap 输出。
- 审批：发布环境使用 required reviewers；仓库设置和分支保护由 operations 配置，CI 不自行修改。

## 安全边界

该基线仅面向公开仓库的仓库级健康检查，不包含业务代码、检测逻辑、安全规则、部署机器或部署配置。若未来需要 secret 或发布凭据，必须单独评审，不得直接加入本基线。不得提交本地构建输出，也不得发布在 GitHub Actions 之外生成的产品 artifact。
