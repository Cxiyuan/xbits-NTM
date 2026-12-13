# 双 ISO 交付基线

## 状态

当前仓库没有应用入口、依赖清单、打包脚本、镜像构建工具或真实 ISO 工具链，因此 CI 不构建 ISO，也不提交占位 ISO、假校验和、假构建 job 或假发布流程。GitHub Actions 是唯一构建路径，GitHub Releases 是唯一发布出口。只有 GitHub Actions 可以构建、打包和发布 artifact；本地主机（包括部署验证服务器）不得构建或打包 artifact，只能下载已发布的 GitHub Release artifact 进行验证。本文档定义接入真实工具链时必须满足的双 ISO 交付契约，`scripts/ci/repo_health.py` 会校验该契约的关键名称和约束，防止静默回退。

## 交付物

同一个 GitHub Release 同时交付以下两个最小化 Ubuntu 24.04 x64 ISO：

| 交付物 | 目标资源 | 部署形态 | ISO artifact |
| --- | --- | --- | --- |
| Platform ISO | 32 vCPU / 64 GiB RAM / 1 TiB disk | 物理机和虚拟机（单节点 all-in-one） | `xbits-ntm-platform-<version>-x64.iso` |
| Probe ISO | 16 vCPU / 32 GiB RAM / 200 GiB disk | 物理机和虚拟机 | `xbits-ntm-probe-<version>-x64.iso` |

- Platform ISO 面向单节点 all-in-one 平台部署，资源基线为 32 vCPU / 64 GiB RAM / 1 TiB disk。Platform 数据保留由用户通过平台 UI 配置，不硬编码到 ISO 中；应用保留设置前必须根据可用磁盘容量校验。
- Probe ISO 保持 16 vCPU / 32 GiB RAM / 200 GiB disk 不变；Probe 不保留长期数据，并上传 pcap 输出。
- 两个 ISO 都基于最小化 Ubuntu 24.04 x64，都支持物理机和虚拟机（KVM、VMware ESXi 等）安装。
- 两个 ISO 都必须附带同名 `.sha256` 校验和文件：
  - `xbits-ntm-platform-<version>-x64.iso.sha256`
  - `xbits-ntm-probe-<version>-x64.iso.sha256`

## 共享版本与发布

- 版本方案：`vX.Y.Z`（SemVer，例如 `v1.2.3`）；`<version>` 在所有 artifact 名称中就是该 tag 字符串。
- 两个 ISO、二进制包、可选的容器镜像以及 SBOM/provenance/发布证据必须来自同一个 tag、同一提交、同一个 GitHub Release。
- 不允许两个 ISO 使用不同版本号，也不允许在已有 `vX.Y.Z` Release 中替换或覆盖 asset。
- Release 只能由指向已通过 CI 的 `main` 提交的 `vX.Y.Z` tag 触发；PR 和普通 main push 不创建 Release。
- 已发布版本不可变；需要修复或回滚时提升新的 `vX.Y.Z`，不得原地修改旧 Release。

## Release artifact 名称

- `xbits-ntm-platform-<version>-x64.iso`：Platform ISO。
- `xbits-ntm-platform-<version>-x64.iso.sha256`：Platform ISO 的 SHA-256。
- `xbits-ntm-probe-<version>-x64.iso`：Probe ISO。
- `xbits-ntm-probe-<version>-x64.iso.sha256`：Probe ISO 的 SHA-256。
- `xbits-ntm-<version>-x64.tar.zst`：两个 ISO 共用的 x64 产品二进制负载。
- `xbits-ntm-<version>-x64.tar.zst.sha256`：二进制负载的 SHA-256。
- `xbits-ntm-image-<version>-x64.oci.tar`：可选的 x64 OCI 容器镜像归档，只能作为同一个 GitHub Release 的 asset 发布。
- `xbits-ntm-image-<version>-x64.oci.tar.sha256`：可选容器镜像归档的 SHA-256。
- `sbom-platform-<version>-x64.json`：Platform ISO 的 SBOM。
- `sbom-probe-<version>-x64.json`：Probe ISO 的 SBOM。
- `provenance-platform-<version>-x64.json`：Platform ISO 的构建 provenance。
- `provenance-probe-<version>-x64.json`：Probe ISO 的构建 provenance。
- `release-evidence-<version>-x64.json`：同一个 Release 的 Actions run 证据，记录两个 ISO、二进制包、可选镜像、SHA-256、digest、SBOM、provenance、提交 SHA 和 run URL。

所有 artifact 必须在 GitHub Actions 中生成，并通过 GitHub Releases 发布；本地主机或部署验证服务器生成的文件不得上传为 release asset。容器镜像（如存在）只作为 GitHub Release asset 发布，发布证据记录 OCI 镜像 digest `sha256:<digest>`；不向 GHCR 或其他容器 registry 推送镜像。

## 构建与发布约束

- 所有构建和打包只在 GitHub Actions 中完成；本地主机（包括部署验证服务器）不得构建、打包或生成任何交付 artifact。
- 每个提交只构建一次共享二进制负载，产物为 `xbits-ntm-<sha>-x64.tar.zst`，后续 ISO 打包、镜像构建、验证和发布任务只下载并校验该 artifact，不得重新构建。
- ISO 打包任务分别生成 Platform ISO 和 Probe ISO，并立即计算 SHA-256；两个 ISO 必须消费同一提交的共享负载。
- 容器镜像（如存在）只在 GitHub Actions 中构建为 OCI 归档，并作为 GitHub Release asset 发布；不推送到 GHCR 或其他 registry。
- 发布任务只下载已验证 artifact 并创建 GitHub Release，不得重新构建、重新打包或修改 artifact。
- 发布证据 `release-evidence-<version>-x64.json` 必须记录：workflow 名称、run id、run attempt、Actions run URL、head SHA、tag、每个 asset 的名称/大小/SHA-256、可选镜像 digest、SBOM 和 provenance 路径。
- 发布凭据和签名密钥不得进入仓库；发布权限按最小权限授予，仅在发布 job 中按需使用。

## 尚缺的真实输入（必须由后续实现提供）

1. 产品负载：应用入口、语言/运行时版本、依赖锁文件、二进制构建脚本、服务单元、配置模板、默认配置、许可证清单。
2. 共享镜像/安装器工具链：最小化 Ubuntu 24.04 x64 的包清单、base image/live-build 定义、kernel 和 initramfs 配置、autoinstall/Subiquity 或所选安装器配置、精确工具版本，以及可重复的 ISO 构建入口（例如 Make target 或脚本）。
3. Platform ISO 专属输入：面向 32 vCPU / 64 GiB RAM / 1 TiB disk 的包集合、服务默认值、资源检测/调优参数、虚拟机和物理机安装矩阵；Platform 数据保留由用户通过平台 UI 配置，不硬编码到 ISO 中，应用保留设置前必须根据可用磁盘容量校验。
4. Probe ISO 专属输入：面向 16 vCPU / 32 GiB RAM / 200 GiB disk 的最小包集合、探测配置、资源约束和安装矩阵；Probe 不保留长期数据，并上传 pcap 输出，配置和验证需覆盖 pcap 上传路径。
5. 版本与发布元数据：`vX.Y.Z` 版本方案、变更记录、构建时间/可重复构建输入、release notes。
6. 校验与来源：SHA-256 生成和校验规则、SBOM 格式和生成器、provenance/attestation 格式、签名策略、OCI 镜像 digest 记录方式。
7. 验证环境：x64 物理机、KVM、VMware ESXi 环境；BIOS/UEFI 启动矩阵；两个 profile 各自的最低资源配置；部署验证服务器只能消费 Release artifact。
8. 保留与回滚：不可变 artifact 存储、版本历史、旧版本重新提升（re-promote）流程。

## 所需构建与发布阶段

以下阶段只在真实工具链存在后接入；当前仓库不创建占位 job、占位 ISO 或假 release：

1. `build-binary`：在 GitHub Actions 中每个提交构建一次 x64 共享负载，上传 `xbits-ntm-<sha>-x64.tar.zst`。
2. `package-platform-iso`：消费共享负载，在 GitHub Actions 中生成 `xbits-ntm-platform-<version>-x64.iso` 和 `.sha256`。
3. `package-probe-iso`：消费共享负载，在 GitHub Actions 中生成 `xbits-ntm-probe-<version>-x64.iso` 和 `.sha256`。
4. `build-image`（可选）：在 GitHub Actions 中构建 OCI 镜像归档 `xbits-ntm-image-<version>-x64.oci.tar`，记录 `sha256:<digest>`，作为 GitHub Release asset 发布，不推送 registry。
5. `validate`：校验两个 ISO 的 SHA-256、x64 架构、安装/启动矩阵、SBOM、provenance、镜像 digest 和 Actions run 证据，生成 `release-evidence-<version>-x64.json`。
6. `release`：仅由 `vX.Y.Z` tag 触发，把两个 ISO、二进制包、可选 OCI 镜像归档、校验和、SBOM、provenance 和发布证据附加到同一个 GitHub Release，不重新构建。
7. `rollback`（运维流程）：从历史不可变 artifact 重新提升一个新版本，不覆盖旧 Release。

## 验证门禁

两个 ISO 都必须满足以下检查：

- 校验和：`sha256sum -c xbits-ntm-platform-<version>-x64.iso.sha256` 和 `sha256sum -c xbits-ntm-probe-<version>-x64.iso.sha256` 必须通过。
- 架构：两个 ISO 只包含 x64 负载；拒绝 arm64/aarch64 产物。
- 启动：两个 ISO 在 BIOS 和 UEFI 两种模式下都能启动安装器。
- 安装：两个 ISO 都能在空白磁盘完成安装；重启后预期服务启动。
- 平台：两个 ISO 都至少覆盖 KVM；物理机和 VMware ESXi 由可用的验证环境执行。CI 不执行部署。
- Platform 资源：在 32 vCPU / 64 GiB RAM / 1 TiB disk 配置下验证安装和基本运行。
- Platform 数据保留：验证保留设置由平台 UI 配置、ISO 不硬编码，并在应用前按可用磁盘容量校验。
- Probe 资源：在 16 vCPU / 32 GiB RAM / 200 GiB disk 配置下验证安装和基本运行。
- Probe 数据行为：验证 Probe 不保留长期数据，并验证 pcap 输出上传路径；200 GiB disk 仅用于运行和缓冲，不作为长期数据盘。
- 版本：两个 ISO、二进制包和可选镜像使用同一个 `vX.Y.Z`，来自同一个提交和同一个 GitHub Release。
- 来源：所有 release asset 都由 GitHub Actions 生成；本地主机和部署验证服务器不得生成、上传或发布 artifact。
- 容器镜像：如构建容器镜像，只能以 `xbits-ntm-image-<version>-x64.oci.tar` 形式作为 GitHub Release asset 发布，不得推送到 GHCR 或其他 registry。
- 证据：Release 附带两个 ISO 的 SHA-256、二进制包校验和、SBOM、provenance、可选镜像 digest 和 `release-evidence-<version>-x64.json`。
- 回滚：保留上一版本不可变 artifact，可按流程重新提升。

## 明确不做

- 不创建空 ISO、占位 checksum、假构建 job、假安装测试或假 release。
- 不在本地主机或部署验证服务器上构建、打包或生成 release artifact。
- 不为普通 PR 或普通 main push 发布容器、ISO 或二进制包。
- 不提交本地构建输出，不发布 GitHub Actions 之外生成的 artifact。
- 不向 GHCR 或其他容器 registry 推送镜像；容器镜像只作为 GitHub Release asset 发布。
- 不加入主机名、IP、凭据、日志、抓包样本或其他敏感数据。
- 不修改仓库设置、分支保护或发布环境审批；这些由 operations 在评审后配置。
