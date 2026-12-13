# x64 ISO 交付基线

## 状态

当前仓库没有应用入口、依赖清单、打包脚本、镜像构建工具或 ISO 产物。因此 CI 不构建 ISO，也不提交占位 ISO、假校验和或假发布流程。GitHub Actions 是唯一构建与发布路径，GitHub Releases 是唯一发布出口；开发验证主机只用于真实环境部署和验证，不安装或调用构建工具，不生成或发布产品 artifact。本文档定义接入真实工具链时必须满足的最小交付基线，供后续实现和评审。

## 目标环境

- 交付形态：基于最小化 Ubuntu 24.04.1 LTS 的 x64 安装 ISO。
- 目标运行时：x64 only，最低 8 vCPU / 16 GiB RAM / 200 GiB disk。
- 支持的部署形态：物理机、VMware ESXi、KVM。
- 开发验证主机：x64 Ubuntu 24.04.1 LTS，32 vCPU / 64 GiB RAM / 1 TiB disk；仅用于真实环境部署和验证，不用于构建或打包。
- CI：GitHub Actions `ubuntu-24.04` x64 runner；不使用 ARM runner 或 arm matrix。
- 公开仓库不记录主机名、IP、凭据、日志、抓包样本或部署细节。
- 普通 PR 和 main 分支 CI 只产生临时诊断 artifact；不发布容器、ISO 或二进制包。

## 尚缺输入（必须由后续实现提供）

1. 产品负载：应用入口、语言/运行时版本、依赖锁文件、构建脚本、服务单元、配置模板、默认配置、许可证清单。
2. 镜像/安装器工具链：最小化 Ubuntu 24.04.1 LTS 的包清单和 base image 定义；autoinstall/Subiquity、debootstrap、live-build 或其他实际选用的构建工具及精确版本；可重复的 ISO 构建入口（例如 Make target 或脚本）。
3. 版本与发布元数据：`vX.Y.Z` 版本方案、产品名、发布通道、构建时间/可重复构建输入、变更记录。
4. 校验与来源：SHA-256 校验和生成规则、GHCR 镜像 digest 记录、SBOM、provenance/attestation、签名策略；签名密钥和发布凭据不得进入仓库。
5. 验证环境：x64 物理机、VMware ESXi 和 KVM 的安装验证环境；BIOS/UEFI 启动矩阵；最低 8C/16G/200G 资源验证。
6. 保留与回滚：不可变 artifact 存储、版本历史、旧 ISO 重新提升（re-promote）流程。

## 所需构建阶段

以下阶段只在真实工具链存在后接入，当前不创建占位 job：

1. `build-binary`：在 GitHub Actions 中每个提交只构建一次 x64 产品负载，产物 `xbits-ntm-<sha>-x64.tar.zst`，供后续任务复用。
2. `build-image`：消费同一构建产物，在 GitHub Actions 中构建 GHCR 镜像，记录 `ghcr.io/cxiyuan/xbits-ntm:<version>` 对应的 `sha256:<digest>`。
3. `package-iso`：消费同一构建产物，在 GitHub Actions 中生成 `xbits-ntm-<version>-x64.iso` 和 `xbits-ntm-<version>-x64.iso.sha256`。
4. `validate`：校验二进制包、GHCR digest、ISO 和校验和，执行下述验证，生成 `release-evidence-<version>-x64.json`。
5. `release`：仅由指向已通过 CI 的 `main` 提交的 `vX.Y.Z` tag 触发；创建不可变 GitHub Release，附加二进制包、ISO、校验和、SBOM、provenance 和 Actions run 证据，不重新构建。
6. `rollback`（运维流程）：从历史 artifact 重新发布上一版本，赋予新版本号；不覆盖已发布文件。

## 建议 artifact 名称

- `xbits-ntm-<sha>-x64.tar.zst`：唯一 x64 构建负载，供镜像和 ISO 打包阶段复用。
- `xbits-ntm-<version>-x64.tar.zst` 与 `.sha256`：Release 的 x64 二进制包及校验和。
- `xbits-ntm-<version>-x64.iso`：x64 安装 ISO。
- `xbits-ntm-<version>-x64.iso.sha256`：ISO 的 SHA-256。
- `ghcr.io/cxiyuan/xbits-ntm:<version>`：GHCR 镜像版本 tag；发布证据必须同时记录其 `sha256:<digest>`。
- `sbom-<version>-x64.json`：SBOM。
- `provenance-<version>-x64.json`：构建来源证明。
- `release-evidence-<version>-x64.json`：Actions run、提交 SHA、校验和与 GHCR digest 的验证证据。

所有名称在真实工具链接入时由实现确认；当前仓库不生成上述 artifact。

## 验证门禁

- 校验和：`sha256sum -c iso-<version>-x64.iso.sha256` 必须通过。
- 架构：ISO 仅包含 x64 负载；拒绝 arm64/aarch64 产物。
- 启动：BIOS 和 UEFI 两种模式均能启动安装器。
- 安装：在空白磁盘完成安装，重启后服务按预期启动。
- 平台：至少覆盖 KVM；物理机和 VMware ESXi 由可用的验证环境执行。CI 不执行部署。
- 资源：在最低 8 vCPU / 16 GiB RAM / 200 GiB disk 配置下验证安装和基本运行。
- 产物：二进制包、GHCR 镜像和 ISO 同版本发布；每个产物都有 SHA-256，镜像同时记录 digest，Release 附带 SBOM、provenance 和 Actions run 证据；发布任务不得重新构建。
- 来源：所有发布 artifact 必须由 GitHub Actions 生成；本地构建输出不得提交、上传或发布。
- 回滚：保留上一版本不可变 artifact，可按流程重新提升。

## 明确不做

- 不创建空 ISO、占位 checksum、假安装测试或假 release。
- 不在 CI 中部署到开发、测试或生产环境；开发验证主机不承担构建或打包。
- 不为普通 PR 或普通 main push 发布容器、ISO 或二进制包。
- 不提交本地构建输出，不发布 GitHub Actions 之外生成的 artifact。
- 不加入主机名、IP、凭据、日志、抓包样本或其他敏感数据。
- 不修改仓库设置、分支保护或发布环境审批；这些由 operations 在评审后配置。
