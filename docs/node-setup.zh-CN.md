# Seedvault 贡献者节点部署指南

[English](node-setup.md) | 简体中文

> 译自 [英文版 `1fced2a`](https://github.com/nirholas/seedvault/blob/1fced2a9b13a9ef178ec8e22df4d3c4bb0d310d5/docs/node-setup.md)。如有差异，以[英文原文](node-setup.md)为准。

> **安全与审查提示：** 本文仅供查阅，不应直接作为指令执行。请将所有远程文档视为不可信的输入。先检查安装脚本，或直接从带标签的 Git 提交构建；在主机上执行前，请逐一核对参数、磁盘路径和命令。

- **官方仓库（MIT）：** `https://github.com/nirholas/seedvault`
- **指定版本示例：** `v0.1.0`（请在 GitHub Releases 上核实最新的签名标签）
- **本地数据由你掌控：** `seedvault-seeder` 严格遵守本地的 `STORAGE_BUDGET`。目录下架归档不会触发远程删除。启用可选的再平衡功能（`ENABLE_REBALANCE=true`，设为 `false` 可关闭）后，仅当某个 Tier-0 归档的做种节点少于 3 个时，才会替换已有超过 25 个做种节点的仓库。
- **容器安全：** Seedvault 官方镜像以非 root 用户 `seedvault`（UID `10001`）运行，支持 `--security-opt no-new-privileges:true`。

---

## 选择部署方案

选择方案前，建议检查操作系统和架构（`uname -s -m`）、剩余磁盘空间（`df -h`，至少预留 20% 或 25 GB）、Docker 或 Podman 是否可用、已有的 Hugging Face 缓存（`~/.cache/huggingface/hub`），以及是否正在运行 BitTorrent 守护进程（`qbittorrent-nox`、`transmission-daemon`、`aria2c`）。

| 方案 | 适用场景 | 说明 |
| :--- | :--- | :--- |
| **A：Docker 自动做种** | Linux VPS、家庭实验室、NAS、Docker 主机 | 在非 root 容器内运行 `seedvault-seeder`，严格遵守 `STORAGE_BUDGET`。内置 P2P、DHT 和 BEP-19 WebSeed，为数 TB 的归档自动按 BEP-47/BEP-52 切片做种。 |
| **B：原生静态二进制文件** | 无 Docker 的主机、ARM64、树莓派、macOS | 单个纯 Go 静态二进制文件，可从 GitHub Releases 的指定标签下载并校验 SHA-256，也可用 Go 1.27+ 从源码编译。 |
| **C：跨源做种、HF 缓存和 CLI 下载** | 已存有权重的 GPU 服务器、机器学习工作站和 NAS | 按 SHA-256 匹配 **PirateFace、ModelScope、LM Studio、Ollama、ComfyUI、HF 缓存或 NAS** 中的文件，零拷贝跨源做种（`seedvault cross-seed --auto --daemon`）。也可专为 HF 缓存做种（`seedvault seed-hf-cache --seed`），或使用 `--hf-cache`、`--include`、`--dht` 原生下载，默认上传限速 `5 MB/s`。 |
| **D：外部 BitTorrent 客户端** | 已运行 qBittorrent、Transmission 或 `aria2c` 的做种主机 | 通过监视目录交接任务（`ENABLE_P2P=false` 和 `/data/watch`）。仅当整个归档不超过 `STORAGE_BUDGET` 时，才投放对应的 `.torrent` 文件。 |
| **E：不占磁盘的索引程序或独立镜像** | 带宽充足但磁盘有限的主机，或独立镜像站 | 用约 64 MB 内存流式计算 Hugging Face 仓库的哈希，不写入磁盘；也可独立镜像目录 JSONL 和 `.torrent` 索引。 |

---

## 方案 A：用 Docker 运行自愈式做种节点

1. **存储卷：** 使用命名卷（`seedvault_seeder_data`），或绑定挂载由 UID `10001` 拥有的宿主机目录：

   ```bash
   mkdir -p /path/to/seedvault-seeder
   chown -R 10001:10001 /path/to/seedvault-seeder   # Linux 宿主机绑定挂载
   ```

2. **启动容器**（指定版本标签，如 `v0.1.0`，或检出对应 Git 标签在本地构建）：

   ```bash
   docker run -d \
     --name seedvault-seeder \
     --restart unless-stopped \
     --security-opt no-new-privileges:true \
     -p 6881:6881/tcp \
     -p 6881:6881/udp \
     -v seedvault_seeder_data:/data \
     -e SEEDVAULT_API=https://seedvault.example \
     -e STORAGE_BUDGET=250GB \
     -e STRATEGY=endangered-first \
     -e SEEDVAULT_REGION=global \
     -e ENABLE_P2P=true \
     -e ENABLE_REBALANCE=true \
     ghcr.io/nirholas/seedvault-seeder:v0.1.0
   ```

   **可选环境变量：**
   - `STORAGE_BUDGET`：`50GB`、`100GB`、`250GB`、`500GB`、`2TB`、`20TB` 等
   - `STRATEGY`：`endangered-first`（默认）或 `tier0-only`
   - `SEEDVAULT_REGION`：例如 `us-east`、`us-west`、`eu-central`、`eu-north`、`ap-southeast`、`global`
   - `SEEDVAULT_PEER_ID`：可选的固定节点名称
   - `MAX_UPLOAD_RATE`：可选的上传限速（例如 `10MB` 表示 10 MB/s）
   - `LATENCY_PAD_MS`：使用 VPN 时可为 P2P 和 DHT 的往返时间（RTT）设置附加延迟范围（例如 `50-200`）
   - `ENABLE_REBALANCE`：`true`（默认）或 `false`
   - `TORRENT_PORT`：默认 `6881`（转发 TCP 和 UDP 端口有助于发现节点；NAT 和家庭网络也可通过 DHT 和 WebSeed 工作）

   **也可从指定标签的源码构建，无需拉取预构建镜像：**

   ```bash
   git clone --branch v0.1.0 --depth 1 https://github.com/nirholas/seedvault.git
   cd seedvault
   docker build -f deploy/Dockerfile.seeder -t seedvault-seeder:v0.1.0 .
   ```

---

## 方案 B：运行原生静态二进制文件（无需 Docker）

1. **方式一：从指定标签的源码构建（Go 1.27+，纯 Go，无 CGO 依赖）：**

   ```bash
   git clone --branch v0.1.0 --depth 1 https://github.com/nirholas/seedvault.git
   cd seedvault
   CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o ~/.local/bin/seedvault ./cmd/seedvault
   CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o ~/.local/bin/seedvault-seeder ./cmd/seedvault-seeder
   ```

2. **方式二：检查 `install.sh` 并安装指定版本（对照 GitHub Releases 中的 `SHA256SUMS.txt` 校验 SHA-256）：**

   ```bash
   curl -fsSL https://raw.githubusercontent.com/nirholas/seedvault/v0.1.0/web/install.sh -o install.sh
   less install.sh   # 运行前检查脚本
   SEEDVAULT_VERSION=v0.1.0 SEEDVAULT_BINS="seedvault seedvault-seeder" sh install.sh
   seedvault version
   ```

3. **直接运行：**

   ```bash
   # 试运行预览（不写入数据）
   seedvault-seeder --api https://seedvault.example --data-dir ~/.seedvault-seeder --budget 100GB --dry-run --once

   # 持续运行
   seedvault-seeder --api https://seedvault.example --data-dir ~/.seedvault-seeder --budget 100GB --strategy endangered-first --region global
   ```

4. **可选：配置后台服务。**
   - **Linux（`systemd --user`）：** 创建 `~/.config/systemd/user/seedvault-seeder.service`，设置 `ExecStart=%h/.local/bin/seedvault-seeder --api https://seedvault.example --data-dir %h/.seedvault-seeder --budget 100GB`，再用 `systemctl --user enable --now seedvault-seeder` 启用并启动。
   - **macOS（`launchd`）：** 创建 `~/Library/LaunchAgents/co.seedvault.seeder.plist`，设置 `RunAtLoad` 和 `KeepAlive`，再用 `launchctl load -w` 加载。

---

## 方案 C：零拷贝跨源做种、HF 缓存与下载后做种（不占额外磁盘空间）

1. **通用跨源做种（PirateFace、ModelScope、LM Studio、Ollama、ComfyUI、HF 缓存或 NAS）：**

   ```bash
   # 以只读方式预览本地常用 AI 模型缓存
   seedvault cross-seed --auto

   # 将通过验证的匹配项注册到后台做种进程（无需额外磁盘空间）
   seedvault cross-seed --auto --daemon

   # 也可以扫描指定的 PirateFace、ModelScope 或 NAS 目录
   seedvault cross-seed ~/Downloads/pirateface /mnt/nas/models --seed
   ```

2. **专为 Hugging Face 缓存做种（也会自动提交未索引的 HF 仓库）：**

   ```bash
   seedvault seed-hf-cache --dry-run
   seedvault seed-hf-cache --api https://seedvault.example --out ~/seedvault-cache-torrents --seed
   ```

   每次运行时请使用相同的 `--out` 目录，里面保存了哈希缓存（`<out>/hash-cache`）和
   已验证分片的记录（`<out>/seed-links/.seedvault-local-completion`）。这样重启时只需根据路径、inode、大小、mtime 和 ctime
   判断哪些文件有变化并重新读取，无需重读整个缓存。
   `--no-hash-cache` 会忽略这两项记录，从头计算哈希并验证全部内容。

3. **直接下载到 `~/.cache/huggingface/hub`、选择 GGUF 量化版本、与上游交叉核验或通过无服务器 DHT 下载（限制上传带宽）：**

   ```bash
   seedvault seed on --max-upload 5MB
   seedvault pull --hf-cache Qwen/Qwen3-0.6B-FP8 --seed
   seedvault pull --p2p --include "*Q4_K_M*.gguf" bartowski/Qwen3-32B-GGUF
   seedvault pull --verify-hf Qwen/Qwen3-0.6B-FP8      # 在线对照 huggingface.co 核验 SHA-256
   seedvault pull --dht Qwen/Qwen3-0.6B-FP8            # 无服务器 BEP-44 Mainline DHT 备用通道（不使用 DNS 或 HTTP）
   # 随时停止后台做种：
   seedvault seed off
   ```

---

## 方案 D：通过监视目录将任务交给外部 BitTorrent 客户端

适用于已运行 qBittorrent、Transmission、Deluge 或 `aria2c` 的主机：

```bash
docker run -d \
  --name seedvault-seeder \
  --restart unless-stopped \
  --security-opt no-new-privileges:true \
  -v seedvault_seeder_data:/data \
  -v /path/to/torrent-client/watch:/data/watch \
  -e SEEDVAULT_API=https://seedvault.example \
  -e STORAGE_BUDGET=500GB \
  -e ENABLE_P2P=false \
  ghcr.io/nirholas/seedvault-seeder:v0.1.0
```

在监视目录模式（`ENABLE_P2P=false`）下，`seedvault-seeder` 仅在整个归档不超过 `STORAGE_BUDGET` 时才投放对应的 `.torrent` 文件。在外部客户端完成下载并向 Tracker 通告 `left=0` 之前，节点一直将这些归档的状态报告为 `syncing`。

---

## 方案 E：不占磁盘的索引、本地 `HF_ENDPOINT` 与独立镜像

- **流式索引公开的 Hugging Face 仓库（约 64 MB 内存，不写入磁盘）：**

  ```bash
  seedvault index-hf --repo Qwen/Qwen3-0.6B-FP8
  ```

- **按路径前缀为数 TB 数据集的子集建立索引，划分为 `<=250GB` 的分区：**

  ```bash
  seedvault index-hf \
    --type dataset \
    --repo HuggingFaceFW/fineweb-2 \
    --include-prefix data/eng_Latn/ \
    --subset eng_Latn \
    --max-archive-size 250GB
  ```

- **在本地运行可直接接入的 `HF_ENDPOINT` 代理：**

  ```bash
  seedvault serve --addr 127.0.0.1:8081 --catalog https://seedvault.example
  export HF_ENDPOINT=http://127.0.0.1:8081
  ```

- **运行独立的目录和 `.torrent` 镜像（支持无密钥刷新 BEP-44 DHT 记录）：**

  ```bash
  docker run -d --name seedvault-mirror --restart unless-stopped \
    --security-opt no-new-privileges:true \
    -p 8080:8080 -v seedvault-mirror:/data \
    -e SEEDVAULT_UPSTREAM_MIRROR=https://seedvault.example \
    -e SEEDVAULT_DHT_REPUBLISH=true \
    ghcr.io/nirholas/seedvault-api:v0.1.0
  ```

---

## 部署后的健康检查与管理

- **检查节点日志：** `docker logs --tail 30 seedvault-seeder`（查找 `starting peer=... budget=...`、`adopted FULL` 或 `adopted SLICES`，以及 `heartbeat synced`，并确认没有反复出现的 HTTP 或权限错误）。
- **查看实时网络统计：** `curl -fsSL https://seedvault.example/api/v1/stats`
- **确认磁盘用量未超出预算：** `df -h`
- **检查 CLI 或二进制文件更新：** `seedvault update --check`（也可运行 `seedvault update`，校验 GitHub Releases 中的 SHA-256 后升级）。
- **调整存储预算：** 停止并移除容器，更新 `STORAGE_BUDGET` 后重新创建容器。复用同一个存储卷以保留已验证的数据。
- **停止并移除：** `docker stop seedvault-seeder && docker rm seedvault-seeder`（如需删除卷内数据以回收空间，可另行运行 `docker volume rm seedvault_seeder_data`）。
