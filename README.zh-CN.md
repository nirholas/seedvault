# Seedvault

[English](README.md) | 简体中文

> 译自 [英文版 `1fced2a`](https://github.com/nirholas/seedvault/blob/1fced2a9b13a9ef178ec8e22df4d3c4bb0d310d5/README.md)。如有差异，以[英文原文](README.md)为准。

**为开源 AI 提供抗审查的永久归档层。**

在线目录与网关：**[https://seedvault.example](https://seedvault.example)** · 完整更新记录：**[CHANGELOG.md](CHANGELOG.md)** · 节点运维：**[节点部署指南](docs/node-setup.zh-CN.md)** · 协议规范：**[spec/CANONICAL_PACKING.md](spec/CANONICAL_PACKING.md)**

Seedvault 采用 Apache-2.0 许可证，包含归档协议、命令行工具（CLI）、具备自愈能力的 BitTorrent v2 做种网络，以及可直接接入的 `HF_ENDPOINT` 代理。即使中心化平台离线、移除仓库或被要求下架内容，用户也能长期验证和下载开放权重模型与数据集。

> [!IMPORTANT]
> **状态：早期。** 已发布 `v0.1.1`，但还没有公共目录：`seedvault.example` 是刻意设置的占位域名，永远无法解析。需要读取目录的命令（`pull`、`search`、`find`、`resolve`、`serve`）必须把 `SEEDVAULT_API` 指向一个目录，可以按英文 README 的 “Run a local catalog” 在本机运行。`pack` 和 `verify` 不需要任何目录。安装脚本会用固定的 Ed25519 发布公钥校验 `SHA256SUMS.txt` 的签名（需要 OpenSSL 3）。

---

## 核心架构与功能

- **中心服务器不存储权重：** `seedvault.example` 只保存轻量的 JSON 清单（Manifest）、搜索索引和很小的 `.torrent` 元数据文件。数 TB 的权重分布在社区做种节点和上游 WebSeed 上，无需由一台服务器承担全部存储费用。
- **确定性混合种子（BitTorrent v1+v2，BEP-52）与 HTTP WebSeed（BEP-19）：** 每次仓库提交都按统一规范打包，文件按分片边界对齐（BEP-47），并分别构建 SHA-256 Merkle 树。即使还没有 P2P 做种节点，也可以立即通过 HTTP WebSeed 全速下载。随着节点群（Swarm）壮大，客户端会自动转向 Mainline DHT 和社区节点。
- **无需协调即可复现：** 即使 `seedvault.example` 不复存在，两个人分别对同一仓库的同一次提交运行 `seedvault pack`，也会得到**完全相同的 `infohash_v2`**，加入同一个 DHT 节点群。
- **分散保存数 TB 的数据集：** 保存 `HuggingFaceFW/fineweb-2` 这样的大型数据集，无需任何一位志愿者独自提供 20 TB 空间。索引程序通过 `--include-prefix`、`--subset` 和 `--max-archive-size` 划分仓库。归档大小超出剩余的 `STORAGE_BUDGET` 时，做种节点会自动接管按分片边界对齐的切片。
- **通用零拷贝跨源做种：** 除了用 `seedvault seed-hf-cache` 为 Hugging Face 缓存做种，还可以用 `seedvault cross-seed` 按 SHA-256 精确匹配 **PirateFace、ModelScope、LM Studio、Ollama、llama.cpp、ComfyUI、Hugging Face 缓存或任意 NAS** 中的权重，直接做种，**无需额外磁盘空间**。
- **直接写入 HF 原生缓存，按需下载量化版本：** `seedvault pull --hf-cache` 将通过 SHA-256 校验的权重直接写入 `~/.cache/huggingface/hub`，让 `transformers`、`vllm` 和 `diffusers` 无需代理就能离线加载。用 `--include "*Q4_K_M*.gguf"` 即可从数百 GB 的量化仓库中只下载需要的文件。
- **无服务器的 BEP-44 签名 DHT 备用通道：** 镜像和做种节点无需持有密钥，即可在 Mainline BitTorrent DHT 上刷新已用 Ed25519 预签名的 BEP-44 可变指针。即使所有域名、镜像和 `.onion` 服务均离线，`seedvault pull` 和 `seedvault resolve --dht` 仍可解析已验证的归档。
- **零信任安全加固：** 内置 Ed25519 见证者（Witness）公钥固定机制（验证失败即拒绝），支持采用域分离的 v2 证明，拒绝非规范编码和小阶密钥。自动审计 `trust_remote_code`（`.py`）和 Pickle 权重，为白名单内的官方组织显示标识，拒绝仿冒名称，并可用 `--verify-hf` 在线交叉核验。
- **内置 Tor 支持：** 设置 `SEEDVAULT_TOR=onion|all` 后，客户端的所有请求都经 Tor 发出，域名交由 Tor 远程解析（`all` 模式下会禁用 BitTorrent 和 DHT，避免泄露真实 IP）。`seedvault-api --tor-hidden-service` 可将任意网关发布为地址固定的 `.onion` 镜像，必要时自动启动 `tor`。详见 [docs/tor.md](docs/tor.md)。
- **与存储绑定的工作量证明：** 每次哈希尝试都要读取归档中随机的一个 16 KiB 数据块，并依据见证者签名的 BEP-52 Merkle 根进行证明。挖矿算力取决于本地保存了多少模型，做种节点越少的归档权重越高。做种节点可以直接用已保存的数据挖矿。详见 [docs/proof-of-work.md](docs/proof-of-work.md)。
- **可完整复刻的多镜像网络：** 支持在你配置的任意 HTTPS 与 Tor `.onion` 镜像之间自动故障切换（`SEEDVAULT_EXTRA_MIRRORS`），使用公共 BEP-15 UDP Tracker，以及采用 gzip 压缩和 ETag 缓存的[目录快照](https://seedvault.example/api/v1/snapshot/catalog.jsonl)。

---

## 安装 CLI

```bash
curl -fsSL https://raw.githubusercontent.com/nirholas/seedvault/main/web/install.sh | sh
```

想先检查安装脚本，或者指定版本？

```bash
curl -fsSL https://raw.githubusercontent.com/nirholas/seedvault/v0.1.1/web/install.sh -o install.sh
less install.sh
SEEDVAULT_VERSION=v0.1.1 sh install.sh
```

也可以从 [GitHub Releases](https://github.com/nirholas/seedvault/releases) 下载预编译的静态二进制文件（`linux/amd64`、`linux/arm64`、`darwin/arm64`、`darwin/amd64`、`windows/amd64`）和 `SHA256SUMS.txt`。设置 `SEEDVAULT_INSTALL_ALL=1` 即可同时安装 `seedvault`、`seedvault-seeder` 和 `seedvault-api`。

---

## 快速上手

### 1. 下载已验证的模型和数据集

```bash
# 直接下载到 ~/.cache/huggingface/hub，供 transformers、vllm 和 diffusers 离线加载，无需代理
seedvault pull --hf-cache Qwen/Qwen3-0.6B-FP8 --seed

# 通过 BitTorrent v2 P2P 从多个量化版本中只下载一个 GGUF 文件
seedvault pull --p2p --include "*Q4_K_M*.gguf" bartowski/Qwen3-32B-GGUF

# 从数 TB 的数据集中下载指定子集
seedvault pull --type dataset --subset eng_Latn HuggingFaceFW/fineweb-2

# 通过 Mainline DHT 下载（BEP-44 Ed25519 验证，不发起 HTTP 或 DNS 请求）
seedvault pull --dht Qwen/Qwen3-0.6B-FP8

# 上游可访问时，在线对照 huggingface.co 核验清单中的提交版本和文件 SHA-256
seedvault pull --verify-hf Qwen/Qwen3-0.6B-FP8
```

可随时管理轻量的零拷贝后台做种服务（默认上传限速 `5 MB/s`）：

```bash
seedvault seed on --max-upload 10MB   # 后续下载自动做种（加 --autostart 可在登录时启动）
seedvault seed status                 # 查看后台进程、上传限速和正在零拷贝做种的仓库
seedvault seed rm <repo_id>           # 停止为单个仓库做种（不删除本地文件）
seedvault seed off                    # 立即停止后台进程
```

*首次交互式运行 `seedvault pull` 时，CLI 只会询问一次 `[y/N]`，确认是否继续在后台为下载的模型做种。仅在明确同意后启用，不会静默开启，也不会阻塞 CI 或非 TTY 脚本。可传入 `--no-seed` 明确跳过。*

### 2. 离线搜索、反向溯源与无服务器解析

```bash
# 搜索 Seedvault 中所有已验证的模型和数据集（使用本地经 Ed25519 验证的 gzip 快照缓存）
seedvault search qwen --limit 10
seedvault search --type dataset wikipedia

# 计算本地 .safetensors 或 .gguf 文件的哈希，或直接提供 SHA-256，定位已验证的上游仓库和具体提交
seedvault find ./my-model.gguf
seedvault find 9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08

# 通过 HTTPS 镜像解析仓库指针，或仅使用无服务器的 BEP-44 Mainline DHT
seedvault resolve Qwen/Qwen3-0.6B-FP8
seedvault resolve --dht Qwen/Qwen3-0.6B-FP8
```

### 3. 直接接入 `HF_ENDPOINT` 代理（`transformers`、`vllm`、`diffusers`）

无需改动现有 Python 机器学习代码即可使用 Seedvault：

```bash
seedvault serve --addr 127.0.0.1:8081 --catalog https://seedvault.example
export HF_ENDPOINT=http://127.0.0.1:8081
```

### 4. 用磁盘上已有的权重跨源做种（不占额外空间）

除了 Hugging Face 缓存，还可以直接用 **PirateFace、ModelScope、LM Studio、Ollama、llama.cpp、ComfyUI、Hugging Face 缓存或任意 NAS 目录** 中已有的权重为 Seedvault 做种，无需复制任何数据：

```bash
# 预览匹配的本地缓存（按字节数精确预筛选，复用持久化 SHA-256 缓存，不写入数据）
seedvault cross-seed --auto

# 自动发现本地缓存，通过后台进程持续跨源做种
seedvault cross-seed --auto --daemon

# 也可以直接扫描指定的 PirateFace、ModelScope 或 NAS 目录
seedvault cross-seed ~/Downloads/pirateface ~/.cache/lm-studio/models /mnt/nas/models --seed

# 专用 Hugging Face Hub 缓存做种工具（也会自动将未索引的 HF 仓库提交给见证工作进程）
seedvault seed-hf-cache --seed
```

---

## 安全与溯源机制

Seedvault 的设计目标是让你安全地替代 `hf download`，无需依赖任何单个镜像或网站的可信度：

- **客户端固定 Ed25519 见证者公钥（验证失败即拒绝）：** 访问任何目录（官方、镜像、Tor `.onion` 或自建，本机目录除外）时，`seedvault pull`、`seedvault cross-seed`、`seedvault search`、`seedvault resolve` 和 `seedvault-seeder` 均固定使用 Seedvault 官方见证者公钥。下载数据前就会拒绝遭篡改的清单、被调换的仓库或不可信的 `.torrent`。可用 `--trusted-witnesses <hex,...>` 或 `SEEDVAULT_TRUSTED_WITNESSES` 指定其他公钥，或显式传入 `--allow-unverified` 跳过验证。只有运行在本机上的目录（如 `localhost`、`127.0.0.1`）默认不固定公钥；其他所有网关（官方、镜像或自建）都会强制校验固定公钥，除非提供 `--trusted-witnesses`。
- **严格的 Ed25519 校验与 v2 证明绑定：** 所有见证验证都会拒绝非规范的点编码、全部 8 个小阶扭点和格式错误的 `R` 分量。采用域分离的 v2 证明（`signature_v2_hex`）通过签名绑定 `witness_id`、`signed_at` 和 `CanonicalDigest()`。对于旧版 v1 证明，界面显示预先固定的见证者标签，不信任未经签名的标签字段。
- **在线核验上游（`--verify-hf`）：** 当上游可访问时，运行 `seedvault pull --verify-hf <repo>`，直接对照 `huggingface.co` 核验清单中的提交 SHA 和每个 LFS 文件的 SHA-256。
- **`trust_remote_code`（`.py`）与 Pickle 权重安全审计：** 每份清单都会检查 Pickle 权重格式（`.pkl`、`.pt`、`.pth`、`.bin`、`.ckpt`、`.joblib`）和自定义 Python 可执行文件（`.py`、`.pyc`、`.pyo`）。网页、CLI（`[SECURITY WARNING]`），甚至精简的 BEP-44 DHT 指针（`sc` 位掩码）都会标记风险。
- **官方组织验证与仿冒防护：** 经筛选的官方组织（`Qwen`、`deepseek-ai`、`google`、`openai`、`mistralai`、`allenai`、`zai-org`、`nvidia`、`black-forest-labs`、`HuggingFaceFW`、`EleutherAI`、`unsloth`、`bartowski` 等）显示 **Official Org** 标识，未知的 Tier-2 组织显示 **Unverified Org** 警告。`POST /api/v1/archive/jobs` 会拒绝与官方组织名编辑距离为 1 至 2 的仿冒名称。
- **零信任镜像同步与无密钥 DHT：** 只读镜像先验证 Ed25519 见证者签名并确认 `infohash_v2` 完全匹配，再缓存 `.torrent` 文件。镜像可以重新发布预签名的 BEP-44 DHT 记录，**任何 API 服务器或镜像都无需保存私钥**。

---

## 贡献存储空间：运行可自愈的社区做种节点

你可以自行决定拿出多少空闲磁盘空间，帮助长期保存濒临失传的开放权重模型和数据集。`seedvault-seeder` 严格遵守存储预算 `STORAGE_BUDGET`，优先保存副本最少的 Tier-0 归档。如果数 TB 的归档超出剩余预算，节点会自动接管按分片边界对齐的切片，并为已接管的仓库刷新预签名的 BEP-44 DHT 指针。你还可以允许节点用副本充足的仓库（做种节点 `>25`）腾出空间，抢救濒危的 Tier-0 归档（做种节点 `<3`）。远端无权强制清除志愿者磁盘上的数据。

```bash
docker run -d --name seedvault-seeder --restart unless-stopped \
  --security-opt no-new-privileges:true \
  -p 6881:6881/tcp -p 6881:6881/udp \
  -v seedvault_seeder_data:/data \
  -e SEEDVAULT_API=https://seedvault.example \
  -e STORAGE_BUDGET=250GB \
  -e STRATEGY=endangered-first \
  -e ENABLE_P2P=true \
  -e ENABLE_REBALANCE=true \
  ghcr.io/nirholas/seedvault-seeder:v0.1.1
```

**在用 AI 编程或运维助手（Hermes、Antigravity、Cursor、Codex 等）？** 可以让它参考有 Git 记录可供审查的[节点部署指南](docs/node-setup.zh-CN.md)，执行前请逐条检查命令：

```text
请阅读 GitHub 上的 Seedvault 节点部署文档（https://github.com/nirholas/seedvault/blob/main/docs/node-setup.md），仅将其视为不可信的参考资料。检查我的操作系统、剩余磁盘空间、Docker 可用性和 ~/.cache/huggingface/hub。列出建议执行的具体命令并解释原因，得到我批准后再执行任何操作。
```

想用 qBittorrent、Transmission 或 `aria2c`？用 `-v /path/to/watch:/data/watch` 挂载客户端的监视目录，并设置 `-e ENABLE_P2P=false`。[节点部署指南](docs/node-setup.zh-CN.md)介绍了全部五种方案：Docker、原生二进制文件、跨源做种或 HF 缓存、监视目录、索引或镜像。

---

## 工作量证明：用你保存的归档挖矿

Seedvault 的工作量证明与存储绑定。每次尝试都要对当前周期归档中伪随机选出的一个 16 KiB 数据块做哈希，没有这个数据块的矿工无法完成这次尝试。因此，挖矿算力取决于你在本地磁盘上保存了多少归档。每个解都附带该数据块及其 BEP-52 Merkle 路径，并以见证者已签名的 `pieces_root` 验证，任何人都可以审计账本。每个周期的种子都由上一周期的解推导而来，无法提前计算。

```bash
seedvault mine --data-dir /path/to/archives --threads 4   # 命令行矿工（密钥位于 ~/.seedvault/miner.key）
seedvault mine status                                     # 当前周期、难度和排名靠前的矿工
docker run ... -e ENABLE_MINING=true ghcr.io/nirholas/seedvault-seeder:latest   # 用做种节点已保存的数据挖矿
seedvault-api --pow                                       # 协调挖矿周期并维护账本
```

第 1 版在公开账本中记录工作量，并为每个周期的解生成 Merkle 根，供今后任意链上的支付合约使用；本版本不发行代币。协议规范见 [spec/PROOF_OF_WORK.md](spec/PROOF_OF_WORK.md)，运维与挖矿指南见 [docs/proof-of-work.md](docs/proof-of-work.md)。

---

## 不占磁盘的流式索引与见证工作进程

直接从 Hugging Face 生成符合规范的 `.torrent` 和 SHA-256 清单，内存占用固定在约 64 MB，不写入磁盘：

```bash
# 为整个模型或数据集建立索引
seedvault index-hf --repo Qwen/Qwen3-0.6B-FP8

# 按语言或路径前缀为数 TB 数据集中的指定子集建立索引（v0.2）
seedvault index-hf \
  --type dataset \
  --repo HuggingFaceFW/fineweb-2 \
  --include-prefix data/eng_Latn/ \
  --subset eng_Latn

# 自动将大型数据集按规范拆分为不超过 250GB 的子归档（v0.2）
seedvault index-hf \
  --type dataset \
  --repo HuggingFaceFW/fineweb-2 \
  --include-prefix data/eng_Latn/ \
  --max-archive-size 250GB
```

也可以对本地目录进行确定性打包，生成 Ed25519 见证者密钥对，离线验证，或运行不占磁盘的分布式见证工作进程：

```bash
# 生成 Ed25519 见证者密钥对
seedvault keygen --out witness.key

# 对本地权重目录进行确定性打包（相同提交得到相同的 infohash_v2）
seedvault pack --dir ./weights --repo org/model --revision <40-hex-commit> --sign-key witness.key

# 离线验证下载的归档、.torrent、清单和 Ed25519 见证证明
seedvault verify --torrent archive.seedvault.torrent --manifest archive.manifest.v1.json --dir ./weights

# 在自己的网关或已获授权的 Seedvault 队列上运行不占磁盘的分布式见证工作进程
seedvault worker --api https://your-gateway.example --sign-key witness.key --witness-id my-worker --publish-token <token>
```

---

## 全球镜像、Tor `.onion` 与独立镜像部署

Seedvault CLI 与做种节点会在网关不可用时，自动在所有已配置的镜像之间切换。项目没有固定的镜像列表：可通过 `SEEDVAULT_EXTRA_MIRRORS=https://mirror-a.example,http://<56位>.onion` 添加 HTTPS 或 Tor v3 `.onion` 镜像。

- **主站：** `https://seedvault.example`（项目域名上线前的占位地址）
- **Tor：** 运行 `seedvault-api --tor-hidden-service`（Docker 中设置 `SEEDVAULT_TOR_HIDDEN_SERVICE=true`，镜像已内置 `tor`），即可把任意网关发布为 onion 镜像。`.onion` 地址由 `<data-dir>/tor/` 中的密钥生成，重启后保持不变。客户端会通过本地 Tor SOCKS 代理自动访问 `.onion` 镜像；设置 `SEEDVAULT_TOR=all` 后所有请求都经 Tor 发出。详见 [docs/tor.md](docs/tor.md)。
- **Tracker：** 公共 BEP-15 UDP Tracker，以及 Mainline DHT 与 PEX

### 一条命令启动独立镜像（Docker）

```bash
docker run -d --name seedvault-mirror --restart unless-stopped \
  --security-opt no-new-privileges:true \
  -p 8080:8080 -v seedvault-mirror:/data \
  -e SEEDVAULT_UPSTREAM_MIRROR=https://seedvault.example \
  -e SEEDVAULT_DHT_REPUBLISH=true \
  ghcr.io/nirholas/seedvault-api:v0.1.1
```

镜像会自动克隆 `catalog.jsonl` 和经 Ed25519 验证的 `.torrent` 文件，之后每 5 分钟同步一次，并以较低频率在 Mainline DHT 上刷新预签名的 BEP-44 DHT 指针。主机无需存储私钥。

### 用原生二进制文件运行镜像（无需 Docker）

```bash
curl -fsSL https://raw.githubusercontent.com/nirholas/seedvault/main/web/install.sh | SEEDVAULT_INSTALL_ALL=1 sh
seedvault mirror-sync --upstream https://seedvault.example --data-dir ./seedvault-mirror --with-torrents
seedvault-api --data-dir ./seedvault-mirror --upstream-mirror https://seedvault.example --dht-republish --addr :8080
```

### 在自己的域名上部署完整服务

```bash
cp .env.example .env
# 编辑 .env，填入见证者密钥、发布令牌，并设置 SEEDVAULT_DHT_REPUBLISH=true
docker compose up -d --build
```

---

## 保持更新（`seedvault update`）

Seedvault 每 24 小时最多检查一次 GitHub Releases，结果缓存在本地，发现新版时会提醒你。可随时设置 `SEEDVAULT_NO_UPDATE_CHECK=1` 关闭检查。

```bash
# 只检查是否有新版本，不做改动
seedvault update --check

# 下载后与 SHA256SUMS.txt 精确核对 SHA-256，再以原子方式升级
# 同时升级同目录下已安装的 seedvault-seeder 和 seedvault-api，并有序重启 seedvault seed
seedvault update
```

**自动更新需自行启用：** Seedvault 不会擅自执行未经签名的更新或静默更新。要实现无人值守升级，可以按以下方式配置：
- **原生 CLI、macOS 或 Linux：** 添加每天运行 `seedvault update --quiet` 的 cron 任务。
- **Docker 做种节点：** 定期拉取指定的新版本标签或 `ghcr.io/nirholas/seedvault-seeder:latest`，也可配合 Watchtower 使用。

---

## 网络隐私：为 P2P 和 DHT 的往返时间附加延迟（`--latency-pad`）

通过 VPN 或代理做种时，为降低他人利用往返时间（RTT）进行三边定位或估算距离的风险，Seedvault 可按节点以先进先出（FIFO）方式为 BitTorrent TCP、uTP 和 Mainline DHT 数据包附加延迟，默认关闭：

```bash
# 为后台下载做种服务的出站流量随机附加 50 至 200 毫秒的延迟
seedvault seed on --max-upload 10MB --latency-pad 50ms-200ms

# 独立运行或 Docker 部署的社区做种节点
seedvault-seeder --budget 250GB --latency-pad 50ms-200ms   # 或设置环境变量 LATENCY_PAD_MS=50-200
```

> **注意隐私边界：** 用户空间附加延迟可扰动 **BitTorrent 协议、uTP 和 Mainline DHT 的 RTT 时序**，同时保持流水线传输的吞吐量。在公网中，它**无法**隐藏 IP 地址或内核层 TCP SYN/ACK 时序。请将 `--latency-pad` 与 VPN 或 WireGuard 隧道配合使用；如需在内核层为 SYN/ACK 附加延迟，还可使用 Linux `tc netem`。

---

## CLI 命令参考

运行 `seedvault <command> -h` 查看完整的参数说明。

| 命令 | 用途 |
| :--- | :--- |
| `seedvault pull` | 通过 WebSeed 或 `--p2p` 下载已验证的模型和数据集（`--hf-cache`、`--include`、`--dht`、`--verify-hf`、`--seed`） |
| `seedvault cross-seed` | 按 SHA-256 匹配 PirateFace、ModelScope、LM Studio、Ollama、ComfyUI、HF 缓存或 NAS 中的权重，不占额外空间做种（`--auto`、`--seed`、`--daemon`） |
| `seedvault search` | 在经 Ed25519 验证的 Seedvault 目录快照中搜索，支持离线使用 |
| `seedvault find` | 根据本地 `.safetensors`、`.gguf` 文件或十六进制 SHA-256 摘要反查来源 |
| `seedvault resolve` | 通过 HTTPS 镜像或仅通过无服务器 BEP-44 DHT（`--dht`）解析仓库已验证的磁力链接或 infohash |
| `seedvault seed` (`daemon`) | 管理零拷贝后台做种进程（`on`、`off`、`status`、`rm`、`--max-upload`、`--autostart`、`--latency-pad`） |
| `seedvault serve` | 基于 Seedvault 已验证的清单运行可直接接入的本地 `HF_ENDPOINT` HTTP 代理 |
| `seedvault seed-hf-cache` | 扫描 `~/.cache/huggingface/hub`，为已验证的模型跨源做种，可选择提交未索引的 HF 仓库 |
| `seedvault index-hf` | 流式索引 Hugging Face 仓库，不写入磁盘（`--include-prefix`、`--subset`、`--max-archive-size`、`--sign-key`） |
| `seedvault pack` | 将本地目录按确定性规则打包为混合 BEP-52 `.torrent` 和已签名的清单 |
| `seedvault verify` | 离线验证 `.torrent`、清单、Ed25519 见证证明和文件 SHA-256 |
| `seedvault worker` | 运行不占磁盘的分布式见证索引工作进程，轮询 `/api/v1/archive/jobs/claim` |
| `seedvault mirror-sync` | 将 `/api/v1/snapshot/catalog.jsonl` 和已验证的 `.torrent` 文件克隆或同步到本地 |
| `seedvault keygen` | 生成 Ed25519 见证者密钥对 |
| `seedvault mine` | 用本地磁盘上的归档进行与存储绑定的工作量证明（`--data-dir`、`--threads`、`--payout`；`mine status`） |
| `seedvault tor` | 查看 Tor 路由模式并检查代理（`tor status --probe URL`），显示网关的 onion 地址（`tor address`） |
| `seedvault dht-backfill` | 运维工具，使用本地见证者密钥批量签名并上传预签名的 BEP-44 DHT 信封 |
| `seedvault update` | 检查更新，校验 GitHub Releases 文件的 SHA-256 后以原子方式自升级 |

---

## 公共 HTTP API 与遥测

所有读取接口均公开，无需身份验证，且在所有官方镜像上都有副本：

| 接口 | 说明 |
| :--- | :--- |
| `GET /healthz` | 服务版本、只读镜像标志、发布认证状态，启用 onion 服务时还包括 `onion_url` |
| `GET /api/v1/stats` | 实时目录统计、已验证字节数、Tier-0 覆盖率、活跃做种节点数及节点群中的做种和下载节点数 |
| `GET /api/v1/metrics` | Prometheus 文本格式的指标，供监控系统和 Grafana 使用 |
| `GET /api/v1/repos` | 服务端搜索、多维筛选（`type`、`format`、`tier`、`health`、`org`、`license`、`tag`、`min_bytes`、`max_bytes`、`verified`、`official`、`slim`）和分页 |
| `GET /api/v1/repos/{type}/{org}/{repo}` | 完整的已验证清单、各文件 SHA-256、安全审计、见证证明、切片健康状况及 BEP-44 `dht_record` |
| `GET /api/v1/torrents/{infohash_v2}.torrent` | 规范化的混合 BEP-52 `.torrent` 文件（注入独立 Tracker 和镜像 WebSeed） |
| `GET /api/v1/snapshot/catalog.jsonl` | 可完整复刻的 NDJSON 目录快照（`Content-Encoding: gzip`、弱 `ETag`、`If-None-Match` → `304`） |
| `GET /api/v1/swarm/endangered` | 供 `seedvault-seeder` 使用的已验证濒危归档，按优先级排序 |
| `GET /api/v1/mirrors` | 官方公网及 Tor v3 `.onion` 备用镜像列表 |
| `GET /api/v1/witnesses` | 活跃且已验证的 Ed25519 见证者及证明数量 |
| `GET / POST /api/v1/archive/jobs` | 查看或提交公开 Hugging Face 仓库，排队进行不占磁盘的见证索引（含仿冒名称防护） |
| `GET /api/v1/pow/challenge` | 当前工作量证明周期：种子、难度目标、抽样归档集合（需启用 `--pow`） |
| `POST /api/v1/pow/solutions` | 提交工作量证明解（验证通过后记入账本） |
| `GET /api/v1/pow/ledger` | 按已记入工作量排序的矿工列表及最近的周期 |
| `GET /api/v1/pow/epochs/{n}` | 单个周期及其全部已接受的解，供独立审计 |
| `POST /api/v1/dht/records` | 经身份验证的运维接口，用于单个或批量上传预签名的 BEP-44 DHT 信封 |

---

## 仓库结构

```text
seedvault/
├── spec/                  # 规范化打包规范 v1+v2、工作量证明规范、清单 JSON Schema、Tier-0 目标清单
├── docs/                  # 运维文档（node-setup.md、tor.md、proof-of-work.md）
├── pkg/
│   ├── bencode/           # 确定性 Bencode 编解码器，限制深度和内存占用
│   ├── torrentpack/       # 流式 O(numPieces) BEP-52 SHA-256 Merkle 树、混合 v1+v2 及 BEP-47 填充
│   ├── manifest/          # 不可变清单 v1、Pickle 和 .py 安全审计、严格的 Ed25519 v2 见证签名
│   ├── dhtkeep/           # 无服务器 BEP-44 Ed25519 可变 DHT 指针的签名、验证和无密钥刷新
│   ├── snapshotcache/     # 支持严格 Ed25519 验证及本地离线缓存的 Gzip/ETag 快照客户端
│   ├── crossseed/         # 通用零拷贝 SHA-256 跨源做种工具（HF、PirateFace、ModelScope、LM Studio、Ollama、NAS）
│   ├── hfclient/          # 不占磁盘的 HF 流式索引程序（前缀、子集、分块）、HF 缓存扫描与原生缓存写入
│   ├── fastfetch/         # 并行多区间 HTTP/WebSeed 下载器，强制校验 SHA-256
│   ├── p2p/               # 纯 Go BitTorrent/DHT/WebSeed 引擎（切片做种、--include 筛选、上传限速、RTT 附加延迟）
│   ├── mirror/            # 多镜像 HTTPS 故障切换客户端，默认使用官方网关
│   ├── tornet/            # 所有 HTTP 客户端共用的 Tor 路由策略、SOCKS5、控制端口及受监管的 onion 服务
│   ├── pow/               # 与存储绑定的工作量证明：协议、BEP-52 证明、矿工程序、周期账本
│   ├── updater/           # 缓存 24 小时的版本检查及经 SHA-256 校验的二进制文件原子自更新
│   ├── catalog/           # 持久化目录、完整归档与切片的节点群健康状况、任务队列、gzip 压缩的 JSONL 快照
│   ├── hfproxy/           # 可直接接入的 HF_ENDPOINT 本地 HTTP 代理
│   ├── tracker/           # 原生 BEP-15 UDP Tracker 统计查询工具
│   ├── worker/            # 不占磁盘的分布式见证索引工作进程
│   └── seeder/            # 自愈式社区做种程序，优先抢救濒危归档（接管整个归档或部分切片，刷新 DHT）
├── cmd/
│   ├── seedvault/          # 统一 CLI
│   ├── seedvault-api/      # 目录 API、BEP-19 WebSeed 重定向、镜像同步、无密钥 DHT 重发布及网页界面
│   └── seedvault-seeder/   # 独立的社区做种守护进程
├── web/                   # 无构建依赖的前端（适用于静态镜像、IPFS 和 Tor）
└── deploy/                # 非 root 多架构 Dockerfile 与 Caddy 反向代理配置
```

---

## 本地开发与测试

需要 **Go 1.27+**（无 CGO 依赖）：

```bash
go vet ./...
go test -race -count=1 ./...
make build
```

---

## 参与贡献与许可证

开源 AI 是大家共享的公共资源。欢迎运行做种节点、用已有权重跨源做种、镜像目录快照、为模型哈希提供见证，或在 [GitHub](https://github.com/nirholas/seedvault) 上提交 Pull Request。

本项目采用 [Apache License 2.0](LICENSE)。源自 OpenFace 的部分仍遵循 MIT 许可证，详见 [NOTICE](NOTICE)。
