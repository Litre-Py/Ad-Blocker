# AI-Powered DNS Ad Blocker

一个基于 AI 的本地 DNS 广告服务，用于识别和拦截局域网中的广告域名和 IP。

## 功能特性

- 🚫 **广告拦截**: 自动拦截已知广告域名和 IP
- 🤖 **AI 智能识别**: 使用 Ollama (本地 LLM) 实时识别可疑广告域名
- ⚡ **高性能缓存**: DNS 查询结果缓存，提升响应速度
- 📊 **实时统计**: 监控查询量、拦截率等关键指标
- 🔄 **自动更新**: 定期从多个源更新拦截列表
- 🌐 **双协议支持**: 同时支持 UDP 和 TCP DNS 查询
- 🔒 **隐私保护**: 本地运行 AI 模型，无需上传数据到云端

## 快速开始

### 1. 安装依赖

```bash
pip install dnspython ollama aiohttp
```

### 2. 配置环境变量

```bash
# DNS 服务配置
export DNS_PORT=5353              # DNS 监听端口 (默认 5353，无需 root)
export DNS_HOST=0.0.0.0           # 监听地址
export UPSTREAM_DNS=8.8.8.8,8.8.4.4  # 上游 DNS 服务器

# AI 配置 (可选，但推荐)
export OLLAMA_MODEL=qwen2.5:latest   # Ollama 模型名称（可改为 qwen3:8b 等）
export OLLAMA_HOST=http://localhost:11434  # Ollama 服务地址

# 其他配置
export CACHE_TTL=300              # DNS 缓存时间 (秒)
export AI_CACHE_TTL=3600          # AI 决策缓存时间 (秒)
export LOG_LEVEL=INFO             # 日志级别
```

**前置要求**: 确保 Ollama 已安装并运行：
```bash
# 安装 Ollama (Linux/Mac)
curl -fsSL https://ollama.com/install.sh | sh

# 拉取 Qwen 模型（推荐 qwen2.5:latest 或 qwen3:8b）
ollama pull qwen2.5:latest

# 启动 Ollama 服务
ollama serve
```

### 3. 运行服务

```bash
python dns_adblocker.py
```

### 4. 配置客户端

将你的设备或路由器的 DNS 服务器设置为：
```
<服务器IP>:5353
```

**注意**: 如果要使用标准 DNS 端口 53，需要 root 权限：
```bash
sudo DNS_PORT=53 python dns_adblocker.py
```

## 测试

使用 `dig` 命令测试 DNS 服务：

```bash
# 测试正常域名解析
dig @localhost -p 5353 example.com

# 测试广告域名拦截
dig @localhost -p 5353 ad.example.com
```

## 工作原理

### 1. 查询处理流程

```
DNS 查询 → 检查缓存 → 检查黑名单 → 模式匹配 → AI 分析 → 上游解析
    ↓         ↓          ↓          ↓         ↓         ↓
  记录统计   返回缓存   返回 NXDOMAIN  可疑？   是广告？  正常解析
```

### 2. AI 识别机制

- **触发条件**: 域名匹配可疑模式（如包含 ad、track、analytics 等）
- **AI 分析**: 调用本地 Ollama LLM 判断是否为广告/追踪域名
- **自动学习**: AI 决策会被缓存并持久化，避免重复查询
- **动态更新**: 确认的广告域名会自动加入黑名单
- **隐私保护**: 所有 AI 推理在本地完成，无需联网

### 3. 黑名单来源

- 本地文件 (`blocklist.txt`)
- StevenBlack hosts 项目
- AdGuard Home 列表
- AI 自动识别的新域名

## 配置文件

所有配置都可以通过环境变量自定义：

| 变量名 | 默认值 | 说明 |
|--------|--------|------|
| `DNS_PORT` | 5353 | DNS 服务监听端口 |
| `DNS_HOST` | 0.0.0.0 | 监听地址 |
| `UPSTREAM_DNS` | 8.8.8.8,8.8.4.4 | 上游 DNS 服务器列表 |
| `OLLAMA_MODEL` | qwen2.5:latest | Ollama 模型名称（推荐 Qwen 系列） |
| `OLLAMA_HOST` | http://localhost:11434 | Ollama 服务地址 |
| `CACHE_TTL` | 300 | DNS 缓存时间 (秒) |
| `AI_CACHE_TTL` | 3600 | AI 决策缓存时间 (秒) |
| `BLOCKLIST_FILE` | blocklist.txt | 本地黑名单文件 |
| `AI_DECISIONS_FILE` | ai_decisions.json | AI 决策缓存文件 |
| `LOG_LEVEL` | INFO | 日志级别 |

## 输出示例

```
2024-01-01 12:00:00 - INFO - ============================================================
2024-01-01 12:00:00 - INFO - AI-Powered DNS Ad Blocker
2024-01-01 12:00:00 - INFO - ============================================================
2024-01-01 12:00:00 - INFO - Configuration:
2024-01-01 12:00:00 - INFO -   DNS Port: 5353
2024-01-01 12:00:00 - INFO -   DNS Host: 0.0.0.0
2024-01-01 12:00:00 - INFO -   Upstream DNS: ['8.8.8.8', '8.8.4.4']
2024-01-01 12:00:00 - INFO -   AI Model: qwen2.5:latest (Ollama)
2024-01-01 12:00:00 - INFO -   Ollama Host: http://localhost:11434
2024-01-01 12:00:00 - INFO - ============================================================
2024-01-01 12:00:01 - INFO - Loading blocklists...
2024-01-01 12:00:05 - INFO - Successfully fetched blocklist from https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts
2024-01-01 12:00:08 - INFO - Loaded 125000 domains and 0 IPs from blocklist
2024-01-01 12:00:08 - INFO - DNS server running on 0.0.0.0:5353 (UDP)
2024-01-01 12:00:08 - INFO - DNS server running on 0.0.0.0:5353 (TCP)
2024-01-01 12:00:08 - INFO - 
Setup complete! Configure your devices to use this DNS server:
2024-01-01 12:00:08 - INFO -   DNS Server: <server-ip>:5353
2024-01-01 12:00:08 - INFO - 
To test: dig @localhost -p 5353 example.com
2024-01-01 12:00:08 - INFO - ============================================================
```

## 统计信息

每分钟会自动输出统计信息：

```
=== DNS Stats ===
total_queries: 1523
blocked_queries: 342
ai_checked: 45
cache_hits: 891
block_rate: 22.45%
uptime: 1:23:45.123456
Blocklist size: 125045 domains
AI decisions cached: 45
```

## 局域网部署建议

### 在路由器上部署

1. 如果路由器支持 Docker，使用 Docker 部署
2. 或者在连接到路由器的设备上运行
3. 在路由器管理界面设置 DNS 服务器为该设备 IP

### Docker 部署 (推荐)

创建 `docker-compose.yml`:

```yaml
version: '3'
services:
  dns-adblocker:
    image: python:3.12-slim
    working_dir: /app
    volumes:
      - ./:/app
      - dns_data:/data
    environment:
      - DNS_PORT=53
      - DNS_HOST=0.0.0.0
      - UPSTREAM_DNS=8.8.8.8,8.8.4.4
      - OLLAMA_MODEL=qwen2.5:latest
      - OLLAMA_HOST=http://host.docker.internal:11434
      - BLOCKLIST_FILE=/data/blocklist.txt
      - AI_DECISIONS_FILE=/data/ai_decisions.json
    ports:
      - "53:53/udp"
      - "53:53/tcp"
    restart: unless-stopped
    command: >
      bash -c "pip install dnspython ollama aiohttp && python dns_adblocker.py"

volumes:
  dns_data:
```

运行：
```bash
docker-compose up -d
```

## 注意事项

1. **端口权限**: 使用端口 53 需要 root/Administrator 权限
2. **Ollama 要求**: 确保 Ollama 已安装并运行，且模型已下载
3. **网络延迟**: AI 查询会增加首次查询延迟（已缓存后无影响）
4. **误拦截**: AI 可能误判，建议初期使用较高端口测试
5. **IPv6**: 当前版本主要支持 IPv4，IPv6 支持有限
6. **资源占用**: 本地 LLM 会消耗一定的 CPU/内存资源

## 故障排除

### 问题：无法启动服务

- 检查端口是否被占用：`netstat -ulnp | grep :5353`
- 尝试使用其他端口：`export DNS_PORT=5354`

### 问题：AI 功能不工作

- 检查 Ollama 服务是否运行：`curl http://localhost:11434/api/tags`
- 确认模型已下载：`ollama list`
- 检查环境变量 `OLLAMA_HOST` 是否正确配置
- 查看日志中的具体错误信息

### 问题：拦截效果不佳

- 等待 AI 学习和积累更多决策
- 手动添加已知广告域名到 `blocklist.txt`
- 调整可疑模式匹配规则

## 许可证

MIT License

## 贡献

欢迎提交 Issue 和 Pull Request！
