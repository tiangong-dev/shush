# shush 🤫

[English](README.md)

一个基于 Unix domain socket 的内存密钥缓存 agent，专为 CLI 工具设计。密钥永不落盘——仅存在于后台 agent 进程的内存中，通过 peer UID 校验和 TTL 自动过期机制保护。

支持作为 **Go 库** 或 **独立 CLI 工具** 使用。

## 特性

- **纯内存** — 密钥永不写入磁盘
- **Unix socket IPC** — 快速、仅本地通信
- **Peer UID 校验** — 仅同一 OS 用户可访问 agent（Linux & macOS）
- **TTL 过期** — 密钥在指定时间后自动失效
- **安全清零** — 密钥缓冲区使用后立即清零
- **一次性 Token** — 注册带使用次数限制的密钥（适用于 askpass 场景）
- **可选 capability 令牌** — 开启后每次请求都必须携带令牌
- **自动启动** — agent 进程按需拉起
- **双接口** — Go 库和 CLI 工具两种使用方式

## 安装

### Go 库

```bash
go get github.com/tiangong-dev/shush
```

### CLI（Go）

```bash
go install github.com/tiangong-dev/shush/cmd/shush@latest
```

### CLI（Homebrew）

发布流水线会自动更新 `Formula/shush.rb`。

```bash
brew tap tiangong-dev/shush https://github.com/tiangong-dev/shush
brew install tiangong-dev/shush/shush
```

升级：

```bash
brew update
brew upgrade shush
```

## CLI 使用

### Agent 生命周期

```bash
shush serve  [--socket <path>] [--capability <token>]   # 前台运行 agent
shush start  [--socket <path>] [--capability <token>]   # 后台启动 agent
shush stop   [--socket <path>] [--capability <token>]   # 停止 agent
shush status [--socket <path>] [--capability <token>]   # 查看 agent 状态
shush ping   [--socket <path>] [--capability <token>]   # status 的别名
shush version                                            # 查看版本
```

### 密钥管理

```bash
# 存储密钥（从 stdin 或 --secret）
echo "my-secret" | shush set <key> [--ttl 10m] [--socket <path>] [--capability <token>]
shush set <key> --secret "my-secret" [--capability <token>]

# 读取密钥
shush get <key> [--capability <token>]

# 清除密钥
shush clear <key> [--capability <token>]
```

### 一次性 Token

```bash
# 创建 token（密钥从 stdin 读取）
echo "password" | shush token create [--ttl 2m] [--max-uses 8] [--capability <token>]

# 解析 token 并输出密钥
shush token resolve <token> [--capability <token>]
```

默认 socket 路径：`~/.config/shush/agent.sock`（可通过 `--socket` 参数或 `SHUSH_SOCKET` 环境变量覆盖）。  
capability 来源：`--capability` / `--cap` 参数或 `SHUSH_CAPABILITY` 环境变量。

## Go 库使用

### 缓存与读取密钥

```go
import "github.com/tiangong-dev/shush"

client := shush.NewClient("/tmp/my-agent.sock", "my-app-key", 10*time.Minute)
client.Capability = "my-session-capability" // 可选

// 存储
client.Set([]byte("my-secret"))

// 读取
secret, found, err := client.Get()
if found {
    defer shush.Wipe(secret)
    // 使用 secret
}

// 清除
client.Clear()
```

### 一次性 Token

```go
// 注册一个允许使用 2 次、30 秒过期的 token
token, cleanup, err := shush.RegisterToken("/tmp/my-agent.sock", "password123", 30*time.Second, 2)
defer cleanup()

// 从另一个进程消费
secret, err := shush.ResolveToken("/tmp/my-agent.sock", token)
```

### 嵌入你自己的 CLI 工具

如果你在构建 CLI 工具（如 [onessh](https://github.com/tiangong-dev/onessh)），可以嵌入 agent 服务并自定义自启动命令：

```go
// 在你的 "myapp agent serve" 命令处理中：
shush.Serve(socketPath, os.Stderr)

// 配置 client 通过你自己的二进制文件自启动：
client := shush.NewClient(socketPath, "myapp-key", 10*time.Minute)
client.ServeArgs = []string{"myapp", "agent", "serve", "--socket"}
```

### 工具函数

```go
shush.Ping(socketPath)               // 检查 agent 是否运行
shush.Stop(socketPath)               // 停止 agent
shush.StartProcess(socketPath, nil)  // 后台启动 agent
shush.ResolveSocketPath(os.Args[1:]) // 按 flag/env/default 解析 socket
shush.ResolveCapability(os.Args[1:]) // 按 flag/env 解析 capability
shush.DefaultSocketPath()            // 获取默认 socket 路径
shush.Wipe(secretBytes)              // 对字节切片做清零
```

## 安全机制

| 机制 | 说明 |
|---|---|
| Socket 权限 | `0600` — 仅所有者可访问 |
| Peer UID 校验 | `SO_PEERCRED`（Linux）/ `LOCAL_PEERCRED`（macOS）|
| Capability 令牌（可选） | 每次请求都必须携带共享令牌 |
| 内存安全 | 密钥在过期、清除、关闭时立即清零 |
| 无磁盘 I/O | 不记录日志、不持久化任何数据 |
| Token 限制 | 一次性 token，支持 TTL + 最大使用次数 |

## 自动发布（GitHub Actions）

仓库已配置 `release` workflow：

- 触发条件：推送 tag `v*`（例如：`v0.1.0`）
- 自动执行：
  - 构建多平台二进制（Linux/macOS/Windows, amd64/arm64）
  - 自动创建 GitHub Release 与 checksums
  - 自动更新 Homebrew Formula（`Formula/shush.rb`）

发布示例：

```bash
git tag v0.1.0
git push origin v0.1.0
```

首次发布前请确认仓库设置 `Actions > Workflow permissions` 为 **Read and write permissions**，否则公式回写会失败。

## 许可证

[Unlicense](LICENSE)
