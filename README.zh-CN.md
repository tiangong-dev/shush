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
shush serve  [--socket <path>]   # 前台运行 agent
shush start  [--socket <path>]   # 后台启动 agent
shush stop   [--socket <path>]   # 停止 agent
shush status [--socket <path>]   # 查看 agent 状态
shush ping   [--socket <path>]   # status 的别名
shush version                    # 查看版本
```

### 密钥管理

```bash
# 存储密钥（从 stdin 或 --secret）
echo "my-secret" | shush set <key> [--ttl 10m] [--socket <path>]
shush set <key> --secret "my-secret"

# 读取密钥
shush get <key>

# 清除密钥
shush clear <key>

# 清除所有缓存的密钥和 token
shush clear-all
```

### 一次性 Token

```bash
# 创建 token（密钥从 stdin 读取）
echo "password" | shush token create [--ttl 2m] [--max-uses 8]

# 创建绑定到指定进程实例的 token
echo "password" | shush token create --bind-pid <pid> --bind-process-start-time <startTicks>

# 绑定到父进程或祖先进程（适合 askpass helper 链路）
echo "password" | shush token create --bind-parent-pid <pid>
echo "password" | shush token create --bind-ancestor-pid <pid>

# 绑定到解析进程可执行文件（完整路径或 basename）
echo "password" | shush token create --bind-executable onessh

# 使用“单次 + 短 TTL”模板
echo "password" | shush token create --single-use-short

# 解析 token 并输出密钥
shush token resolve <token>
```

### 工具命令

```bash
shush socket   # 打印 socket 路径
shush env      # 输出 export SHUSH_SOCKET=... 供 eval 使用
shush help     # 显示帮助
```

### 使用密钥运行命令

```bash
# 以 SHUSH_SECRET 环境变量传递密钥运行命令
shush run <key> -- <command> [args...]

# 自定义环境变量名
shush run <key> --env MY_PASS -- myapp
```

默认 socket 路径：`~/.config/shush/agent.sock`（可通过 `--socket` 参数或 `SHUSH_SOCKET` 环境变量覆盖）。

## Go 库使用

### 缓存与读取密钥

```go
import "github.com/tiangong-dev/shush"

client := shush.NewClient("/tmp/my-agent.sock", "my-app-key", 10*time.Minute)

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

### 自定义客户端超时

```go
client := shush.NewClientWithOptions(socketPath, "my-app-key", 10*time.Minute, shush.ClientOptions{
    DialTimeout:          500 * time.Millisecond,
    RequestTimeout:       3 * time.Second,
    StartupTimeout:       2 * time.Second,
    StartupProbeInterval: 50 * time.Millisecond,
})
```

### 一次性 Token

```go
// 注册一个允许使用 2 次、30 秒过期的 token
token, cleanup, err := shush.RegisterToken("/tmp/my-agent.sock", "password123", 30*time.Second, 2)
defer cleanup()

// 从另一个进程消费
secret, err := shush.ResolveToken("/tmp/my-agent.sock", token)

// 注册一个绑定到指定进程实例的 token
opts, _ := shush.NewPIDBoundTokenOptions(sshPID, 15*time.Second, 1)
token2, cleanup2, err := shush.RegisterTokenWithOptions("/tmp/my-agent.sock", "password123", opts)
defer cleanup2()

// 对 helper 进程解析链路，可绑定父进程或祖先进程 PID
parentBound := shush.NewParentPIDBoundTokenOptions(onesshPID, 15*time.Second, 1)
token3, cleanup3, err := shush.RegisterTokenWithOptions("/tmp/my-agent.sock", "password123", parentBound)
defer cleanup3()

ancestorBound := shush.NewAncestorPIDBoundTokenOptions(onesshPID, 15*time.Second, 1)
token4, cleanup4, err := shush.RegisterTokenWithOptions("/tmp/my-agent.sock", "password123", ancestorBound)
defer cleanup4()

// 按可执行文件名或完整路径绑定
exeBound := shush.NewExecutableBoundTokenOptions("onessh", 15*time.Second, 1)
token5, cleanup5, err := shush.RegisterTokenWithOptions("/tmp/my-agent.sock", "password123", exeBound)
defer cleanup5()

// 或从“单次 + 短 TTL”模板开始
short := shush.NewShortLivedSingleUseTokenOptions()
token6, cleanup6, err := shush.RegisterTokenWithOptions("/tmp/my-agent.sock", "password123", short)
defer cleanup6()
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
shush.DefaultSocketPath()            // 获取默认 socket 路径
shush.ResolveSocketPathWithOptions(os.Args[1:], shush.SocketPathResolveOptions{
    EnvKeys:     []string{"ONESSH_SOCKET", "SHUSH_SOCKET"},
    DefaultPath: "/tmp/onessh-agent.sock",
}) // 自定义 env/default 的 app-aware 解析
shush.Wipe(secretBytes)              // 对字节切片做清零
```

## 安全机制

| 机制 | 说明 |
|---|---|
| Socket 权限 | `0600` — 仅所有者可访问 |
| Peer UID 校验 | `SO_PEERCRED`（Linux）/ `LOCAL_PEERCRED`（macOS）|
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
