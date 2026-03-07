# shush 🤫

[中文](README.zh-CN.md)

An in-memory secret cache agent for CLI tools, accessible via Unix domain sockets. Secrets never touch the filesystem — they live only in a background agent process, protected by peer UID verification and automatic TTL expiry.

Use it as a **Go library** or as a **standalone CLI**.

## Features

- **Memory-only** — secrets are never written to disk
- **Unix socket IPC** — fast, local-only communication
- **Peer UID verification** — only the same OS user can access the agent (Linux & macOS)
- **TTL expiry** — secrets automatically expire after a configurable duration
- **Secure wipe** — secret buffers are zeroed after use
- **One-time tokens** — register secrets with limited use count (ideal for askpass-style helpers)
- **Auto-start** — agent process launches on demand
- **Dual interface** — use as a Go library or a CLI tool

## Install

### Go library

```bash
go get github.com/tiangong-dev/shush
```

### CLI (Go)

```bash
go install github.com/tiangong-dev/shush/cmd/shush@latest
```

### CLI (Homebrew)

The release pipeline automatically updates `Formula/shush.rb`.

```bash
brew tap tiangong-dev/shush https://github.com/tiangong-dev/shush
brew install tiangong-dev/shush/shush
```

Upgrade:

```bash
brew update
brew upgrade shush
```

## CLI Usage

### Agent lifecycle

```bash
shush serve  [--socket <path>]   # run agent in foreground
shush start  [--socket <path>]   # start agent in background
shush stop   [--socket <path>]   # stop agent
shush status [--socket <path>]   # check if agent is running
shush ping   [--socket <path>]   # alias for status
shush version                    # print version
```

### Secret management

```bash
# Store secret (from stdin or --secret)
echo "my-secret" | shush set <key> [--ttl 10m] [--socket <path>]
shush set <key> --secret "my-secret"

# Retrieve secret
shush get <key>

# Clear secret
shush clear <key>

# Clear all cached secrets and tokens
shush clear-all
```

### One-time tokens

```bash
# Create token (secret from stdin)
echo "password" | shush token create [--ttl 2m] [--max-uses 8]

# Create token bound to specific process instance
echo "password" | shush token create --bind-pid <pid> --bind-process-start-time <startTicks>

# Bind to parent or ancestor process (good for askpass helper flows)
echo "password" | shush token create --bind-parent-pid <pid>
echo "password" | shush token create --bind-ancestor-pid <pid>

# Bind to resolver executable (full path or basename)
echo "password" | shush token create --bind-executable onessh

# Single-use + short-lived template
echo "password" | shush token create --single-use-short

# Resolve token and print secret
shush token resolve <token>
```

### Utilities

```bash
shush socket   # print socket path
shush env      # print export SHUSH_SOCKET=... for eval
shush help     # show help
```

### Run command with secret

```bash
# Run command with secret in SHUSH_SECRET env var
shush run <key> -- <command> [args...]

# Custom env var name
shush run <key> --env MY_PASS -- myapp
```

Default socket: `~/.config/shush/agent.sock` (override with `--socket` or `SHUSH_SOCKET` env var).

## Go Library Usage

### Cache & retrieve secrets

```go
import "github.com/tiangong-dev/shush"

client := shush.NewClient("/tmp/my-agent.sock", "my-app-key", 10*time.Minute)

// Store
client.Set([]byte("my-secret"))

// Retrieve
secret, found, err := client.Get()
if found {
    defer shush.Wipe(secret)
    // use secret
}

// Clear
client.Clear()
```

### Custom client timeouts

```go
client := shush.NewClientWithOptions(socketPath, "my-app-key", 10*time.Minute, shush.ClientOptions{
    DialTimeout:          500 * time.Millisecond,
    RequestTimeout:       3 * time.Second,
    StartupTimeout:       2 * time.Second,
    StartupProbeInterval: 50 * time.Millisecond,
})
```

### One-time tokens

```go
// Register a token with 2 allowed uses and 30s TTL
token, cleanup, err := shush.RegisterToken("/tmp/my-agent.sock", "password123", 30*time.Second, 2)
defer cleanup()

// Consume from another process
secret, err := shush.ResolveToken("/tmp/my-agent.sock", token)

// Register a token bound to a specific process instance
opts, _ := shush.NewPIDBoundTokenOptions(sshPID, 15*time.Second, 1)
token2, cleanup2, err := shush.RegisterTokenWithOptions("/tmp/my-agent.sock", "password123", opts)
defer cleanup2()

// Bind to parent or ancestor PID for helper-process resolve flows
parentBound := shush.NewParentPIDBoundTokenOptions(onesshPID, 15*time.Second, 1)
token3, cleanup3, err := shush.RegisterTokenWithOptions("/tmp/my-agent.sock", "password123", parentBound)
defer cleanup3()

ancestorBound := shush.NewAncestorPIDBoundTokenOptions(onesshPID, 15*time.Second, 1)
token4, cleanup4, err := shush.RegisterTokenWithOptions("/tmp/my-agent.sock", "password123", ancestorBound)
defer cleanup4()

// Bind by executable name or full path
exeBound := shush.NewExecutableBoundTokenOptions("onessh", 15*time.Second, 1)
token5, cleanup5, err := shush.RegisterTokenWithOptions("/tmp/my-agent.sock", "password123", exeBound)
defer cleanup5()

// Or start from a secure single-use short-lived template
short := shush.NewShortLivedSingleUseTokenOptions()
token6, cleanup6, err := shush.RegisterTokenWithOptions("/tmp/my-agent.sock", "password123", short)
defer cleanup6()
```

### Embed in your own CLI

If you're building a CLI tool (like [onessh](https://github.com/tiangong-dev/onessh)), you can embed the agent server and customize the auto-start command:

```go
// In your "myapp agent serve" handler:
shush.Serve(socketPath, os.Stderr)

// Configure client to auto-start via your own binary:
client := shush.NewClient(socketPath, "myapp-key", 10*time.Minute)
client.ServeArgs = []string{"myapp", "agent", "serve", "--socket"}
```

### Utilities

```go
shush.Ping(socketPath)              // check if agent is running
shush.Stop(socketPath)              // stop the agent
shush.StartProcess(socketPath, nil) // start agent in background
shush.ResolveSocketPath(os.Args[1:])// resolve socket from flag/env/default
shush.DefaultSocketPath()           // return default socket path
shush.ResolveSocketPathWithOptions(os.Args[1:], shush.SocketPathResolveOptions{
    EnvKeys:     []string{"ONESSH_SOCKET", "SHUSH_SOCKET"},
    DefaultPath: "/tmp/onessh-agent.sock",
}) // app-aware resolver with custom env/default
shush.Wipe(secretBytes)             // zero out a byte slice
```

## Security

| Mechanism | Detail |
|---|---|
| Socket permissions | `0600` — owner-only access |
| Peer UID check | `SO_PEERCRED` (Linux) / `LOCAL_PEERCRED` (macOS) |
| Memory safety | Secrets zeroed on expiry, clear, and shutdown |
| No disk I/O | Nothing is logged or persisted |
| Token limits | One-time tokens with TTL + max use count |

## Automated Release (GitHub Actions)

This repository includes a `release` workflow:

- Trigger: push tag `v*` (for example: `v0.1.0`)
- Actions:
  - Build multi-platform binaries (Linux/macOS/Windows, amd64/arm64)
  - Create GitHub Release and checksums automatically
  - Update Homebrew formula (`Formula/shush.rb`) automatically

Release example:

```bash
git tag v0.1.0
git push origin v0.1.0
```

Before first release, ensure `Actions > Workflow permissions` is set to **Read and write permissions**.

## License

[Unlicense](LICENSE)
