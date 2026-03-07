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

### CLI

```bash
go install github.com/tiangong-dev/shush/cmd/shush@latest
```

## CLI Usage

```bash
shush serve  [--socket <path>]   # run agent in foreground
shush start  [--socket <path>]   # start agent in background
shush stop   [--socket <path>]   # stop agent
shush status [--socket <path>]   # check if agent is running
shush version                    # print version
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

### One-time tokens

```go
// Register a token with 2 allowed uses and 30s TTL
token, cleanup, err := shush.RegisterToken("/tmp/my-agent.sock", "password123", 30*time.Second, 2)
defer cleanup()

// Consume from another process
secret, err := shush.ResolveToken("/tmp/my-agent.sock", token)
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

## License

[Unlicense](LICENSE)
