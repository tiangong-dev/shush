# shush 🤫

A Go library for caching secrets in memory via Unix domain sockets. Secrets never touch the filesystem — they live only in a background agent process, protected by peer UID verification and automatic TTL expiry.

## Features

- **Memory-only** — secrets are never written to disk
- **Unix socket IPC** — fast, local-only communication
- **Peer UID verification** — only the same OS user can access the agent (Linux & macOS)
- **TTL expiry** — secrets automatically expire after a configurable duration
- **Secure wipe** — secret buffers are zeroed after use
- **One-time tokens** — register secrets with limited use count (ideal for askpass helpers)
- **Auto-start** — agent process launches on demand

## Install

```bash
go get github.com/tiangong-dev/shush
```

## Usage

### Start the agent (in your CLI tool)

```go
// Start agent server (blocks)
shush.Serve("/tmp/my-agent.sock", os.Stderr)
```

### Client — cache & retrieve secrets

```go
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
// Register a token with 2 allowed uses
token, cleanup, err := shush.RegisterToken("/tmp/my-agent.sock", "password123", 30*time.Second, 2)
defer cleanup()

// Consume (from another process)
secret, err := shush.ResolveToken("/tmp/my-agent.sock", token)
```

### Utilities

```go
shush.Ping(socketPath)   // check if agent is running
shush.Stop(socketPath)   // stop the agent
shush.Wipe(secretBytes)  // zero out a byte slice
```

## Security

- Agent listens on a Unix socket with `0600` permissions
- Every connection is verified via `SO_PEERCRED` (Linux) / `LOCAL_PEERCRED` (macOS) to ensure same-UID access
- Secrets are wiped from memory on expiry, clear, or agent shutdown
- No secrets are ever logged or written to disk

## License

[Unlicense](LICENSE)
