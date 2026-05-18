package shush

import (
	"fmt"
	"os"
	"os/exec"
	"strings"
	"time"
)

// Ping checks if an agent is running at the given socket path.
func Ping(socketPath string) error {
	return PingWithCapability(socketPath, ResolveCapability(nil))
}

// PingWithCapability checks if an agent is running with the provided capability.
func PingWithCapability(socketPath, capability string) error {
	_, err := newAgentClient(socketPath, capability).do(request{Action: actionPing})
	return err
}

// Stop requests the agent to shut down.
func Stop(socketPath string) error {
	return StopWithCapability(socketPath, ResolveCapability(nil))
}

// StopWithCapability requests the agent to shut down with the provided capability.
func StopWithCapability(socketPath, capability string) error {
	_, err := newAgentClient(socketPath, capability).do(request{Action: actionStop})
	return err
}

// ClearAll removes all cached secrets and tokens from the agent.
func ClearAll(socketPath string) error {
	return ClearAllWithCapability(socketPath, ResolveCapability(nil))
}

// ClearAllWithCapability removes all cached secrets and tokens using the
// provided capability.
func ClearAllWithCapability(socketPath, capability string) error {
	client := newAgentClient(socketPath, capability)
	if _, err := client.do(request{Action: actionClear}); err != nil {
		return err
	}
	_, err := client.do(request{Action: actionClearToken})
	return err
}

// ClearPrefix removes all cached secrets whose keys start with the prefix.
func ClearPrefix(socketPath, prefix string) error {
	return ClearPrefixWithCapability(socketPath, prefix, ResolveCapability(nil))
}

// ClearPrefixWithCapability removes cached secrets by prefix using the
// provided capability.
func ClearPrefixWithCapability(socketPath, prefix, capability string) error {
	return newAgentClient(socketPath, capability).ClearPrefix(prefix)
}

// ClearByKeyPattern removes all cached secrets matching the glob pattern.
func ClearByKeyPattern(socketPath, pattern string) error {
	return ClearByKeyPatternWithCapability(socketPath, pattern, ResolveCapability(nil))
}

// ClearByKeyPatternWithCapability removes cached secrets by glob pattern
// using the provided capability.
func ClearByKeyPatternWithCapability(socketPath, pattern, capability string) error {
	return newAgentClient(socketPath, capability).ClearByKeyPattern(pattern)
}

// newAgentClient builds a Client used for one-shot agent control calls.
func newAgentClient(socketPath, capability string) *Client {
	return &Client{SocketPath: socketPath, Capability: capability}
}

// StartProcess starts an agent server in a background process.
// serveArgs specifies the full command and arguments (the socket path is appended).
// If serveArgs is nil, defaults to [os.Executable(), "serve", "--socket"].
func StartProcess(socketPath string, serveArgs []string) error {
	return StartProcessWithCapability(socketPath, serveArgs, ResolveCapability(nil))
}

// StartProcessWithCapability starts an agent and configures capability protection.
func StartProcessWithCapability(socketPath string, serveArgs []string, capability string) error {
	return startProcess(socketPath, serveArgs, capability)
}

const (
	agentStartupAttempts = 40
	agentStartupInterval = 25 * time.Millisecond
)

func startProcess(socketPath string, serveArgs []string, capability string) error {
	capability = strings.TrimSpace(capability)
	if err := PingWithCapability(socketPath, capability); err == nil {
		return nil
	} else if isCapabilityAuthError(err) {
		return err
	}

	if err := spawnAgentProcess(socketPath, serveArgs, capability); err != nil {
		return err
	}
	return waitForAgentReady(socketPath, capability)
}

func spawnAgentProcess(socketPath string, serveArgs []string, capability string) error {
	if len(serveArgs) == 0 {
		exePath, err := os.Executable()
		if err != nil {
			return fmt.Errorf("resolve executable path: %w", err)
		}
		serveArgs = []string{exePath, "serve", "--socket"}
	}

	args := append(serveArgs[1:], socketPath)
	cmd := exec.Command(serveArgs[0], args...)
	cmd.Stdin = nil
	cmd.Stdout = nil
	cmd.Stderr = nil
	if capability != "" {
		cmd.Env = withCapabilityEnv(os.Environ(), capability)
	}
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("start agent process: %w", err)
	}
	_ = cmd.Process.Release()
	return nil
}

func waitForAgentReady(socketPath, capability string) error {
	var lastErr error
	for i := 0; i < agentStartupAttempts; i++ {
		time.Sleep(agentStartupInterval)
		lastErr = PingWithCapability(socketPath, capability)
		if lastErr == nil {
			return nil
		}
	}
	return fmt.Errorf("wait for agent startup: %w", lastErr)
}

func withCapabilityEnv(env []string, capability string) []string {
	keyPrefix := EnvCapability + "="
	out := make([]string, 0, len(env)+1)
	for _, kv := range env {
		if !strings.HasPrefix(kv, keyPrefix) {
			out = append(out, kv)
		}
	}
	out = append(out, keyPrefix+capability)
	return out
}
