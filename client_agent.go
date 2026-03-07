package shush

import (
	"fmt"
	"os"
	"os/exec"
	"time"
)

// Ping checks if an agent is running at the given socket path.
func Ping(socketPath string) error {
	client := &Client{SocketPath: socketPath}
	_, err := client.do(request{Action: actionPing})
	return err
}

// Stop requests the agent to shut down.
func Stop(socketPath string) error {
	client := &Client{SocketPath: socketPath}
	_, err := client.do(request{Action: actionStop})
	return err
}

// ClearAll removes all cached secrets and tokens from the agent.
func ClearAll(socketPath string) error {
	client := &Client{SocketPath: socketPath}
	if _, err := client.do(request{Action: actionClear}); err != nil {
		return err
	}
	_, err := client.do(request{Action: actionClearToken})
	return err
}

// ClearPrefix removes all cached secrets whose keys start with the prefix.
func ClearPrefix(socketPath, prefix string) error {
	client := &Client{SocketPath: socketPath}
	return client.ClearPrefix(prefix)
}

// ClearByKeyPattern removes all cached secrets matching the glob pattern.
func ClearByKeyPattern(socketPath, pattern string) error {
	client := &Client{SocketPath: socketPath}
	return client.ClearByKeyPattern(pattern)
}

// StartProcess starts an agent server in a background process.
// serveArgs specifies the full command and arguments (the socket path is appended).
// If serveArgs is nil, defaults to [os.Executable(), "serve", "--socket"].
func StartProcess(socketPath string, serveArgs []string) error {
	return startProcess(socketPath, serveArgs)
}

func startProcess(socketPath string, serveArgs []string) error {
	if err := Ping(socketPath); err == nil {
		return nil
	}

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
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("start agent process: %w", err)
	}
	_ = cmd.Process.Release()

	var lastErr error
	for i := 0; i < 40; i++ {
		time.Sleep(25 * time.Millisecond)
		lastErr = Ping(socketPath)
		if lastErr == nil {
			return nil
		}
	}
	return fmt.Errorf("wait for agent startup: %w", lastErr)
}
