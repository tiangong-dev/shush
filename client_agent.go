package shush

import (
	"fmt"
	"os"
	"os/exec"
	"time"
)

// Ping checks if an agent is running at the given socket path.
func Ping(socketPath string) error {
	return PingWithOptions(socketPath, ClientOptions{})
}

// PingWithOptions checks if an agent is running with client options.
func PingWithOptions(socketPath string, options ClientOptions) error {
	client := &Client{
		SocketPath: socketPath,
		Options:    options,
	}
	_, err := client.do(request{Action: actionPing})
	return err
}

// Stop requests the agent to shut down.
func Stop(socketPath string) error {
	return StopWithOptions(socketPath, ClientOptions{})
}

// StopWithOptions requests the agent to shut down with client options.
func StopWithOptions(socketPath string, options ClientOptions) error {
	client := &Client{
		SocketPath: socketPath,
		Options:    options,
	}
	_, err := client.do(request{Action: actionStop})
	return err
}

// ClearAll removes all cached secrets and tokens from the agent.
func ClearAll(socketPath string) error {
	return ClearAllWithOptions(socketPath, ClientOptions{})
}

// ClearAllWithOptions removes all cached secrets and tokens with client options.
func ClearAllWithOptions(socketPath string, options ClientOptions) error {
	client := &Client{
		SocketPath: socketPath,
		Options:    options,
	}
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
	return StartProcessWithOptions(socketPath, serveArgs, ClientOptions{})
}

// StartProcessWithOptions starts an agent server in a background process with client options.
func StartProcessWithOptions(socketPath string, serveArgs []string, options ClientOptions) error {
	return startProcessWithOptions(socketPath, serveArgs, options)
}

func startProcess(socketPath string, serveArgs []string) error {
	return startProcessWithOptions(socketPath, serveArgs, ClientOptions{})
}

func startProcessWithOptions(socketPath string, serveArgs []string, options ClientOptions) error {
	normalizedOptions := options
	if normalizedOptions.DialTimeout <= 0 {
		normalizedOptions.DialTimeout = DefaultDialTimeout
	}
	if normalizedOptions.RequestTimeout <= 0 {
		normalizedOptions.RequestTimeout = DefaultReqTimeout
	}
	if normalizedOptions.StartupTimeout <= 0 {
		normalizedOptions.StartupTimeout = DefaultStartupTimeout
	}
	if normalizedOptions.StartupProbeInterval <= 0 {
		normalizedOptions.StartupProbeInterval = DefaultStartupProbeInterval
	}
	if normalizedOptions.StartupProbeInterval > normalizedOptions.StartupTimeout {
		normalizedOptions.StartupProbeInterval = normalizedOptions.StartupTimeout
	}

	if err := PingWithOptions(socketPath, normalizedOptions); err == nil {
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

	deadline := time.Now().Add(normalizedOptions.StartupTimeout)
	var lastErr error
	for {
		time.Sleep(normalizedOptions.StartupProbeInterval)
		lastErr = PingWithOptions(socketPath, normalizedOptions)
		if lastErr == nil {
			return nil
		}
		if time.Now().After(deadline) {
			break
		}
	}
	return fmt.Errorf("wait for agent startup: %w", lastErr)
}
