package shush

import (
	"os"
	"path/filepath"
	"strings"
)

// SocketPathResolveOptions customizes socket path resolution for app integration.
type SocketPathResolveOptions struct {
	// EnvKeys are checked in order after --socket.
	// Empty entries are ignored.
	// Defaults to []string{"SHUSH_SOCKET"}.
	EnvKeys []string

	// DefaultPath overrides DefaultSocketPath when no flag/env value is found.
	DefaultPath string
}

// ResolveSocketPath resolves the agent socket path in this order:
// --socket flag, SHUSH_SOCKET env, then default path.
func ResolveSocketPath(args []string) string {
	return ResolveSocketPathWithOptions(args, SocketPathResolveOptions{})
}

// ResolveSocketPathWithOptions resolves the agent socket path in this order:
// --socket flag, options.EnvKeys, then options.DefaultPath (or DefaultSocketPath).
func ResolveSocketPathWithOptions(args []string, options SocketPathResolveOptions) string {
	if socket := socketPathFromArgs(args); socket != "" {
		return socket
	}

	envKeys := options.EnvKeys
	if len(envKeys) == 0 {
		envKeys = []string{"SHUSH_SOCKET"}
	}
	for _, key := range envKeys {
		trimmedKey := strings.TrimSpace(key)
		if trimmedKey == "" {
			continue
		}
		if socket := strings.TrimSpace(os.Getenv(trimmedKey)); socket != "" {
			return socket
		}
	}

	if defaultPath := strings.TrimSpace(options.DefaultPath); defaultPath != "" {
		return defaultPath
	}

	return DefaultSocketPath()
}

// DefaultSocketPath returns the default socket path for the current user.
func DefaultSocketPath() string {
	dir, err := os.UserConfigDir()
	if err != nil {
		home := strings.TrimSpace(os.Getenv("HOME"))
		if home == "" {
			return filepath.Join(os.TempDir(), "shush", "agent.sock")
		}
		return filepath.Join(home, ".config", "shush", "agent.sock")
	}
	return filepath.Join(dir, "shush", "agent.sock")
}

func socketPathFromArgs(args []string) string {
	for i := 0; i < len(args); i++ {
		if args[i] == "--socket" && i+1 < len(args) {
			return strings.TrimSpace(args[i+1])
		}
		if strings.HasPrefix(args[i], "--socket=") {
			return strings.TrimSpace(strings.TrimPrefix(args[i], "--socket="))
		}
	}
	return ""
}
