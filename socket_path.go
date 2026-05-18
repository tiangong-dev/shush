// Socket path resolution: --socket flag > SHUSH_SOCKET env > DefaultSocketPath.
package shush

import (
	"os"
	"path/filepath"
	"strings"
)

// ResolveSocketPath resolves the agent socket path in this order:
// --socket flag, SHUSH_SOCKET env, then default path.
func ResolveSocketPath(args []string) string {
	if socket := socketPathFromArgs(args); socket != "" {
		return socket
	}
	if socket := strings.TrimSpace(os.Getenv("SHUSH_SOCKET")); socket != "" {
		return socket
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
