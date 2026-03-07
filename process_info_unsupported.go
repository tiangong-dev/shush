//go:build !linux

package shush

import "fmt"

// ProcessParentPID is currently supported on Linux only.
func ProcessParentPID(_ int) (int, error) {
	return 0, fmt.Errorf("process parent lookup is not supported on this platform")
}

// ProcessHasAncestor is currently supported on Linux only.
func ProcessHasAncestor(_, _ int) (bool, error) {
	return false, fmt.Errorf("process ancestor lookup is not supported on this platform")
}

// ProcessExecutable is currently supported on Linux only.
func ProcessExecutable(_ int) (string, error) {
	return "", fmt.Errorf("process executable lookup is not supported on this platform")
}
