//go:build linux

package shush

import (
	"fmt"
	"os"
	"strconv"
	"strings"
)

// ProcessParentPID returns the parent PID for a process.
func ProcessParentPID(pid int) (int, error) {
	fields, err := readProcStatFields(pid)
	if err != nil {
		return 0, err
	}
	if len(fields) <= 1 {
		return 0, fmt.Errorf("process stat has insufficient fields for pid %d", pid)
	}
	parentPID, err := strconv.Atoi(fields[1])
	if err != nil {
		return 0, fmt.Errorf("parse parent pid for pid %d: %w", pid, err)
	}
	return parentPID, nil
}

// ProcessHasAncestor checks whether pid has ancestorPID in its parent chain.
func ProcessHasAncestor(pid, ancestorPID int) (bool, error) {
	if pid <= 0 || ancestorPID <= 0 {
		return false, fmt.Errorf("invalid pid values: pid=%d ancestor=%d", pid, ancestorPID)
	}
	if pid == ancestorPID {
		return false, nil
	}

	current := pid
	for depth := 0; depth < 128; depth++ {
		parent, err := ProcessParentPID(current)
		if err != nil {
			return false, err
		}
		if parent <= 1 {
			return false, nil
		}
		if parent == ancestorPID {
			return true, nil
		}
		if parent == current {
			return false, fmt.Errorf("detected self-parent process %d", current)
		}
		current = parent
	}
	return false, fmt.Errorf("ancestor check exceeded depth limit for pid %d", pid)
}

// ProcessExecutable returns the absolute executable path for pid.
func ProcessExecutable(pid int) (string, error) {
	if pid <= 0 {
		return "", fmt.Errorf("invalid pid: %d", pid)
	}
	executable, err := os.Readlink(fmt.Sprintf("/proc/%d/exe", pid))
	if err != nil {
		return "", fmt.Errorf("read process executable for pid %d: %w", pid, err)
	}
	if strings.TrimSpace(executable) == "" {
		return "", fmt.Errorf("empty process executable for pid %d", pid)
	}
	return executable, nil
}

func readProcStatFields(pid int) ([]string, error) {
	if pid <= 0 {
		return nil, fmt.Errorf("invalid pid: %d", pid)
	}

	statPath := fmt.Sprintf("/proc/%d/stat", pid)
	raw, err := os.ReadFile(statPath)
	if err != nil {
		return nil, fmt.Errorf("read process stat %s: %w", statPath, err)
	}

	content := string(raw)
	closing := strings.LastIndex(content, ")")
	if closing < 0 || closing+2 >= len(content) {
		return nil, fmt.Errorf("invalid process stat format for pid %d", pid)
	}

	return strings.Fields(content[closing+2:]), nil
}
