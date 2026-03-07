//go:build linux

package shush

import (
	"fmt"
	"os"
	"strconv"
	"strings"
)

// ProcessStartTime returns Linux /proc start time ticks for pid.
func ProcessStartTime(pid int) (int64, error) {
	if pid <= 0 {
		return 0, fmt.Errorf("invalid pid: %d", pid)
	}

	statPath := fmt.Sprintf("/proc/%d/stat", pid)
	raw, err := os.ReadFile(statPath)
	if err != nil {
		return 0, fmt.Errorf("read process stat %s: %w", statPath, err)
	}

	content := string(raw)
	closing := strings.LastIndex(content, ")")
	if closing < 0 || closing+2 >= len(content) {
		return 0, fmt.Errorf("invalid process stat format for pid %d", pid)
	}

	rest := content[closing+2:]
	fields := strings.Fields(rest)
	if len(fields) <= 19 {
		return 0, fmt.Errorf("process stat has insufficient fields for pid %d", pid)
	}

	startTicks, err := strconv.ParseInt(fields[19], 10, 64)
	if err != nil {
		return 0, fmt.Errorf("parse process start time for pid %d: %w", pid, err)
	}
	return startTicks, nil
}
