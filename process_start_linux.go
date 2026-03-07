//go:build linux

package shush

import (
	"fmt"
	"strconv"
)

// ProcessStartTime returns Linux /proc start time ticks for pid.
func ProcessStartTime(pid int) (int64, error) {
	if pid <= 0 {
		return 0, fmt.Errorf("invalid pid: %d", pid)
	}

	fields, err := readProcStatFields(pid)
	if err != nil {
		return 0, err
	}
	if len(fields) <= 19 {
		return 0, fmt.Errorf("process stat has insufficient fields for pid %d", pid)
	}

	startTicks, err := strconv.ParseInt(fields[19], 10, 64)
	if err != nil {
		return 0, fmt.Errorf("parse process start time for pid %d: %w", pid, err)
	}
	return startTicks, nil
}
