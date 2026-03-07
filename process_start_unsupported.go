//go:build !linux

package shush

import "fmt"

// ProcessStartTime is currently supported on Linux only.
func ProcessStartTime(_ int) (int64, error) {
	return 0, fmt.Errorf("process start time is not supported on this platform")
}
