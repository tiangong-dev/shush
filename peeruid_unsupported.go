//go:build !darwin && !linux

package shush

import (
	"errors"
	"net"
)

func socketPeerUID(_ net.Conn) (uint32, error) {
	return 0, errors.New("peer uid check is not supported on this platform")
}

func socketPeerPID(_ net.Conn) (int, error) {
	return 0, errors.New("peer pid check is not supported on this platform")
}
