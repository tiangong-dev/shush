//go:build linux

package shush

import (
	"fmt"
	"net"
	"syscall"

	"golang.org/x/sys/unix"
)

func socketPeerUID(conn net.Conn) (uint32, error) {
	cred, err := socketPeerCred(conn)
	if err != nil {
		return 0, err
	}
	return cred.Uid, nil
}

func socketPeerPID(conn net.Conn) (int, error) {
	cred, err := socketPeerCred(conn)
	if err != nil {
		return 0, err
	}
	return int(cred.Pid), nil
}

func socketPeerCred(conn net.Conn) (*unix.Ucred, error) {
	sysConn, ok := conn.(syscall.Conn)
	if !ok {
		return nil, fmt.Errorf("connection does not expose syscall.Conn")
	}

	rawConn, err := sysConn.SyscallConn()
	if err != nil {
		return nil, err
	}

	var cred *unix.Ucred
	var controlErr error
	if err := rawConn.Control(func(fd uintptr) {
		peerCred, err := unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
		if err != nil {
			controlErr = err
			return
		}
		cred = peerCred
	}); err != nil {
		return nil, err
	}
	if controlErr != nil {
		return nil, controlErr
	}
	if cred == nil {
		return nil, fmt.Errorf("peer credentials unavailable")
	}
	return cred, nil
}
