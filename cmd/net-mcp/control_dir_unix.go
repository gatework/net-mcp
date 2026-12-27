//go:build linux || darwin

package main

import (
	"golang.org/x/sys/unix"

	"github.com/gatework/net-mcp/internal/security"
)

func validSocketLength(path string) bool {
	return len(path) < len(unix.RawSockaddrUnix{}.Path)
}

func checkControlDirectory(path string) error {
	return security.ProtectedParent(path)
}
