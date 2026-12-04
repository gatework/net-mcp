//go:build linux || darwin

package main

import "github.com/gatework/net-mcp/internal/security"

func checkControlDirectory(path string) error {
	return security.ProtectedParent(path)
}
