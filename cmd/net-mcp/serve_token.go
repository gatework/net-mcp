package main

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/gatework/netops/bootstrap"
	"github.com/gatework/netops/store/disk"
)

const tokenEnv = "NET_MCP_BEARER_TOKEN" //nolint:gosec // This is the name of an environment variable.

// bearerToken returns the credential and its displayable source. All processes
// starting the same environment must agree on the first generated token.
func bearerToken(ctx context.Context, layout bootstrap.Env, name string) (token, source string, err error) {
	if token := layout.Environ[tokenEnv]; token != "" {
		if !validToken(token) {
			return "", "", fmt.Errorf("net-mcp: invalid %s", tokenEnv)
		}
		return token, tokenEnv, nil
	}
	dir := layout.ToolDir(name)
	if err := disk.PrepareDir(dir); err != nil {
		return "", "", err
	}
	path := filepath.Join(dir, "bearer-token")
	lock, err := disk.Lock(ctx, path+".lock", 0)
	if err != nil {
		return "", "", err
	}
	defer func() { err = errors.Join(err, lock.Close()) }()
	info, err := os.Lstat(path)
	if errors.Is(err, fs.ErrNotExist) {
		value := rand.Text()
		if _, err := disk.WriteFile(ctx, path, []byte(value+"\n")); err != nil {
			return "", "", err
		}
		return value, path, nil
	}
	if err != nil {
		return "", "", err
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0o077 != 0 {
		return "", "", fmt.Errorf("net-mcp: expected private token file at %s", path)
	}
	body, _, err := disk.ReadFile(ctx, path, 4096)
	if err != nil {
		return "", "", err
	}
	value := strings.TrimSuffix(string(body), "\n")
	if !validToken(value) {
		return "", "", fmt.Errorf("net-mcp: invalid token file at %s", path)
	}
	return value, path, nil
}

func validToken(value string) bool {
	return value != "" && !strings.ContainsFunc(value, func(r rune) bool { return r <= ' ' || r > '~' })
}
