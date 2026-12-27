package main

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/gatework/net-mcp/internal/security"
	"github.com/gatework/netops/v2/bootstrap"
)

func processLayout() bootstrap.Env {
	home, _ := os.UserHomeDir()
	return bootstrap.Env{App: "net-mcp", Home: home, Environ: bootstrap.Environ(os.Environ())}
}

func artifactPath(env bootstrap.Env, name string) (string, error) {
	if !env.Managed() {
		return filepath.Join(env.EnvironmentDir(name), "artifacts"), nil
	}
	dir := env.Paths(name).Artifacts()
	return dir, env.CheckPath(dir)
}

// A deployment may mount a private read-only file outside the installation.
// Within the installation only the selected environment's secrets are eligible.
func checkDeploymentFile(env bootstrap.Env, path string) error {
	if !env.Managed() || path == "" {
		return nil
	}
	if err := security.CheckPrivateFile(path); err != nil {
		return err
	}
	root, err := filepath.EvalSymlinks(env.DataRoot())
	if err != nil {
		return bootstrap.ErrConfig
	}
	target, err := filepath.EvalSymlinks(path)
	if err != nil {
		return bootstrap.ErrConfig
	}
	rel, err := filepath.Rel(root, target)
	if err != nil {
		return bootstrap.ErrConfig
	}
	if filepath.IsLocal(rel) {
		rel, err = filepath.Rel(env.Paths("").Secrets(), path)
		if err != nil || !filepath.IsLocal(rel) || rel == "." || env.CheckPath(path) != nil {
			return errors.New("net-mcp: keep managed deployment credentials in the selected environment's secrets directory")
		}
	}
	return nil
}

// The server and the default local client share the selected installation.
// Validate the parent separately because the endpoint can already be a socket.
func controlPath(env bootstrap.Env, name, requested string) (string, error) {
	if !env.Managed() {
		if requested != "" {
			return requested, nil
		}
		return filepath.Join(env.ToolDir(name), "control.sock"), nil
	}
	dir := env.Paths(name).Run()
	file := filepath.Join(dir, "control.sock")
	if requested != "" && requested != file {
		return "", errors.New("net-mcp: use the selected environment's run/net-mcp/control.sock")
	}
	if !validSocketLength(file) {
		return "", errors.New("net-mcp: control socket path too long, use a shorter GATEWORK_HOME")
	}
	if env.CheckPath(dir) != nil || env.CheckPath(file+".lock") != nil {
		return "", errors.New("net-mcp: unsafe control directory")
	}
	info, err := os.Lstat(file)
	if err != nil && !errors.Is(err, fs.ErrNotExist) || err == nil && info.Mode()&os.ModeSocket == 0 {
		return "", errors.New("net-mcp: unsafe control socket")
	}
	return file, nil
}

// A broken, present manifest must not silently fall back to flag defaults.
func serveManifest(path string) (string, error) {
	env := processLayout()
	if path != "" || !env.Managed() {
		return path, nil
	}
	path = env.ConfigPath()
	if env.CheckConfigPath(path) != nil {
		return "", bootstrap.ErrConfig
	}
	_, err := os.Lstat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", bootstrap.ErrConfig
	}
	return path, nil
}
