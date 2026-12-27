package observe

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/gatework/netops/v2/bootstrap"
)

// CheckPersonalEnvironment keeps local clients separate from deployment state.
// An unselected environment can still contain live credentials for the account.
func CheckPersonalEnvironment() error {
	if os.Getenv("GATEWORK_DEPLOY_ENV_FILE") != "" {
		return errors.New("net-mcp: use a development account without deployment credentials for stdio")
	}
	env := layout()
	if env.Managed() {
		return checkPersonalLayout(env)
	}
	if env.DataRoot() == "" {
		return nil
	}
	entries, err := os.ReadDir(filepath.Join(env.DataRoot(), "environments"))
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return errors.New("net-mcp: cannot check stdio data root")
	}
	for _, entry := range entries {
		dir := env.ToolDir(entry.Name())
		if dir == "" || !entry.IsDir() && entry.Type()&fs.ModeSymlink == 0 {
			continue
		}
		_, err := os.Lstat(filepath.Join(dir, "security.sqlite"))
		if !errors.Is(err, fs.ErrNotExist) {
			return errors.New("net-mcp: stdio requires a separate development GATEWORK_DATA_HOME")
		}
	}
	return nil
}

func checkPersonalLayout(env bootstrap.Env) error {
	root, err := bootstrap.ResolveLayout(env)
	if err != nil {
		return errConfig
	}
	names, err := root.Environments()
	if err != nil {
		return errors.New("net-mcp: cannot check stdio data root")
	}
	if path := os.Getenv("NET_MCP_CONFIG"); path != "" {
		cfg, err := Load(path)
		if err != nil || cfg.Policy != "" {
			return errPersonalRoot
		}
	}
	for _, name := range names {
		p := env.Paths(name)
		if err := checkPersonalManifest(root.Root(), p.ConfigFile()); err != nil {
			return err
		}
		for _, path := range []string{
			filepath.Join(p.Security(), "security.sqlite"),
			filepath.Join(p.Secrets(), "deploy.env"),
			filepath.Join(p.Config(), "net-mcp", "policy.yml"),
		} {
			if bootstrap.CheckManagedPath(root.Root(), path) != nil {
				return errConfig
			}
			if _, err := os.Lstat(path); !errors.Is(err, fs.ErrNotExist) {
				return errPersonalRoot
			}
		}
	}
	return nil
}

var errPersonalRoot = errors.New("net-mcp: stdio requires a separate development GATEWORK_HOME")

// A declared policy marks a deployment before its first service startup.
// Inspect only the manifest, never opening the policy or provider credentials.
func checkPersonalManifest(root, path string) error {
	if err := bootstrap.CheckManagedPath(root, path); err != nil {
		return errConfig
	}
	if _, err := os.Lstat(path); errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	var c Config
	if err := private(path, &c); err != nil || c.Version != 1 {
		return errConfig
	}
	if c.Policy != "" {
		return errPersonalRoot
	}
	return nil
}
