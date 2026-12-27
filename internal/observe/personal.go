package observe

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
)

// CheckPersonalEnvironment keeps local clients separate from deployment state.
func CheckPersonalEnvironment() error {
	if os.Getenv("GATEWORK_DEPLOY_ENV_FILE") != "" {
		return errors.New("net-mcp: use a development account without deployment credentials for stdio")
	}
	layout := layout()
	if layout.DataRoot() == "" {
		return nil
	}
	entries, err := os.ReadDir(filepath.Join(layout.DataRoot(), "environments"))
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return errors.New("net-mcp: cannot check stdio data root")
	}
	for _, entry := range entries {
		dir := layout.ToolDir(entry.Name())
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
