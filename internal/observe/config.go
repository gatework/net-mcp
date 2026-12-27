// Package observe implements scoped online queries and explicit evidence
// collections shared by CLI, stdio and managed MCP transports.
package observe

import (
	"context"
	"errors"
	"maps"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/gatework/net-mcp/internal/security"
	"github.com/gatework/netops/v2/bootstrap"
)

// Config holds deployment references. Provider secrets stay in separate files.
type Config struct {
	Version  int               `yaml:"version"`
	Netdisco string            `yaml:"netdisco"`
	Zabbix   string            `yaml:"zabbix"`
	Bindings string            `yaml:"bindings"`
	Policy   string            `yaml:"policy"`
	Profiles map[string]string `yaml:"profiles"`
}

func layout() bootstrap.Env {
	home, _ := os.UserHomeDir()
	return bootstrap.Env{App: "net-mcp", Home: home, Environ: bootstrap.Environ(os.Environ())}
}

var errConfig = errors.New("observe: invalid or unreadable private configuration")

func private(path string, v any) error {
	data, err := security.ReadPrivateConfig(path)
	if err != nil || bootstrap.DecodeYAML(data, v) != nil {
		return errConfig
	}
	return nil
}

func validURL(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.ForceQuery {
		return false
	}
	ip, _ := netip.ParseAddr(u.Hostname())
	return u.Scheme == "https" || u.Scheme == "http" && ip.IsLoopback()
}

// Load resolves provider paths relative to the manifest. Profile selection
// deliberately does not open provider credentials.
func Load(path string) (Config, error) {
	if path == "" {
		path = os.Getenv("NET_MCP_CONFIG")
	}
	if path == "" {
		path = filepath.Join(layout().ConfigDir(), "net-mcp.yml")
	}
	path, err := filepath.Abs(path)
	var c Config
	if err != nil || private(path, &c) != nil || c.Version != 1 {
		return Config{}, errConfig
	}
	if c.Netdisco == "" && c.Zabbix == "" && len(c.Profiles) == 0 {
		return Config{}, errConfig
	}
	for _, p := range []*string{&c.Netdisco, &c.Zabbix, &c.Bindings, &c.Policy} {
		if *p != "" && !filepath.IsAbs(*p) {
			*p = filepath.Join(filepath.Dir(path), *p)
		}
	}
	for name, endpoint := range c.Profiles {
		if strings.TrimSpace(name) == "" || !validURL(endpoint) {
			return Config{}, errConfig
		}
		c.Profiles[name] = strings.TrimRight(endpoint, "/")
	}
	return c, nil
}

// Summary omits paths, service URLs and secrets.
func (c Config) Summary() map[string]any {
	return map[string]any{"version": c.Version, "netdisco": c.Netdisco != "", "zabbix": c.Zabbix != "", "bindings": c.Bindings != "", "managed": c.Policy != "", "profiles": slices.Sorted(maps.Keys(c.Profiles))}
}

// Validate checks the manifest and referenced configuration without network I/O.
func (c Config) Validate(ctx context.Context) error {
	if c.Policy != "" {
		p, err := security.LoadPolicy(c.Policy)
		if err != nil {
			return errConfig
		}
		profile, err := layout().ReadEnvironment(ctx, "", "")
		if err != nil || profile == nil || layout().EnvironmentName(profile) != p.Environment() {
			return errConfig
		}
		r, err := Managed(ctx, c, p.Environment(), profile.Inventory, false)
		if err != nil {
			return err
		}
		r.Close()
		return nil
	}
	if c.Netdisco == "" && c.Zabbix == "" {
		return nil
	}
	r, err := Personal(ctx, c)
	if err != nil {
		return err
	}
	r.Close()
	return nil
}
