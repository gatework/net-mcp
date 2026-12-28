package observe

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"net/netip"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	z "github.com/gatework/go-zabbix"
	"github.com/gatework/net-mcp/internal/netdisco"
	"github.com/gatework/net-mcp/internal/security"
	"github.com/gatework/net-mcp/internal/targets"
	"github.com/gatework/netops-cli/gatewayconfig"
	"github.com/gatework/netops/v2/bootstrap"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/operator"
)

type zConfig struct {
	Environment string    `yaml:"environment"`
	Inventory   string    `yaml:"inventory"`
	URL         string    `yaml:"url"`
	Version     z.Version `yaml:"version"`
	ReadToken   string    `yaml:"read_token"`
	Scope       []string  `yaml:"scope"`
}

type binding struct {
	DeviceID string `yaml:"device_id" json:"device_id"`
	Port     string `yaml:"port" json:"port"`
	Netdisco struct {
		Address netip.Addr `yaml:"address" json:"address"`
		Port    string     `yaml:"port" json:"port"`
	} `yaml:"netdisco" json:"netdisco"`
	Zabbix struct {
		HostID  string            `yaml:"host_id" json:"host_id"`
		IfIndex int64             `yaml:"if_index" json:"if_index"`
		Items   map[string]string `yaml:"items" json:"items"`
	} `yaml:"zabbix" json:"zabbix"`
}

const defaultJoinSkew = 5 * time.Minute

type manifest struct {
	MaxJoinSkew time.Duration `yaml:"max_join_skew"`
	Version     int           `yaml:"version"`
	Environment string        `yaml:"environment"`
	Bindings    []binding     `yaml:"bindings"`
}

// Runtime owns one installation per source. Only immutable bindings and
// decoded inventory are reused; each observation has its own time window.
type Runtime struct {
	Netdisco                        *netdisco.Service
	NetdiscoDigest                  [32]byte
	client                          *z.Client
	scope                           *device.Selector
	inventory                       targets.Cache
	environment, path, root, source string
	bindings                        []binding
	maxJoinSkew                     time.Duration
	managed                         bool
	slots                           chan struct{}
}

// Personal opens a local runtime with explicitly scoped read credentials.
func Personal(ctx context.Context, c Config) (*Runtime, error) {
	if err := CheckPersonalEnvironment(); err != nil {
		return nil, err
	}
	if c.Policy != "" {
		return nil, errConfig
	}
	return open(ctx, c, &Runtime{}, false)
}

// Managed takes environment and inventory exclusively from the service.
func Managed(ctx context.Context, c Config, name, path string, discover bool) (*Runtime, error) {
	if name == "" || path == "" {
		return nil, errConfig
	}
	return open(ctx, c, &Runtime{managed: true, environment: name, path: path}, discover)
}

func open(ctx context.Context, c Config, r *Runtime, discover bool) (*Runtime, error) {
	if err := c.CheckPaths(); err != nil {
		return nil, err
	}
	env := layout()
	r.slots = make(chan struct{}, 4)
	valid := false
	defer func() {
		if !valid {
			r.Close()
		}
	}()
	if c.Netdisco != "" {
		data, err := security.ReadPrivateConfig(c.Netdisco)
		if err != nil {
			return nil, errConfig
		}
		r.NetdiscoDigest = sha256.Sum256(data)
		if r.managed {
			r.Netdisco, err = netdisco.NewManaged(data, r.environment, r.path, discover)
		} else {
			var base string
			if env.Managed() {
				base = filepath.Dir(c.Netdisco)
			}
			r.Netdisco, err = netdisco.NewPersonalAt(data, base)
		}
		if err != nil {
			return nil, err
		}
		r.environment, r.path, r.source = r.Netdisco.Installation()
	}
	if c.Zabbix != "" {
		if err := r.openZabbix(c.Zabbix); err != nil {
			return nil, err
		}
	}
	if err := r.observationRoot(env); err != nil {
		return nil, err
	}
	inv, err := r.inventory.Read(ctx, r.path)
	if err != nil {
		return nil, errors.New("observe: cannot load inventory")
	}
	if c.Bindings != "" || c.Zabbix != "" {
		m := manifest{MaxJoinSkew: defaultJoinSkew}
		if private(c.Bindings, &m) != nil || m.Version != 1 || m.Environment != r.environment ||
			m.MaxJoinSkew < time.Second || m.MaxJoinSkew > time.Hour || !validBindings(m.Bindings, inv, r.client != nil) {
			return nil, errors.New("observe: invalid bindings or inventory mismatch")
		}
		r.bindings = m.Bindings
		r.maxJoinSkew = m.MaxJoinSkew
	}
	valid = true
	return r, nil
}

// Close releases idle connections owned by this process.
func (r *Runtime) Close() {
	if r.Netdisco != nil {
		r.Netdisco.Close()
	}
	if r.client != nil {
		r.client.CloseIdleConnections()
	}
}

func (r *Runtime) observationRoot(env bootstrap.Env) error {
	if r.environment == "" || !filepath.IsAbs(r.path) {
		return errConfig
	}
	if env.Managed() {
		r.root = env.Paths(r.environment).Observations()
		if env.EnvironmentName(nil) != r.environment || env.CheckConfigPath(r.path) != nil || env.CheckPath(r.root) != nil {
			return errConfig
		}
	} else {
		dir := env.ToolDir(r.environment)
		if dir == "" {
			return errConfig
		}
		r.root = filepath.Join(dir, "observations")
	}
	return nil
}

func (r *Runtime) openZabbix(path string) error {
	var cfg zConfig
	if private(path, &cfg) != nil || cfg.Environment == "" || !gatewayconfig.ValidEndpoint(cfg.URL) || strings.TrimSpace(cfg.ReadToken) == "" {
		return errConfig
	}
	if r.managed {
		if cfg.Inventory != "" || len(cfg.Scope) != 0 {
			return errConfig
		}
	} else {
		if layout().Managed() && cfg.Inventory != "" && !filepath.IsAbs(cfg.Inventory) {
			cfg.Inventory = filepath.Join(filepath.Dir(path), cfg.Inventory)
		}
		sel, err := device.ParseSelection(cfg.Scope, nil)
		if err != nil || len(cfg.Scope) == 0 || !filepath.IsAbs(cfg.Inventory) || r.path != "" && r.path != cfg.Inventory {
			return errConfig
		}
		r.path = cfg.Inventory
		r.scope = &sel
	}
	if r.environment != "" && r.environment != cfg.Environment {
		return errConfig
	}
	r.environment = cfg.Environment
	client, err := z.New(cfg.URL, cfg.Version, z.WithAPIToken(cfg.ReadToken), z.WithTimeout(20*time.Second), z.WithMaxResponseBytes(8<<20))
	if err != nil {
		return errConfig
	}
	r.client = client
	r.source += fmt.Sprintf("%x", sha256.Sum256([]byte(cfg.URL+"\x00"+string(cfg.Version))))
	return nil
}

var numberID = regexp.MustCompile(`^[1-9][0-9]{0,19}$`)

func validBindings(rows []binding, inv *device.Inventory, monitor bool) bool {
	unique := map[string]bool{}
	owner := map[string]string{}
	for _, b := range rows {
		d, ok := inv.Lookup(b.DeviceID)
		if !ok || d.Mgmt != b.Netdisco.Address || !validPort(b.Port) || !validPort(b.Netdisco.Port) {
			return false
		}
		keys := []string{"port:" + b.DeviceID + "\x00" + b.Port, "nd:" + b.DeviceID + "\x00" + b.Netdisco.Port}
		h := b.Zabbix.HostID
		if monitor || h != "" {
			if !b.assignHost(owner) {
				return false
			}
			keys = append(keys, fmt.Sprintf("index:%s/%d", h, b.Zabbix.IfIndex))
		}
		for role, id := range b.Zabbix.Items {
			if h == "" || !numberID.MatchString(id) || role != "oper_status" && role != "inbound_bps" && role != "outbound_bps" {
				return false
			}
			keys = append(keys, "item:"+id)
		}
		for _, k := range keys {
			if unique[k] {
				return false
			}
			unique[k] = true
		}
	}
	return len(rows) > 0
}

func validPort(v string) bool {
	return len(v) > 0 && len(v) <= 256 && strings.TrimSpace(v) == v && !strings.ContainsAny(v, "\x00\r\n")
}

func (r *Runtime) allowed(ctx context.Context, module string, d device.Device) bool {
	if r.managed {
		allow := operator.DeviceAuthorization(ctx)
		return allow != nil && allow(module, d) && (module != "assurance" || allow("netdisco", d) && allow("zabbix", d))
	}
	return (module == "netdisco" || r.scope != nil && r.scope.Match(d)) && (module == "zabbix" || r.Netdisco != nil && r.Netdisco.PersonalAllows(d))
}

func (b binding) assignHost(owner map[string]string) bool {
	h := b.Zabbix.HostID
	if !numberID.MatchString(h) || b.Zabbix.IfIndex < 1 || b.Zabbix.IfIndex > 2147483647 {
		return false
	}
	if prev := owner[h]; prev != "" && prev != b.DeviceID {
		return false
	}
	if prev := owner["device:"+b.DeviceID]; prev != "" && prev != h {
		return false
	}
	owner[h], owner["device:"+b.DeviceID] = b.DeviceID, h
	return true
}
