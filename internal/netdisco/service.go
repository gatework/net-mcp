// Package netdisco exposes bounded Netdisco observations as Gatework operations.
package netdisco

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/netip"
	"net/url"
	"path"
	"path/filepath"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"

	sdk "github.com/gatework/go-netdisco"
	"github.com/gatework/net-mcp/internal/targets"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/operator"
)

const (
	module        = "netdisco"
	queryTimeout  = 20 * time.Second
	upstreamLimit = 8 << 20
)

type config struct {
	ReadUsername string            `yaml:"read_username"`
	Management   *managementConfig `yaml:"management"`
	Environment  string            `yaml:"environment"`
	URL          string            `yaml:"url"`
	Tenant       string            `yaml:"tenant"`
	ReadToken    string            `yaml:"read_token"`
	Inventory    string            `yaml:"inventory"`
	Scope        []string          `yaml:"scope"`
	Discovery    *discoveryConfig  `yaml:"discovery"`
}

type discoveryConfig struct {
	Token                string `yaml:"token"`
	Username             string `yaml:"username"`
	SingleDeviceVerified bool   `yaml:"single_device_verified"`
	TenantBodyVerified   bool   `yaml:"tenant_body_verified"`
}

// Service owns independent read, discovery and management clients for a fixed installation and tenant.
type Service struct {
	inventoryCache targets.Cache
	management     management
	reader         *sdk.Client
	writer         *sdk.Client
	environment    string
	endpoint       string
	tenant         string
	username       string
	inventory      string
	personal       *device.Selector
	slots          chan struct{}
}

// NewManaged binds the HTTP provider to the server's environment and inventory.
// Only the host may enable the deployment's verified discovery credentials.
func NewManaged(data []byte, environment, inventoryPath string, discover bool) (*Service, error) {
	cfg, err := decodeConfig(data)
	if err != nil {
		return nil, err
	}
	if cfg.Environment != environment || cfg.Inventory != "" || len(cfg.Scope) != 0 {
		return nil, errors.New("netdisco: use the managed environment and inventory")
	}
	s, err := newReader(cfg, inventoryPath)
	if err != nil {
		return nil, err
	}
	if err := s.configureManagement(cfg); err != nil {
		return nil, err
	}
	d := cfg.Discovery
	if !discover || d == nil || !d.SingleDeviceVerified || inventoryPath == "" || cfg.Tenant != "" && !d.TenantBodyVerified {
		return s, nil
	}
	if d.Token == cfg.ReadToken || strings.TrimSpace(d.Username) == "" || d.Username == "0" {
		return nil, errors.New("netdisco: discovery requires a separate named account")
	}
	s.writer, err = client(cfg, d.Token, true)
	if err != nil {
		return nil, err
	}
	s.username = d.Username
	return s, nil
}

// NewPersonal binds a dedicated read-only stdio catalog to an explicit local selection.
func NewPersonal(data []byte) (*Service, error) {
	return NewPersonalAt(data, "")
}

// NewPersonalAt resolves a local inventory relative to the provider document.
// The caller checks its environment boundary before loading the inventory.
func NewPersonalAt(data []byte, base string) (*Service, error) {
	cfg, err := decodeConfig(data)
	if err != nil {
		return nil, err
	}
	if base != "" && cfg.Inventory != "" && !filepath.IsAbs(cfg.Inventory) {
		cfg.Inventory = filepath.Join(base, cfg.Inventory)
	}
	sel, err := device.ParseSelection(cfg.Scope, nil)
	if err != nil || len(cfg.Scope) == 0 || !filepath.IsAbs(cfg.Inventory) || cfg.Discovery != nil || cfg.Management != nil {
		return nil, errors.New("netdisco: stdio requires local inventory, scope and read credentials only")
	}
	s, err := newReader(cfg, cfg.Inventory)
	if err != nil {
		return nil, err
	}
	s.personal = &sel
	return s, nil
}

func decodeConfig(data []byte) (config, error) {
	var cfg config
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if dec.Decode(&cfg) != nil || !errors.Is(dec.Decode(new(any)), io.EOF) || cfg.Environment == "" {
		return config{}, errors.New("netdisco: expected a single valid configuration document")
	}
	u, err := url.Parse(cfg.URL)
	if err != nil || (u.Scheme != "https" && !loopbackURL(u)) {
		return config{}, errors.New("netdisco: use HTTPS or a loopback test URL")
	}
	// A tenant path in the base URL would bypass the SDK's tenant body
	// guard. Require an explicit tenant even behind a proxy prefix.
	prefix := path.Clean(u.Path)
	if strings.Contains(prefix, "/t/") || strings.HasSuffix(prefix, "/api/v1") {
		return config{}, errors.New("netdisco: use the installation root and a separate tenant field")
	}
	return cfg, nil
}

func loopbackURL(u *url.URL) bool {
	ip, err := netip.ParseAddr(u.Hostname())
	return u.Scheme == "http" && err == nil && ip.IsLoopback()
}

func newReader(cfg config, path string) (*Service, error) {
	c, err := client(cfg, cfg.ReadToken, false)
	if err != nil {
		return nil, err
	}
	return &Service{
		reader: c, environment: cfg.Environment, endpoint: cfg.URL, tenant: cfg.Tenant,
		inventory: path, slots: make(chan struct{}, 4),
	}, nil
}

func client(cfg config, token string, write bool) (*sdk.Client, error) {
	opts := []sdk.Option{sdk.WithAPIKey(token), sdk.WithTenant(cfg.Tenant), sdk.WithTimeout(queryTimeout), sdk.WithResponseLimit(upstreamLimit)}
	if write && cfg.Tenant != "" {
		opts = append(opts, sdk.WithTenantBodyWrites())
	}
	c, err := sdk.New(cfg.URL, opts...)
	if err != nil {
		return nil, errors.New("netdisco: invalid installation, tenant or credential")
	}
	return c, nil
}

type scope struct {
	unrestricted bool
	allowed      map[netip.Addr]bool
}

// Evaluate the current inventory once per call. A missing authorization context
// must never turn a scoped query into a request for the whole environment.
func (s *Service) scope(ctx context.Context) (scope, error) {
	allow := operator.DeviceAuthorization(ctx)
	if s.personal != nil {
		allow = func(_ string, d device.Device) bool { return d.ID != "" && s.personal.Match(d) }
	}
	if allow == nil {
		return scope{}, operator.ErrDenied
	}
	if allow(module, device.Device{}) {
		return scope{unrestricted: true}, nil
	}
	inv, err := s.inventoryCache.Read(ctx, s.inventory)
	if err != nil {
		if ctx.Err() != nil {
			return scope{}, ctx.Err()
		}
		return scope{}, operator.ErrDenied
	}
	a := scope{allowed: make(map[netip.Addr]bool)}
	for _, d := range inv.All() {
		if allow(module, d) {
			a.allowed[d.Mgmt.Unmap()] = true
		}
	}
	if len(a.allowed) == 0 {
		return scope{}, operator.ErrDenied
	}
	return a, nil
}

func (a scope) permits(addr netip.Addr) bool {
	return addr.IsValid() && addr.Zone() == "" && (a.unrestricted || a.allowed[addr.Unmap()])
}

func addr(raw string) netip.Addr {
	ip, err := netip.ParseAddr(raw)
	if err != nil || ip.Zone() != "" {
		return netip.Addr{}
	}
	return ip.Unmap()
}
