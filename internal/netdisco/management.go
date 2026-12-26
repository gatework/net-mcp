package netdisco

import (
	"errors"
	"regexp"
	"slices"
	"strings"

	sdk "github.com/gatework/go-netdisco"
)

type credential struct {
	Username string `yaml:"username"`
	Token    string `yaml:"token"`
}

type managementConfig struct {
	AdminRead            *credential              `yaml:"admin_read"`
	Queue                *credential              `yaml:"queue"`
	Import               *credential              `yaml:"import"`
	Field                *credential              `yaml:"field"`
	User                 *credential              `yaml:"user"`
	SingleDeviceVerified bool                     `yaml:"single_device_verified"`
	TenantBodyVerified   bool                     `yaml:"tenant_body_verified"`
	Fields               map[string]string        `yaml:"fields"`
	Accounts             map[string]accountPolicy `yaml:"service_accounts"`
}

type accountPolicy struct {
	Permanent bool   `yaml:"permanent" json:"permanent"`
	TokenACL  string `yaml:"token_acl" json:"token_acl"`
}

type management struct {
	admin, queue, importer, field, user *sdk.Client
	accounts                            map[string]accountPolicy
	fields                              map[string]string
	names                               map[*sdk.Client]string
	bodyVerified, singleDevice          bool
}

var (
	accountName = regexp.MustCompile("^[a-zA-Z0-9][a-zA-Z0-9_.@-]{0,127}$")
	customField = regexp.MustCompile("^[a-zA-Z_][a-zA-Z0-9_]{0,63}$")
)

func validAccountName(name string) bool {
	return name != "0" && accountName.MatchString(name)
}

func (s *Service) configureManagement(c config) error {
	cfg := c.Management
	if cfg == nil {
		return nil
	}
	m := &s.management
	m.accounts, m.fields = cfg.Accounts, cfg.Fields
	m.bodyVerified = c.Tenant == "" || cfg.TenantBodyVerified
	m.singleDevice = cfg.SingleDeviceVerified
	m.names = make(map[*sdk.Client]string)
	names := []string{strings.ToLower(c.ReadUsername)}
	tokens := []string{c.ReadToken}
	if c.Discovery != nil {
		names = append(names, strings.ToLower(c.Discovery.Username))
		tokens = append(tokens, c.Discovery.Token)
	}
	for _, bind := range []struct {
		source *credential
		dst    **sdk.Client
	}{
		{cfg.AdminRead, &m.admin}, {cfg.Queue, &m.queue}, {cfg.Import, &m.importer}, {cfg.Field, &m.field}, {cfg.User, &m.user},
	} {
		entry := bind.source
		if entry == nil {
			continue
		}
		if !validAccountName(entry.Username) || slices.Contains(tokens, entry.Token) || slices.Contains(names, strings.ToLower(entry.Username)) {
			return errors.New("netdisco: management requires separate named credentials")
		}
		target, err := client(c, entry.Token, bind.dst != &m.admin && m.bodyVerified)
		if err != nil {
			return err
		}
		*bind.dst = target
		m.names[target] = entry.Username
		names = append(names, strings.ToLower(entry.Username))
		tokens = append(tokens, entry.Token)
	}
	for name, kind := range m.fields {
		if !customField.MatchString(name) || (kind != "device" && kind != "port") {
			return errors.New("netdisco: fields must declare a device or port target")
		}
	}
	if m.user != nil && (c.Tenant != "" || !validAccountName(c.ReadUsername) || len(m.accounts) == 0 || c.Discovery != nil && !validAccountName(c.Discovery.Username)) {
		return errors.New("netdisco: token management requires the default database, named gateway accounts and a service account allowlist")
	}
	for username, policy := range m.accounts {
		if !validAccountName(username) || slices.Contains(names, strings.ToLower(username)) || policy.TokenACL != "" && !accountName.MatchString(policy.TokenACL) {
			return errors.New("netdisco: invalid or protected service account or ACL")
		}
	}
	return nil
}
