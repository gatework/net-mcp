package netdisco

import (
	"context"
	"encoding/json"
	"net/netip"
	"regexp"
	"strings"
	"unicode"

	sdk "github.com/gatework/go-netdisco"
	"github.com/gatework/net-mcp/internal/netdiscochange"
	"github.com/gatework/netops/device"
	"github.com/gatework/netops/inventory"
	"github.com/gatework/netops/operator"
)

// Only non-secret inputs accepted by a fixed operation schema enter the journal.
type managementInput struct {
	Request  string           `json:"request_id"`
	Device   string           `json:"device_id,omitempty"`
	Username string           `json:"username,omitempty"`
	Action   string           `json:"action,omitempty"`
	Backend  string           `json:"backend,omitempty"`
	Field    string           `json:"field,omitempty"`
	Port     string           `json:"port,omitempty"`
	Value    string           `json:"value,omitempty"`
	Nodes    []sdk.NodeImport `json:"nodes,omitempty"`
	ARPs     []sdk.ARPImport  `json:"arps,omitempty"`
}

type managementReview struct {
	Version      int                   `json:"version"`
	EffectiveACL *string               `json:"effective_acl,omitempty"`
	Input        managementInput       `json:"input"`
	Operation    netdiscochange.Action `json:"operation"`
	Environment  string                `json:"environment"`
	Installation string                `json:"installation"`
	Tenant       string                `json:"tenant"`
	Writer       string                `json:"writer"`
	IP           string                `json:"device_ip,omitempty"`
	Policy       *accountPolicy        `json:"grant,omitempty"`
	Impact       string                `json:"impact"`
}

func (s *Service) managedWriter(action netdiscochange.Action) *sdk.Client {
	m := s.management
	switch action {
	case netdiscochange.ActionQueueDelete:
		return m.queue
	case netdiscochange.ActionTokenIssue, netdiscochange.ActionTokenRevoke:
		return m.user
	case netdiscochange.ActionMACSuck, netdiscochange.ActionARPNip:
		if m.bodyVerified && m.singleDevice {
			return m.queue
		}
	case netdiscochange.ActionImportNodes, netdiscochange.ActionImportARPs:
		if m.bodyVerified && m.singleDevice {
			return m.importer
		}
	case netdiscochange.ActionFieldWrite:
		if m.bodyVerified {
			return m.field
		}
	case netdiscochange.ActionDiscover, netdiscochange.ActionUnset:
		return nil
	}
	return nil
}

// ReviewManagement resolves an immutable target and rebuilds the exact review
// from the approved inputs. No credentials or caller-supplied URLs are copied.
func (s *Service) ReviewManagement(ctx context.Context, action netdiscochange.Action, raw string) (string, []device.Device, string, error) {
	var old managementReview
	writer := s.managedWriter(action)
	if writer == nil || json.Unmarshal([]byte(raw), &old) != nil || old.Input.Request == "" {
		return "", nil, "", operator.ErrDenied
	}
	if old.Operation != netdiscochange.ActionUnset && (old.Version != netdiscochange.ReviewVersion || old.Operation != action) {
		return "", nil, "", operator.ErrDenied
	}
	r := managementReview{
		Version: netdiscochange.ReviewVersion, Input: old.Input, Operation: action,
		Environment: s.environment, Installation: s.endpoint, Tenant: s.tenant, Writer: s.management.names[writer],
	}
	var ds []device.Device
	target := r.Input.Device
	if action.IsAccount() {
		policy, ok := s.management.accounts[r.Input.Username]
		if !ok || s.tenant != "" || target != "" {
			return "", nil, "", operator.ErrDenied
		}
		target = "user:" + r.Input.Username
		r.Impact = "撤销该服务账号的现有令牌，客户端将失去访问权限。"
		if action == netdiscochange.ActionTokenIssue {
			r.EffectiveACL = old.EffectiveACL
			r.Policy = &policy
			r.Impact = "签发或续用该账号令牌，仅由管理主机领取一次。空 ACL 配置保留现有来源限制。"
		}
	} else {
		d, err := s.resolveDevice(ctx, target)
		if err != nil {
			return "", nil, "", err
		}
		ds = []device.Device{d}
		r.IP = d.Mgmt.Unmap().String()
		if !r.validDeviceInput(s.management.fields) {
			return "", nil, "", operator.ErrArguments
		}
	}
	review, err := r.encode()
	return review, ds, target, err
}

func (r *managementReview) encode() (string, error) {
	b, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return "", operator.ErrResult
	}
	return string(b), nil
}

// FreezeAccount resolves an omitted ACL from the live account only after the
// gateway has checked the caller's environment-wide permission. The final
// digest binds this value, including an explicitly observed empty ACL.
func (s *Service) FreezeAccount(ctx context.Context, review string) (string, error) {
	var r managementReview
	if json.Unmarshal([]byte(review), &r) != nil || r.Version != netdiscochange.ReviewVersion || !r.Operation.IsAccount() {
		return "", operator.ErrDenied
	}
	u, err := s.serviceAccount(ctx, r.Input.Username)
	if err != nil {
		return "", err
	}
	if r.Operation == netdiscochange.ActionTokenIssue {
		if r.Policy == nil {
			return "", operator.ErrDenied
		}
		r.EffectiveACL = new(r.Policy.effectiveACL(u))
	}
	return r.encode()
}

func (p accountPolicy) effectiveACL(u sdk.User) string {
	if p.TokenACL != "" {
		return p.TokenACL
	}
	return u.TokenACL
}

func (s *Service) resolveDevice(ctx context.Context, id string) (device.Device, error) {
	if id == "" || s.inventory == "" {
		return device.Device{}, operator.ErrDenied
	}
	inv, err := inventory.ReadFile(ctx, s.inventory)
	if err != nil {
		return device.Device{}, operator.ErrDenied
	}
	d, ok := inv.Lookup(id)
	if !ok || !usableAddress(d.Mgmt) {
		return device.Device{}, operator.ErrDenied
	}
	return d, nil
}

func usableAddress(ip netip.Addr) bool {
	return ip.IsValid() && ip.Zone() == "" && !ip.Unmap().IsUnspecified() && !ip.Unmap().IsMulticast()
}

var filterName = regexp.MustCompile("^[a-zA-Z0-9][a-zA-Z0-9_.:@-]{0,127}$")

func validString(v string) bool {
	return strings.TrimSpace(v) != "" && v != "0" && strings.IndexFunc(v, unicode.IsControl) < 0
}

func (r *managementReview) validDeviceInput(fields map[string]string) bool {
	i := &r.Input
	switch r.Operation {
	case netdiscochange.ActionQueueDelete:
		r.Impact = "按所选设备和动作或后台删除所有匹配任务及整条跳过记录，可能影响同一记录的其他动作。任务数为零仍可能改变跳过记录。"
		return (i.Action != "" || i.Backend != "") && i.Action != "0" && i.Backend != "0" &&
			(i.Action == "" || filterName.MatchString(i.Action)) && (i.Backend == "" || filterName.MatchString(i.Backend))
	case netdiscochange.ActionFieldWrite:
		r.Impact = "同步更新一个自定义字段，回读验证写入值。"
		return validString(i.Value) && (fields[i.Field] == "device" && i.Port == "" || fields[i.Field] == "port" && validString(i.Port))
	case netdiscochange.ActionMACSuck, netdiscochange.ActionARPNip:
		r.Impact = "向已验证的单设备后台提交采集请求，受理不代表执行完成。"
		return true
	case netdiscochange.ActionImportNodes, netdiscochange.ActionImportARPs:
		r.Impact = "导入单设备观测记录，HTTP 确认不能证明已排队或已处理。"
		return i.normalizeImport(r.Operation)
	case netdiscochange.ActionUnset, netdiscochange.ActionDiscover, netdiscochange.ActionTokenIssue, netdiscochange.ActionTokenRevoke:
		return false
	}
	return false
}

func (i *managementInput) normalizeImport(action netdiscochange.Action) bool {
	if action == netdiscochange.ActionImportNodes {
		for k := range i.Nodes {
			row := &i.Nodes[k]
			row.MAC = macAddress(row.MAC)
			if row.MAC == "" || !validString(row.Port) || row.VLAN < 0 || row.VLAN > 4095 {
				return false
			}
		}
		return len(i.Nodes) > 0 && len(i.Nodes) <= maxLimit
	}
	for k := range i.ARPs {
		row := &i.ARPs[k]
		row.MAC = macAddress(row.MAC)
		ip := row.IP.Unmap()
		if row.MAC == "" || !usableAddress(ip) || row.DNS != nil && !validString(*row.DNS) {
			return false
		}
		row.IP = ip
	}
	return len(i.ARPs) > 0 && len(i.ARPs) <= maxLimit
}
