package netdisco

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/netip"
	"strconv"
	"strings"

	sdk "github.com/gatework/go-netdisco"
	"github.com/gatework/netops/device"
	"github.com/gatework/netops/inventory"
	"github.com/gatework/netops/operator"
)

type changeInfo struct {
	ChangeID    string         `json:"change_id,omitempty"`
	Status      string         `json:"status"`
	Reference   string         `json:"reference,omitempty"`
	Digest      string         `json:"digest,omitempty"`
	Action      string         `json:"action"`
	Targets     []string       `json:"targets"`
	Receipt     string         `json:"receipt,omitempty"`
	Observation *queueEvidence `json:"observation,omitempty"`
}

// ChangeOperations exposes an explicit handoff until the deployment can safely
// execute. Only the managed HTTP journal can bind these routes.
func (s *Service) ChangeOperations(call func(ctx context.Context, operation, reference string) (object, error)) []operator.Operation {
	if s.personal != nil {
		return nil
	}
	prepare := input(object{
		"device_id":  object{"type": "string", "pattern": "^[a-zA-Z0-9][a-zA-Z0-9._:/@-]{0,127}$"},
		"request_id": object{"type": "string", "pattern": "^[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}$"},
	}, "device_id", "request_id")
	byID := input(object{"change_id": object{"type": "string", "pattern": "^[0-9a-f]{32}$"}}, "change_id")
	route := func(name, desc, effect string, in object) operator.Operation {
		return operator.Operation{ID: module + ".change." + name, Effect: effect, Description: desc, InputSchema: in, OutputSchema: operator.ResultSchemaFor[changeInfo](),
			Invoke: func(ctx context.Context, args object) (object, error) {
				ref := value(args, "change_id")
				if name == "prepare" {
					ref = value(args, "device_id") + "#" + value(args, "request_id")
				}
				ctx, cancel := context.WithTimeout(ctx, queryTimeout)
				defer cancel()
				return call(ctx, name, ref)
			}}
	}
	ops := []operator.Operation{route("prepare", "准备单台清单设备的 discover 作业，用本次请求唯一的 request_id。须在管理主机批准，未验证的部署交给人工处理。", "deploy", prepare)}
	if s.writer != nil {
		ops = append(ops, route("execute", "按已批准的 change_id 一次性提交重新发现。受理不代表后台完成。", "deploy", byID),
			route("verify", "复核本人的发现请求、候选队列记录及最近发现时间。候选记录无法证明作业归属。", "verify", byID))
	}
	return operator.DeclareAccess(ops, []operator.AccessGroup{
		{Effect: "deploy", Permission: "discover", Scope: "change", Names: "change.prepare change.execute"},
		{Effect: "verify", Permission: "discover", Scope: "change", Names: "change.verify"},
	})
}

// Ready indicates that the deployment enabled an independent, verified writer.
func (s *Service) Ready() bool { return s.writer != nil }

// Review freezes one inventory identity and the deployment, without touching
// Netdisco or exposing any credentials. request_id distinguishes new intents.
func (s *Service) Review(ctx context.Context, reference string) (string, []device.Device, string, error) {
	id, key, ok := strings.Cut(reference, "#")
	if !ok || key == "" || s.inventory == "" {
		return "", nil, "", operator.ErrDenied
	}
	inv, err := inventory.ReadFile(ctx, s.inventory)
	if err != nil {
		return "", nil, "", operator.ErrDenied
	}
	d, found := inv.Lookup(id)
	if !found || !d.Mgmt.IsValid() || d.Mgmt.Zone() != "" || d.Mgmt.IsUnspecified() || d.Mgmt.IsMulticast() {
		return "", nil, "", operator.ErrDenied
	}
	body, err := json.MarshalIndent(object{"action": "discover", "request_id": key, "environment": s.environment,
		"installation": s.endpoint, "tenant": s.tenant, "device_id": d.ID, "device": d.Mgmt.String(),
		"queue_account": s.username, "single_device_verified": s.Ready()}, "", "  ")
	if err != nil {
		return "", nil, "", operator.ErrResult
	}
	return string(body), []device.Device{d}, "discover", nil
}

const jobLimit = 100

// Baseline is recorded in an opaque, unique local receipt before the POST.
// The upstream API has neither a client idempotency key nor a returned job ID.
func (s *Service) baseline(ctx context.Context, ip netip.Addr) (string, error) {
	d, err := s.reader.Devices.Get(ctx, ip)
	if err != nil || addr(d.IP) != ip {
		return "", operator.ErrDenied
	}
	jobs, err := s.writer.Queue.Jobs(ctx, sdk.JobFilter{Device: ip.String(), Action: "discover", Limit: new(jobLimit)})
	if err != nil {
		return "", err
	}
	var last int64
	for _, j := range jobs {
		if addr(field(j.Device)) != ip || field(j.Action) != "discover" || j.Job <= 0 {
			return "", operator.ErrResult
		}
		switch field(j.Status) {
		case "done", "failed", "info", "error":
			last = max(last, j.Job)
		default:
			return "", errors.New("netdisco: existing discovery not terminal")
		}
	}
	// Older running workers also have status "queued". Do not miss one
	// merely because newer records filled the bounded history window.
	if len(jobs) >= jobLimit {
		active, err := s.writer.Queue.Jobs(ctx, sdk.JobFilter{Device: ip.String(), Action: "discover", Status: "queued", Limit: new(1)})
		if err != nil {
			return "", err
		}
		if len(active) != 0 {
			return "", errors.New("netdisco: existing discovery not terminal")
		}
	}
	return rand.Text() + "." + strconv.FormatInt(last, 10) + "." + stampDigest(d.LastDiscover), nil
}

func stampDigest(stamp *string) string {
	sum := sha256.Sum256([]byte(field(stamp)))
	return hex.EncodeToString(sum[:])
}

// Submit dispatches exactly one fixed action after the gateway has rechecked
// the authorization and committed the receipt. Never retry a lost response.
func (s *Service) Submit(ctx context.Context, ip netip.Addr, record func(string) error) (string, string, error) {
	if !s.Ready() || record == nil {
		return "", "failed", operator.ErrDenied
	}
	receipt, err := s.baseline(ctx, ip)
	if err != nil {
		return "", "failed", err
	}
	if err = record(receipt); err != nil {
		return "", "failed", err
	}
	err = s.writer.Queue.Submit(ctx, []sdk.JobSpec{{Action: "discover", Device: ip.String()}})
	switch {
	case errors.Is(err, sdk.ErrWriteUnconfirmed):
		return receipt, "unconfirmed", nil
	case err != nil:
		return receipt, "failed", nil //nolint:nilerr // A definitive upstream rejection is a journal outcome, not an uncertain dispatch error.
	default:
		return receipt, "accepted", nil
	}
}

type queueEvidence struct {
	Correlation      string         `json:"correlation"`
	Candidates       []jobCandidate `json:"candidates"`
	LastDiscover     *string        `json:"last_discover"`
	TimestampChanged bool           `json:"timestamp_changed"`
	WindowFull       bool           `json:"window_full"`
}

type jobCandidate struct {
	Job      int64   `json:"job"`
	Status   string  `json:"status"`
	Entered  *string `json:"entered"`
	Finished *string `json:"finished"`
}

// Observe reports evidence only. Even a single newer job belonging to this
// account may have been scheduled independently.
func (s *Service) Observe(ctx context.Context, ip netip.Addr, receipt string) (any, error) {
	parts := strings.Split(receipt, ".")
	if !s.Ready() || len(parts) != 3 {
		return nil, operator.ErrDenied
	}
	last, err := strconv.ParseInt(parts[1], 10, 64)
	if err != nil || last < 0 {
		return nil, operator.ErrResult
	}
	jobs, err := s.writer.Queue.Jobs(ctx, sdk.JobFilter{Device: ip.String(), Action: "discover", Username: s.username, Limit: new(jobLimit)})
	if err != nil {
		return nil, err
	}
	d, err := s.reader.Devices.Get(ctx, ip)
	if err != nil {
		return nil, err
	}
	if addr(d.IP) != ip {
		return nil, operator.ErrResult
	}
	out := queueEvidence{Candidates: []jobCandidate{}, Correlation: "none", LastDiscover: d.LastDiscover,
		TimestampChanged: stampDigest(d.LastDiscover) != parts[2], WindowFull: len(jobs) >= jobLimit}
	for _, j := range jobs {
		if addr(field(j.Device)) != ip || field(j.Action) != "discover" || field(j.Username) != s.username || j.Job <= last {
			continue
		}
		if len(out.Candidates) >= jobLimit {
			break
		}
		out.Candidates = append(out.Candidates, jobCandidate{Job: j.Job, Status: field(j.Status), Entered: j.Entered, Finished: j.Finished})
	}
	switch {
	case out.WindowFull || len(out.Candidates) > 1:
		out.Correlation = "ambiguous"
	case len(out.Candidates) == 1:
		out.Correlation = "candidate"
	}
	if b, err := json.Marshal(out); err != nil || len(b) > maxResult-4096 {
		return nil, operator.ErrResult
	}
	return out, nil
}
