package observe

import (
	"context"
	"database/sql"
	"encoding/json"
	"strings"
	"time"

	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/operator"
	env "github.com/gatework/netops/v2/store/environment"
)

// PathBinding is the expected inventory identity, port and observation span.
// The command adapter supplies these without linking query clients to the suite.
type PathBinding struct {
	Environment, DeviceKey, Management, Interface, Region string
	First, Last, Now, Cutoff                              time.Time
}

// PathPort replays only local assurance observations. Lookup is bounded, never
// polls a provider, and returns no inventory, host, item, alert or secret fields.
func (r *Runtime) PathPort(ctx context.Context, q PathBinding) (collection, state string) {
	if !r.managed || q.Environment != r.environment || q.DeviceKey == "" || operator.DeviceAuthorization(ctx) == nil {
		return "", ""
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	inv, err := r.inventory.Read(ctx, r.path)
	if err != nil {
		return "", ""
	}
	var matches []target
	for _, t := range r.visible(ctx, "assurance", inv) {
		d := t.device
		if q.Region != "" && d.Site != q.Region || d.Mgmt.String() != q.Management || cache.DeviceKey(d, d.Labels["view"]) != q.DeviceKey {
			continue
		}
		if strings.EqualFold(t.Port, q.Interface) || strings.EqualFold(t.Netdisco.Port, q.Interface) {
			matches = append(matches, t)
		}
	}
	if len(matches) != 1 {
		return "", ""
	}
	return r.replayPort(ctx, q, matches[0])
}

func (r *Runtime) replayPort(ctx context.Context, q PathBinding, match target) (string, string) {
	path, err := env.Path(r.root, r.environment)
	if err != nil {
		return "", ""
	}
	if q.First.IsZero() || q.Last.Before(q.First) || q.Last.After(q.Now) || q.First.Before(q.Cutoff) {
		return "", ""
	}
	since := q.Last.Add(-min(defaultJoinSkew, r.maxJoinSkew))
	if since.Before(q.Cutoff) {
		since = q.Cutoff
	}
	ref := env.CollectionRef{Module: "assurance", Environment: r.environment}
	batches, err := env.DeviceRunsSince(ctx, path, ref, q.DeviceKey, since, func(d device.Device) bool {
		return (q.Region == "" || d.Site == q.Region) && d.ID == match.DeviceID && d.Mgmt == match.device.Mgmt && d.Platform == match.device.Platform && r.allowed(ctx, "assurance", d)
	})
	if err != nil || len(batches) == 0 {
		return "", ""
	}
	batch, err := r.portBatch(ctx, path, ref, q.DeviceKey, match, batches)
	if err != nil || batch == "" {
		return "", ""
	}
	// A projection match is only a candidate. Recheck authorization, the
	// complete receipt and observation integrity before returning any facts.
	s, err := r.replay(ctx, path, "assurance", batch, []target{match})
	if err != nil || ctx.Err() != nil || !r.portComparable(q, match, s) {
		return "", ""
	}
	return s.Collection, s.Assessment
}

// Inspect the authorized device's projections in one read generation.
// Reopening the store twice per unrelated port can exhaust the lookup budget.
// Stop at the first matching binding even if its assessment is inconclusive.
func (r *Runtime) portBatch(ctx context.Context, path string, ref env.CollectionRef, key string, match target, batches []string) (string, error) {
	if len(batches) == 1 {
		return batches[0], nil
	}
	identity := r.identity(match.binding)
	var selected string
	err := env.Read(ctx, path, func(db *sql.DB) error {
		for _, id := range batches {
			ref.ID = id
			payload, err := env.ReadProjectionInView(ctx, db, ref, key)
			if err != nil {
				return err
			}
			var record saved
			if json.Unmarshal(payload, &record) != nil || record.Version != 1 || record.Identity == "" || record.Snapshot.Collection != id {
				return operator.ErrResult
			}
			if record.Snapshot.Device == match.DeviceID && record.Snapshot.Port == match.Port && record.Identity == identity {
				selected = id
				break
			}
		}
		return ctx.Err()
	})
	return selected, err
}

func (r *Runtime) portComparable(q PathBinding, t target, s Snapshot) bool {
	if s.Assessment != "observed_up" && s.Assessment != "observed_down" && s.Assessment != "conflicting_states" {
		return false
	}
	if s.Netdisco == nil || s.Netdisco.Address != q.Management || s.Netdisco.Port != t.Netdisco.Port ||
		s.Netdisco.IfIndex == nil || *s.Netdisco.IfIndex != t.Zabbix.IfIndex || s.Zabbix == nil || s.Zabbix.Host.ID != t.Zabbix.HostID {
		return false
	}
	var status time.Time
	for _, item := range s.Zabbix.Samples {
		if item.Role != "oper_status" {
			continue
		}
		if !status.IsZero() || item.ObservedAt == nil || item.ItemID != t.Zabbix.Items["oper_status"] || item.Status != "current" {
			return false
		}
		status = *item.ObservedAt
	}
	first, last := q.First, q.Last
	if first.IsZero() || last.Before(first) || first.Before(q.Cutoff) || last.After(q.Now) {
		return false
	}
	for _, at := range []time.Time{s.QueriedAt, s.Netdisco.DiscoveredAt(), status} {
		if at.IsZero() || at.Before(q.Cutoff) || at.After(q.Now) {
			return false
		}
		if at.Before(first) {
			first = at
		}
		if at.After(last) {
			last = at
		}
	}
	return last.Sub(first) <= min(r.maxJoinSkew, defaultJoinSkew)
}
