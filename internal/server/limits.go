package server

import (
	"context"
	"errors"
	"maps"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"golang.org/x/time/rate"

	"github.com/gatework/netops/v2/collection"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/operator"
)

const (
	maxTargets  = collection.MaxSyncTargets
	maxRounds   = 10
	maxParallel = collection.MaxSyncParallel
)

var errRateLimited = errors.New("managed: rate limited")

type targetBudget struct {
	window       int64
	used, active int
	writer       bool
	last         time.Time
}

// Limits shares target admission across all authenticated users and modules of one service.
type Limits struct {
	// Supplied once by the host. Each group gets a new byte budget and
	// shares the same many-connection pool as foreground MCP requests.
	bindWorker           func(context.Context) (context.Context, error)
	mu                   sync.Mutex
	global               *rate.Limiter
	targets              map[string]*targetBudget
	active               int
	fleet                bool
	window               int64
	unknown, maxSpecific int
	changes              map[string]chan struct{}
}

// NewLimits permits sixteen simultaneous online operations, at most two per
// device. A write or an operation with unresolved targets requires exclusive use.
func NewLimits() *Limits {
	return &Limits{changes: map[string]chan struct{}{}, global: rate.NewLimiter(8, 64), targets: map[string]*targetBudget{}}
}

// NewLimitsWithWorkers enables background collections. The host supplies
// its own session binder so no device adapter leaks into the MCP transport.
func NewLimitsWithWorkers(bind func(context.Context) (context.Context, error)) *Limits {
	limits := NewLimits()
	limits.bindWorker = bind
	return limits
}

func (l *Limits) acquire(ctx context.Context, keys []string, write bool, rounds int) (func(), error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if len(keys) > maxTargets || rounds < 1 || rounds > maxRounds {
		return nil, errRateLimited
	}
	keys = slices.Clone(keys)
	slices.Sort(keys)
	keys = slices.Compact(keys)
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	fleet := len(keys) == 0
	if l.active >= 16 || l.fleet || fleet && l.active > 0 || l.global.TokensAt(now) < float64(rounds) {
		return nil, errRateLimited
	}
	l.trim(now, len(keys))
	window := now.Unix() / 60
	if l.window != window {
		l.window, l.unknown, l.maxSpecific = window, 0, 0
	}
	if fleet && l.maxSpecific+l.unknown+rounds > 120 {
		return nil, errRateLimited
	}
	for _, key := range keys {
		b := l.targets[key]
		if b == nil {
			if len(l.targets) >= 4096 {
				return nil, errRateLimited
			}
			b = &targetBudget{window: window, last: now}
			l.targets[key] = b
		}
		if b.window != window {
			b.window, b.used = window, 0
		}
		if b.active >= 2 || b.writer || write && b.active != 0 || b.used+l.unknown+rounds > 120 {
			return nil, errRateLimited
		}
	}
	l.global.AllowN(now, rounds)
	l.active++
	l.fleet = fleet
	if fleet {
		l.unknown += rounds
	}
	for _, key := range keys {
		b := l.targets[key]
		b.used += rounds
		l.maxSpecific = max(l.maxSpecific, b.used)
		b.active++
		b.writer = write
		b.last = now
	}
	return func() {
		l.mu.Lock()
		defer l.mu.Unlock()
		l.active--
		if fleet {
			l.fleet = false
		}
		for _, key := range keys {
			b := l.targets[key]
			b.active--
			b.writer = false
		}
	}, nil
}

func (l *Limits) trim(now time.Time, incoming int) {
	if len(l.targets)+incoming > 4096 {
		maps.DeleteFunc(l.targets, func(_ string, b *targetBudget) bool { return b.active == 0 && now.Sub(b.last) > time.Minute })
	}
}

// A concurrent retry observes the outcome of the same change. It must not
// compete for its own exclusive device reservation or consume an extra approval.
func (l *Limits) beginChange(ctx context.Context, id string) (func(), error) {
	l.mu.Lock()
	if done, ok := l.changes[id]; ok {
		l.mu.Unlock()
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-done:
			return nil, nil //nolint:nilnil // The caller reads the original execution state.
		}
	}
	if len(l.changes) >= 64 {
		l.mu.Unlock()
		return nil, errRateLimited
	}
	done := make(chan struct{})
	l.changes[id] = done
	l.mu.Unlock()
	return func() { l.mu.Lock(); delete(l.changes, id); close(done); l.mu.Unlock() }, nil
}

func (m *Managed) admit(ctx context.Context, op operator.Operation, args map[string]any) (func(), error) {
	a := m.access[op.ID]
	switch {
	case a.Scope == "change" || strings.HasPrefix(op.ID, m.module+".collection."): // The executor admits the freshly resolved immutable target set.
		return nil, nil //nolint:nilnil // A local-only call holds no device reservation.
	case op.Effect == "watch", op.Effect == "collect", op.Effect == "verify", strings.Contains(op.Effect, "collect+"), strings.Contains(op.Effect, "verify+"):
	default:
		return nil, nil //nolint:nilnil // Offline operations consume no device budget.
	}
	var keys []string
	switch {
	case m.module == "assurance":
		keys = []string{"service:netdisco", "service:zabbix"}
	case m.module == "zabbix":
		keys = []string{"service:zabbix"}
	case m.module == "netdisco":
		// A read uses the Netdisco API, not a connection to the entire device fleet.
		keys = []string{"service:netdisco"}
	case a.Scope == "inventory":
		// selectTargets replaced user selectors with normalized inventory addresses.
		targets, _ := args["select"].([]string)
		for _, target := range targets {
			ip, err := netip.ParseAddr(strings.TrimPrefix(target, "ip="))
			if err != nil {
				return nil, errRateLimited
			}
			keys = append(keys, ip.Unmap().String())
		}
	case a.Scope == "receipt":
		ref, _ := args["reference"].(string)
		change, err := m.store.Receipt(ctx, m.module, ref)
		if err == nil {
			keys = deviceKeys(change.Plan.Devices)
		}
	}
	rounds := 1
	if n, ok := args["rounds"].(float64); ok && n >= 1 && n <= maxRounds {
		rounds = int(n)
	}
	if addresses, ok := ctx.Value(reservedAddressesKey{}).([]string); ok {
		// A targeted collection writes the local device cache; serialize it with any other work on the same controller.
		return m.limits.acquire(ctx, addresses, true, rounds)
	}
	return m.limits.acquire(ctx, keys, false, rounds)
}

func deviceKeys(devices []device.Device) []string {
	keys := make([]string, 0, len(devices))
	for _, d := range devices {
		if !d.Mgmt.IsValid() {
			return nil
		}
		keys = append(keys, d.Mgmt.Unmap().String())
	}
	return keys
}

type reservedAddressesKey struct{}

// Exact positive addresses give the admission layer a finite upper bound.
// An arbitrary selector, a native lookup, or an old provider retains fleet exclusivity.
func freezeAddressSelection(ctx context.Context, op operator.Operation, args map[string]any) context.Context {
	selected, err := selectors(args, "select")
	if err != nil || len(selected) == 0 {
		return ctx
	}
	addresses := make([]netip.Addr, 0, len(selected))
	keys := make([]string, 0, len(selected))
	for _, item := range selected {
		addr, err := netip.ParseAddr(strings.TrimPrefix(item, "ip="))
		if err != nil || addr.Zone() != "" {
			return ctx
		}
		addr = addr.Unmap()
		addresses = append(addresses, addr)
		keys = append(keys, addr.String())
	}
	frozen, ok := op.FreezeAddresses(ctx, addresses)
	if !ok {
		return ctx
	}
	return context.WithValue(frozen, reservedAddressesKey{}, keys)
}
