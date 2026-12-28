package server

import (
	"context"
	"reflect"
	"slices"

	fd "github.com/gatework/fabric/device"
	fabric "github.com/gatework/fabric/operator"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/operator"
)

// Only Fabric can pin a supplemental read to an earlier collection. The
// original selector is never reused and is never accepted from the client.
type retryBinding struct {
	Source   string `json:"retry_collection_id,omitempty"`
	Parallel int    `json:"parallel_limit,omitempty"`
}

type collectionResponse struct {
	collectionTicket
	retryBinding
}

func (r *collectionRecord) response() collectionResponse {
	return collectionResponse{r.Ticket, r.Retry}
}

func fabricPlanSchema(schema, fields map[string]any) {
	type obj = map[string]any
	fields["retry_collection_id"] = obj{"type": "string", "minLength": 1, "maxLength": 160, "pattern": "^[a-zA-Z0-9_.:-]+$", "description": "已提交的原批次。仅对允许重试的失败设备按原维度补采一次。"}
	// Omit selectors and capability overrides entirely on a retry.
	regular := obj{"oneOf": schema["oneOf"], "not": obj{"required": []string{"retry_collection_id"}}}
	retry := obj{"required": []string{"retry_collection_id"}, "maxProperties": 1}
	schema["oneOf"] = []any{regular, retry}
}

type collectionPreview struct {
	devices    []device.Device
	dimensions []string
	args       map[string]any
	retry      retryBinding
}

func (q *collectionQueue) prepare(ctx context.Context, who Identity, in map[string]any) (collectionPreview, error) {
	if _, ok := in["retry_collection_id"]; !ok {
		devices, dims, err := q.preview(ctx, in)
		return collectionPreview{devices: devices, dimensions: dims, args: in}, err
	}
	var zero collectionPreview
	source, _ := in["retry_collection_id"].(string)
	if source == "" || len(in) != 1 || q.m.module != "fabric" {
		return zero, operator.ErrArguments
	}
	if q.database == "" || !q.allowed(ctx, who) {
		return zero, operator.ErrDenied
	}
	env := q.m.store.Environment()
	history, dims, err := fabric.RetryCollectionTargets(ctx, q.database, env, source)
	if err != nil || len(history) == 0 || len(history) > maxBulkTargets || !q.permitsRetry(ctx, who, history, dims) {
		return zero, operator.ErrDenied
	}
	parallel, err := fabric.RetryParallel(ctx, q.database, env, source)
	if err != nil || parallel < 1 {
		return zero, operator.ErrDenied
	}
	retry := retryBinding{Source: source, Parallel: min(2, parallel)}
	// Preview the exact groups we can dispatch. A thousand failed devices
	// must not become a single oversized selector list.
	ctx = operator.WithParallelLimit(ctx, retry.Parallel)
	args := make(map[string]any)
	if len(dims) > 0 {
		args["dimension"] = dims
	}
	preview := collectionPreview{args: args, retry: retry}
	for group := range slices.Chunk(history, groupSize) {
		args["select"] = collectionSelectors(group)
		targets, actualDims, err := q.preview(ctx, args)
		if err != nil || !slices.EqualFunc(group, targets, sameRetryDevice) || !q.permitsRetry(ctx, who, targets, dims) {
			return zero, operator.ErrDenied
		}
		if preview.dimensions == nil {
			if !retryDimensionsMatch(dims, actualDims) {
				return zero, operator.ErrDenied
			}
			preview.dimensions = actualDims
		} else if !slices.Equal(preview.dimensions, actualDims) {
			return zero, operator.ErrDenied
		}
		preview.devices = append(preview.devices, targets...)
	}
	// The dispatch selector is always rebuilt from the pinned group.
	delete(args, "select")
	return preview, nil
}

// Omitted dimensions include optional VRF reads. Verify that the preview
// covers the full default plan, but do not turn it into an explicit request.
func retryDimensionsMatch(dims, actual []string) bool {
	expected := slices.Clone(dims)
	if len(expected) == 0 {
		for _, d := range fd.Dimensions() {
			expected = append(expected, string(d))
		}
	}
	got := slices.Clone(actual)
	slices.Sort(expected)
	slices.Sort(got)
	return slices.Equal(got, expected)
}

func sameRetryDevice(a, b device.Device) bool {
	// Omitted empty label maps round-trip as nil on the preview wire.
	if len(a.Labels) == 0 {
		a.Labels = nil
	}
	if len(b.Labels) == 0 {
		b.Labels = nil
	}
	return reflect.DeepEqual(a, b)
}

func collectionSelectors(targets []device.Device) []string {
	selected := make([]string, len(targets))
	for i, d := range targets {
		selected[i] = "ip=" + d.Mgmt.String()
	}
	return selected
}

func (q *collectionQueue) permitsRetry(ctx context.Context, who Identity, ds []device.Device, dims []string) bool {
	p := q.m.collectionPolicy(ctx, who)
	return p != nil && p.PermitsCollection(who.Token, "fabric", ds, dims) && p.Permits(who.Token, "fabric", "collect_bulk", ds)
}

func (p *pendingCollection) matches(fresh collectionPreview) bool {
	return p.record.Retry == fresh.retry && slices.Equal(p.record.Ticket.Dimensions, fresh.dimensions) &&
		reflect.DeepEqual(p.devices, fresh.devices) && reflect.DeepEqual(p.args, fresh.args)
}
