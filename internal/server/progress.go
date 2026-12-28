package server

import (
	"context"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/gatework/netops/v2/job"
	"github.com/gatework/netops/v2/operator"
)

// Generated evidence identifiers contain no credentials, target names or device output.
var evidenceID = regexp.MustCompile("^[A-Za-z0-9]{16,64}$")

type publication struct{ field, id string }

type workProgress struct {
	mu               sync.Mutex
	module           string
	notify           func(*mcp.ProgressNotificationParams)
	sequence, rounds int
	refs             []publication
	omitted          int
	completed, total int
	lastBatch        time.Time
}

// Keep observers local to a foreground call. A personal watch ticket belongs to its session.
func observeWork(ctx context.Context, req *mcp.CallToolRequest, op operator.Operation, foregroundWatch bool) (context.Context, *workProgress) {
	// Limit configured defaults as well as explicit flags, including nested
	// provider calls and long-lived watches without progress observers.
	ctx = operator.WithParallelLimit(ctx, maxParallel)
	if op.Effect == "watch" && !foregroundWatch {
		return ctx, nil
	}
	if op.Effect != "watch" && !strings.Contains(op.Effect, "collect") && !strings.Contains(op.Effect, "verify") {
		return ctx, nil
	}
	module, _, _ := strings.Cut(op.ID, ".")
	work := &workProgress{module: module}
	token := req.Params.GetProgressToken()
	switch token.(type) {
	case string, float64, int, int32, int64:
		work.notify = func(p *mcp.ProgressNotificationParams) {
			p.ProgressToken = token
			if ctx.Err() == nil && req.Session != nil {
				// A disconnected client does not change the provider's evidence or retry policy.
				sendCtx, cancel := context.WithTimeout(ctx, 500*time.Millisecond)
				defer cancel()
				if err := req.Session.NotifyProgress(sendCtx, p); err != nil {
					work.notify = nil // Later device completions still record evidence locally.
				}
			}
		}
	}
	ctx = op.WithCollectionProgress(ctx, work.batch, work.published)
	if op.Effect == "watch" {
		ctx = job.Observe(ctx, work.round)
	}
	return ctx, work
}

// The progress number counts observed events; the message reports native units.
// A second batch or round can therefore start at zero without rewinding the token.
func (w *workProgress) send(message string, event map[string]any) {
	if w.notify != nil {
		w.sequence++
		w.notify(&mcp.ProgressNotificationParams{Progress: float64(w.sequence), Message: message, Meta: mcp.Meta{"gatework.dev/progress": event}})
	}
}

func (w *workProgress) batch(done, total int) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.completed, w.total = done, total
	if w.notify == nil || done != 0 && done != total && time.Since(w.lastBatch) < 500*time.Millisecond {
		return
	}
	w.lastBatch = time.Now()
	w.send(fmt.Sprintf("本批设备处理 %d/%d", done, total), map[string]any{"kind": "batch", "completed": done, "total": total})
}

func (w *workProgress) published(module, field, id string) {
	if module != w.module {
		return
	}
	var kind string
	switch field {
	case "collection_id":
		suffix, ok := strings.CutPrefix(id, module+"-")
		if !ok || !evidenceID.MatchString(suffix) {
			return
		}
		kind = "collection_committed"
	case "lookup_id", "snapshot_id":
		if module != "bam" || !evidenceID.MatchString(id) {
			return
		}
		kind = strings.TrimSuffix(field, "_id") + "_committed"
	default:
		return
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	ref := publication{field, id}
	if slices.Contains(w.refs, ref) {
		return
	}
	const maxReferences = 32
	if len(w.refs) == maxReferences {
		w.refs = slices.Delete(w.refs, 0, 1)
		w.omitted++
	}
	w.refs = append(w.refs, ref)
	w.send("采集证据已保存 "+id, map[string]any{"kind": kind, field: id})
}

func (w *workProgress) round(run job.Run) {
	if run.Status != job.StatusSucceeded && run.Status != job.StatusFailed {
		return
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	w.rounds++
	w.send(fmt.Sprintf("已结束 %d 轮观测", w.rounds), map[string]any{"kind": "round", "completed": w.rounds, "status": run.Status})
}

func (w *workProgress) interrupted(ctx context.Context, op string) *mcp.CallToolResult {
	return w.failed(ctx, op, "interrupted")
}

func (w *workProgress) failed(ctx context.Context, op, code string) *mcp.CallToolResult {
	if w == nil {
		return failure(ctx, op, code)
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	var evidence []any
	for _, ref := range w.refs {
		evidence = append(evidence, map[string]any{ref.field: ref.id})
	}
	if w.omitted > 0 {
		evidence = append(evidence, map[string]any{"omitted_earlier_publications": w.omitted})
	}
	if w.total > 0 {
		evidence = append(evidence, map[string]any{"last_observed_batch": map[string]int{"completed": w.completed, "total": w.total}})
	}
	if w.rounds > 0 {
		evidence = append(evidence, map[string]any{"completed_rounds": w.rounds})
	}
	return failureWithEvidence(ctx, op, code, evidence)
}
