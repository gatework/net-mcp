package server

import (
	"context"
	"database/sql"
	"encoding/json"
	"slices"

	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/operator"
	"github.com/gatework/netops/v2/store/environment"
)

// BindCollectionStore pins the same private environment the providers use.
// Call before serving. The client and the job file can never supply a path.
func (m *Managed) BindCollectionStore(target string) error {
	if m.bulk == nil {
		return nil
	}
	path, err := environment.Path(target, m.store.Environment())
	if err != nil {
		return err
	}
	m.bulk.database = path
	return nil
}

// The opaque snapshot commits to provider options and inventory attributes.
// Only stable device keys are needed to verify a publication after a restart.
func (r collectionRecord) planDigest() evidence.Digest {
	t := r.Ticket
	body, _ := json.Marshal([]any{t.ID, r.Actor, r.Token, r.Environment, r.Module, t.Expires, t.Targets, t.GroupSize, t.Dimensions, r.Groups, r.Snapshot})
	return evidence.DigestString(string(body))
}

// recoverTicket is strictly read-only. Only one group may be between durable
// dispatch and durable acknowledgement. Never re-resolve a stale selector.
func (q *collectionQueue) recoverTicket(ctx context.Context, r collectionRecord) (collectionTicket, error) {
	t := &r.Ticket
	if r.Groups == nil && r.Snapshot == "" {
		// Old receipts counted every member of a published group as successful.
		// Preserve their identifiers but no longer assert a per-device outcome.
		t.Committed, t.Completed, t.Unconfirmed = t.Completed, 0, t.Targets
		return *t, nil
	}
	if !r.Snapshot.Valid() || t.Digest != r.planDigest() || r.Dispatched < 0 || r.Dispatched > len(r.Groups) ||
		len(t.Collections) > r.Dispatched || r.Dispatched-len(t.Collections) > 1 || t.Committed != t.Completed+t.Failed ||
		t.Committed+t.Unconfirmed+t.Unstarted != t.Targets {
		return collectionTicket{}, operator.ErrResult
	}
	if (t.State == "interrupted" || t.State == "cancelled") && r.Dispatched > len(t.Collections) {
		q.confirmGroup(ctx, &r, "")
	}
	return *t, nil
}

// confirmGroup accepts only a single outstanding publication owned by this
// job. A missing hold, duplicate publication or identity mismatch leaves the
// whole group unconfirmed. No command bodies or live inventory are needed.
func (q *collectionQueue) confirmGroup(ctx context.Context, r *collectionRecord, reported string) bool {
	t := &r.Ticket
	filter := environment.Hold{Kind: "job", Owner: t.ID}
	holds, more, err := environment.ListHolds(ctx, q.database, r.Environment, filter, len(r.Groups), 0)
	if err != nil || more || len(holds) != r.Dispatched {
		return false
	}
	var id string
	for _, h := range holds {
		if slices.Contains(t.Collections, h.CollectionID) {
			continue
		}
		if id != "" {
			return false
		}
		id = h.CollectionID
	}
	if id == "" || reported != "" && reported != id {
		return false
	}
	ref := environment.CollectionRef{Environment: r.Environment, Module: r.Module, ID: id}
	keys := r.Groups[r.Dispatched-1]
	rows, err := environment.ListMembers(ctx, q.database, ref, 0, groupSize+1)
	if err != nil || len(rows) != len(keys) || t.Unconfirmed != len(keys) {
		return false
	}
	completed := 0
	err = environment.Read(environment.WithPrivateEnvironment(ctx, r.Environment), q.database, func(db *sql.DB) error {
		for _, row := range rows {
			if !slices.Contains(keys, row.Key) {
				return operator.ErrResult
			}
			receipt, err := environment.ReadReceipt(ctx, db, id, row.Key)
			if err != nil {
				return err
			}
			if completedMember(receipt, t.Dimensions) {
				completed++
			}
		}
		return nil
	})
	if err != nil {
		return false
	}
	t.Collections = append(t.Collections, id)
	t.Committed += len(keys)
	t.Completed += completed
	t.Failed += len(keys) - completed
	t.Unconfirmed -= len(keys)
	return true
}

func completedMember(r cache.Receipt, dimensions []string) bool {
	if r.Failure != "" || r.StorageFailure != "" || r.CloseFailure != "" || r.IdentityConflict() || len(r.Dimensions) == 0 {
		return false
	}
	for _, d := range r.Dimensions {
		if !d.Status.Complete() || !d.Source.Available() || d.HasFallback() {
			return false
		}
	}
	for _, name := range dimensions {
		if name != "all" && !slices.ContainsFunc(r.Dimensions, func(d cache.DimensionReceipt) bool { return string(d.Dimension) == name }) {
			return false
		}
	}
	return true
}
