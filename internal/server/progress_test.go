package server

import (
	"bytes"
	"encoding/json"
	"fmt"
	"slices"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/gatework/netops/v2/job"
)

func TestInterruptedProgressKeepsOnlyCommittedEvidence(t *testing.T) {
	t.Parallel()
	var events []*mcp.ProgressNotificationParams
	work := workProgress{module: "wireless", notify: func(p *mcp.ProgressNotificationParams) { events = append(events, p) }}
	ids := []string{"wireless-ABCDEFGHIJKLMNOPQRSTUVWX", "wireless-ZYXWVUTSRQPONMLKJIHGFEDC"}
	work.published("wireless", "collection_id", "private output")
	work.published("swtele", "collection_id", "swtele-ABCDEFGHIJKLMNOPQRSTUVWXYZ")
	work.batch(0, 1)
	work.batch(1, 1)
	for _, id := range ids {
		work.published("wireless", "collection_id", id)
	}
	work.published("wireless", "collection_id", ids[0])
	work.round(job.Run{Status: job.StatusSucceeded, Summary: "private output"})
	work.round(job.Run{Status: job.StatusCancelled})
	work.batch(0, 4)
	work.batch(2, 4) // Throttled for notifications; still actual native progress.
	if len(events) < 6 || len(events) > 7 {
		t.Fatalf("got %d events", len(events))
	}
	for i, p := range events {
		if p.Progress != float64(i+1) {
			t.Fatalf("progress %v at %d", p.Progress, i)
		}
	}
	public, err := json.Marshal(events)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(public, []byte("private output")) || bytes.Contains(public, []byte("swtele")) {
		t.Fatal("progress disclosed native text or an unrelated collection")
	}
	r := work.interrupted(t.Context(), "wireless.watch")
	var doc struct {
		Evidence []struct {
			Collection string                         `json:"collection_id"`
			Rounds     int                            `json:"completed_rounds"`
			Batch      struct{ Completed, Total int } `json:"last_observed_batch"`
		}
	}
	data, err := json.Marshal(r.StructuredContent)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}
	if !r.IsError || len(doc.Evidence) != 4 || !slices.Equal(ids, []string{doc.Evidence[0].Collection, doc.Evidence[1].Collection}) ||
		doc.Evidence[2].Batch.Completed != 2 || doc.Evidence[2].Batch.Total != 4 || doc.Evidence[3].Rounds != 1 {
		t.Fatalf("unexpected interruption %s", data)
	}
}

func TestProgressWithoutNotificationsBoundsPartialEvidence(t *testing.T) {
	t.Parallel()
	work := workProgress{module: "bam"}
	for i := range 40 {
		work.published("bam", "snapshot_id", fmt.Sprintf("%026d", i))
	}
	work.batch(2, 3)
	r := work.interrupted(t.Context(), "bam.dns.zone.list.refresh")
	data, err := json.Marshal(r.StructuredContent)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Count(data, []byte(`"snapshot_id"`)) != 32 || !bytes.Contains(data, []byte(`"omitted_earlier_publications":8`)) ||
		!bytes.Contains(data, []byte(`"last_observed_batch":{"completed":2,"total":3}`)) {
		t.Fatalf("missing bounded partial evidence %s", data)
	}
}
