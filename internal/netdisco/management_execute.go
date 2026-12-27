package netdisco

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"encoding/json/jsontext"
	"errors"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"strings"

	sdk "github.com/gatework/go-netdisco"
	"github.com/gatework/net-mcp/internal/netdiscochange"
	"github.com/gatework/netops/v2/operator"
)

// The upstream user endpoint can create missing users even on revoke.
// Require a unique, pre-existing service account before touching that endpoint.
func (s *Service) serviceAccount(ctx context.Context, name string) (sdk.User, error) {
	if _, ok := s.management.accounts[name]; !ok || s.tenant != "" || s.management.user == nil {
		return sdk.User{}, operator.ErrDenied
	}
	rows, err := s.management.user.Users.List(ctx)
	if err != nil {
		return sdk.User{}, err
	}
	var found sdk.User
	for _, u := range rows {
		if u.Username != name {
			continue
		}
		if found.Username != "" || !u.IsTokenAuthOnly || u.IsAdmin || u.CanControlPorts || u.IsLDAP || u.IsRADIUS || u.IsTACACS {
			return sdk.User{}, operator.ErrDenied
		}
		found = u
	}
	if found.Username == "" {
		return sdk.User{}, operator.ErrDenied
	}
	return found, nil
}

func (r *managementReview) jobAction() string {
	if r.Operation == netdiscochange.ActionImportNodes {
		return netdiscochange.ActionMACSuck.String()
	}
	if r.Operation == netdiscochange.ActionImportARPs {
		return netdiscochange.ActionARPNip.String()
	}
	return r.Operation.String()
}

func (s *Service) preflight(ctx context.Context, r managementReview, client *sdk.Client) (string, error) {
	switch r.Operation {
	case netdiscochange.ActionTokenIssue, netdiscochange.ActionTokenRevoke:
		u, err := s.serviceAccount(ctx, r.Input.Username)
		if err != nil {
			return "", err
		}
		if r.Operation == netdiscochange.ActionTokenIssue {
			policy := s.management.accounts[r.Input.Username]
			if r.Policy == nil || *r.Policy != policy || r.EffectiveACL == nil || policy.effectiveACL(u) != *r.EffectiveACL {
				return "", operator.ErrDenied
			}
		}
	case netdiscochange.ActionQueueDelete, netdiscochange.ActionFieldWrite:
		if _, err := s.fieldState(ctx, r); err != nil {
			return "", err
		}
	case netdiscochange.ActionImportNodes, netdiscochange.ActionImportARPs, netdiscochange.ActionMACSuck, netdiscochange.ActionARPNip:
		return s.baseline(ctx, addr(r.IP), client, r.jobAction())
	case netdiscochange.ActionDiscover, netdiscochange.ActionUnset:
		return "", operator.ErrDenied
	}
	return rand.Text(), nil
}

func (s *Service) fieldState(ctx context.Context, r managementReview) (bool, error) {
	ip := addr(r.IP)
	d, err := s.reader.Devices.Get(ctx, ip)
	if err != nil {
		return false, err
	}
	if addr(d.IP) != ip {
		return false, operator.ErrDenied
	}
	fields := d.CustomFields
	if r.Input.Port != "" {
		ref, err := sdk.NewPortRef(ip, r.Input.Port)
		if err != nil {
			return false, operator.ErrArguments
		}
		port, err := s.reader.Ports.Get(ctx, ref)
		if err != nil {
			return false, err
		}
		if !atPort(ref, port.IP, port.Port) {
			return false, operator.ErrDenied
		}
		fields = port.CustomFields
	}
	var current string
	return json.Unmarshal(fields[r.Input.Field], &current) == nil && current == r.Input.Value, nil
}

// ExecuteManagement issues one immutable write after the journal has recorded
// the dispatch. Only the local control handler can supply a token recipient.
func (s *Service) ExecuteManagement(
	ctx context.Context,
	review string,
	record func(string) error,
	deliver func(string),
) (netdiscochange.Outcome, error) {
	var r managementReview
	if json.Unmarshal([]byte(review), &r) != nil || r.Version != netdiscochange.ReviewVersion ||
		record == nil || (r.Operation == netdiscochange.ActionTokenIssue) != (deliver != nil) {
		return netdiscochange.Outcome{}, operator.ErrDenied
	}
	client := s.managedWriter(r.Operation)
	if client == nil || s.management.names[client] != r.Writer {
		return netdiscochange.Outcome{}, operator.ErrDenied
	}
	receipt, err := s.preflight(ctx, r, client)
	if err != nil {
		return netdiscochange.Outcome{}, err
	}
	if err = record(receipt); err != nil {
		return netdiscochange.Outcome{}, err
	}
	out, err := s.sendManagement(ctx, r, client, deliver)
	out.Receipt = receipt
	// Never persist upstream messages, which may echo request bodies.
	switch {
	case errors.Is(err, sdk.ErrWriteUnconfirmed):
		out.Status = netdiscochange.StatusUnconfirmed
	case err != nil:
		out.Status = netdiscochange.StatusFailed
	}
	return out, nil
}

func (s *Service) sendManagement(
	ctx context.Context,
	r managementReview,
	c *sdk.Client,
	deliver func(string),
) (netdiscochange.Outcome, error) {
	i, ip := r.Input, addr(r.IP)
	accepted := netdiscochange.Outcome{Status: netdiscochange.StatusAccepted}
	verified := netdiscochange.Outcome{Status: netdiscochange.StatusVerified}
	switch r.Operation {
	case netdiscochange.ActionMACSuck, netdiscochange.ActionARPNip:
		return accepted, c.Queue.Submit(ctx, []sdk.JobSpec{{Action: r.Operation.String(), Device: r.IP}})
	case netdiscochange.ActionImportNodes:
		return accepted, c.Devices.ImportNodes(ctx, ip, i.Nodes)
	case netdiscochange.ActionImportARPs:
		return accepted, c.Devices.ImportARPs(ctx, ip, i.ARPs)
	case netdiscochange.ActionFieldWrite:
		err := c.Queue.Submit(ctx, []sdk.JobSpec{{Action: "cf_" + i.Field, Device: r.IP, Port: i.Port, Extra: i.Value}})
		if err != nil {
			return netdiscochange.Outcome{}, err
		}
		if matches, err := s.fieldState(ctx, r); err != nil || !matches {
			return netdiscochange.Outcome{}, sdk.ErrWriteUnconfirmed
		}
		return verified, nil
	case netdiscochange.ActionQueueDelete:
		count, err := deleteMatching(ctx, c, ip, i)
		if err != nil {
			return netdiscochange.Outcome{}, err
		}
		accepted.DeletedJobs = &count
		return accepted, nil
	case netdiscochange.ActionTokenIssue:
		return verified, s.issueAccount(ctx, r, deliver)
	case netdiscochange.ActionTokenRevoke:
		if err := c.Users.RevokeToken(ctx, i.Username); err != nil {
			return netdiscochange.Outcome{}, err
		}
		if u, err := s.serviceAccount(ctx, i.Username); err != nil || u.TokenHint != nil {
			return netdiscochange.Outcome{}, sdk.ErrWriteUnconfirmed
		}
		return verified, nil
	case netdiscochange.ActionDiscover, netdiscochange.ActionUnset:
		return netdiscochange.Outcome{}, operator.ErrDenied
	}
	return netdiscochange.Outcome{}, operator.ErrDenied
}

func deleteMatching(ctx context.Context, c *sdk.Client, ip netip.Addr, i managementInput) (int64, error) {
	if !usableAddress(ip) || i.Action == "" && i.Backend == "" {
		return 0, operator.ErrArguments
	}
	if i.Backend == "" {
		return c.Devices.DeleteJobs(ctx, ip, sdk.DeviceJobDeleteOptions{Action: i.Action})
	}
	return c.Queue.Delete(ctx, sdk.JobDeleteOptions{Device: ip.String(), Backend: i.Backend, Action: i.Action})
}

func (r *managementReview) matchesGrant(u sdk.User) bool {
	return r.Policy != nil && r.EffectiveACL != nil && u.TokenHint != nil && len(*u.TokenHint) == 8 &&
		u.IsTokenPermanent == r.Policy.Permanent && u.TokenACL == *r.EffectiveACL
}

func (s *Service) issueAccount(ctx context.Context, r managementReview, deliver func(string)) error {
	i := r.Input
	policy := s.management.accounts[i.Username]
	req := sdk.TokenRequest{Username: i.Username, Permanent: policy.Permanent}
	// Preserve the upstream distinction between omission and explicit clearing.
	if policy.TokenACL != "" {
		req.TokenACL = &policy.TokenACL
	}
	grant, err := s.management.user.Users.IssueToken(ctx, req)
	if err != nil {
		return err
	}
	u, err := s.serviceAccount(ctx, i.Username)
	if err != nil || !r.matchesGrant(u) || grant.Username != i.Username ||
		grant.Permanent != u.IsTokenPermanent || grant.TokenACL != u.TokenACL || !strings.HasSuffix(grant.APIKey, *u.TokenHint) {
		return sdk.ErrWriteUnconfirmed
	}
	deliver(grant.APIKey)
	return nil
}

// Match the entire import payload, ignoring whitespace and object key order.
// Decoding into structs would equate a missing VLAN with an explicit VLAN 0.
func (r *managementReview) jobMatcher() func(sdk.Job) bool {
	var payload any
	switch r.Operation {
	case netdiscochange.ActionImportNodes:
		payload = r.Input.Nodes
	case netdiscochange.ActionImportARPs:
		payload = r.Input.ARPs
	case netdiscochange.ActionMACSuck, netdiscochange.ActionARPNip, netdiscochange.ActionDiscover,
		netdiscochange.ActionQueueDelete, netdiscochange.ActionFieldWrite, netdiscochange.ActionTokenIssue, netdiscochange.ActionTokenRevoke, netdiscochange.ActionUnset:
		return nil
	}
	raw, err := json.Marshal(payload)
	want := jsontext.Value(raw)
	order := jsontext.ReorderRawObjects(true)
	if err != nil || want.Format(order) != nil {
		return func(sdk.Job) bool { return false }
	}
	return func(j sdk.Job) bool {
		got := jsontext.Value(field(j.Subaction))
		return got.Format(order) == nil && bytes.Equal(want, got)
	}
}

// Only a supplemental read may be unavailable. Authorization failures and
// contradictory results still fail verification, and no write is retried.
func observationFailure(ctx context.Context, err error) (any, error) {
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	upstream, hasStatus := errors.AsType[*sdk.HTTPError](err)
	_, transport := errors.AsType[*url.Error](err)
	unavailable := transport || errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, context.DeadlineExceeded)
	if hasStatus {
		status := upstream.StatusCode
		unavailable = status >= 500 || status == http.StatusRequestTimeout || status == http.StatusTooManyRequests
	}
	if !unavailable {
		return nil, err
	}
	return queueEvidence{Correlation: "unavailable", Candidates: []jobCandidate{}}, nil
}

// ObserveManagement reports current, bounded evidence without retrying a write.
func (s *Service) ObserveManagement(ctx context.Context, review, receipt string) (any, error) {
	var r managementReview
	if json.Unmarshal([]byte(review), &r) != nil || receipt == "" {
		return nil, operator.ErrDenied
	}
	c := s.managedWriter(r.Operation)
	if c == nil {
		return nil, operator.ErrDenied
	}
	i := r.Input
	e := queueEvidence{Correlation: "current_state", Candidates: []jobCandidate{}}
	switch r.Operation {
	case netdiscochange.ActionQueueDelete:
		rows, err := c.Queue.Jobs(ctx, sdk.JobFilter{Device: r.IP, Action: i.Action, Backend: i.Backend, Limit: new(jobLimit)})
		if err != nil {
			return observationFailure(ctx, err)
		}
		for _, row := range rows {
			if addr(field(row.Device)) != addr(r.IP) || i.Action != "" && field(row.Action) != i.Action || i.Backend != "" && field(row.Backend) != i.Backend {
				return nil, operator.ErrResult
			}
		}
		e.RemainingJobs = new(len(rows))
		e.WindowFull = len(rows) >= jobLimit
	case netdiscochange.ActionFieldWrite:
		ok, err := s.fieldState(ctx, r)
		if err != nil {
			return observationFailure(ctx, err)
		}
		e.Matches = &ok
	case netdiscochange.ActionTokenIssue, netdiscochange.ActionTokenRevoke:
		u, err := s.serviceAccount(ctx, i.Username)
		if err != nil {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			// Keep the journal outcome visible. Missing evidence cannot
			// establish either revocation or a matching grant.
			e.Correlation = "unavailable"
		} else if r.Operation == netdiscochange.ActionTokenIssue {
			e.Matches = new(r.matchesGrant(u))
		} else {
			e.Matches = new(u.TokenHint == nil)
		}
	case netdiscochange.ActionMACSuck, netdiscochange.ActionARPNip, netdiscochange.ActionImportNodes, netdiscochange.ActionImportARPs:
		data, err := s.observeJobs(ctx, addr(r.IP), receipt, c, r.jobAction(), r.Writer, r.jobMatcher())
		if err != nil {
			return observationFailure(ctx, err)
		}
		return data, nil
	case netdiscochange.ActionDiscover, netdiscochange.ActionUnset:
		return nil, operator.ErrDenied
	}
	return e, nil
}
