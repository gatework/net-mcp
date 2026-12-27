package main

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"syscall"
	"time"

	"github.com/gatework/net-mcp/internal/security"
	"github.com/gatework/net-mcp/internal/server"
	"github.com/gatework/netops/v2/store/disk"
)

var (
	errControlDenied     = errors.New("control permission denied")
	errChangeUnavailable = errors.New("change unavailable")
)

type controlRequest struct {
	Output string `json:"-"`
	Action string
	ID     string
	Digest string
	Actor  string
	Limits security.Limits
	TTL    time.Duration
	Filter security.Filter
}

type controlReply struct {
	Code   string           `json:"code,omitempty"`
	Error  string           `json:"error,omitempty"`
	Token  *security.Token  `json:"token,omitempty"`
	Secret string           `json:"secret,omitempty"`
	Tokens []security.Token `json:"tokens,omitempty"`
	Events []security.Event `json:"events,omitempty"`
	Change *security.Change `json:"change,omitempty"`
}

type controlServer struct {
	issue           server.TokenIssuer
	store           *security.Store
	policyPath      string
	environment     string
	confirmationTTL time.Duration
}

// The socket directory must be provisioned by the service owner. It may be
// searchable by local operators; it must never give them write access.
func startControl(ctx context.Context, path string, store *security.Store, policyPath string, ttl time.Duration, issue server.TokenIssuer) (func(), error) {
	if !filepath.IsAbs(path) || ttl <= 0 {
		return nil, errors.New("invalid control socket path or confirmation TTL")
	}
	if err := checkControlDirectory(path); err != nil {
		return nil, err
	}
	policy, err := store.LoadPolicy(policyPath)
	if err != nil {
		return nil, err
	}
	lock, err := disk.Lock(ctx, path+".lock", 100*time.Millisecond)
	if err != nil {
		return nil, err
	}
	listener, err := listenControl(ctx, path)
	if err != nil {
		return nil, errors.Join(err, lock.Close())
	}
	// Authorization uses the kernel's peer UID, including for operators outside the daemon's group.
	if err := os.Chmod(path, 0666); err != nil { //nolint:gosec // This is a peer-authenticated socket in a protected directory.
		return nil, errors.Join(err, listener.Close(), lock.Close())
	}
	srv := controlServer{store: store, policyPath: policyPath, environment: policy.Environment(), confirmationTTL: ttl, issue: issue}
	run, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		srv.serve(run, listener)
	}()
	return func() { cancel(); _ = listener.Close(); <-done; _ = lock.Close() }, nil
}

// Recover a socket left by a crashed daemon only while holding its exclusive lock.
func listenControl(ctx context.Context, path string) (*net.UnixListener, error) {
	info, err := os.Lstat(path)
	switch {
	case errors.Is(err, os.ErrNotExist):
	case err != nil:
		return nil, fmt.Errorf("control socket: %w", err)
	case info.Mode()&os.ModeSocket == 0:
		return nil, errors.New("control socket path is occupied")
	default:
		d := net.Dialer{Timeout: time.Second}
		conn, probe := d.DialContext(ctx, "unix", path)
		if probe == nil {
			_ = conn.Close()
			return nil, errors.New("control socket is in use")
		}
		if !errors.Is(probe, syscall.ECONNREFUSED) {
			return nil, fmt.Errorf("control socket probe: %w", probe)
		}
		if err = os.Remove(path); err != nil {
			return nil, fmt.Errorf("control socket recovery: %w", err)
		}
	}
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Net: "unix", Name: path})
	if err != nil {
		return nil, fmt.Errorf("control listen: %w", err)
	}
	return listener, nil
}

func (s controlServer) serve(ctx context.Context, listener *net.UnixListener) {
	var workers sync.WaitGroup
	defer workers.Wait()
	slots := make(chan struct{}, 16)
	for {
		conn, err := listener.AcceptUnix()
		if err != nil {
			return
		}
		select {
		case slots <- struct{}{}:
			workers.Go(func() {
				defer func() { <-slots }()
				defer conn.Close()
				stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
				defer stop()
				s.handle(ctx, conn)
			})
		default:
			_ = conn.Close()
		}
	}
}

func (s controlServer) handle(ctx context.Context, conn *net.UnixConn) {
	if err := conn.SetDeadline(time.Now().Add(30 * time.Second)); err != nil {
		return
	}
	uid, err := peerUID(conn)
	if err != nil {
		return
	}
	var request controlRequest
	dec := json.NewDecoder(io.LimitReader(conn, 64<<10))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&request); err != nil {
		return
	}
	actor := strconv.FormatUint(uint64(uid), 10)
	ctx = security.WithRequestID(ctx, rand.Text())
	reply, err := s.call(ctx, actor, request)
	if err != nil {
		reply = controlReply{Code: controlFailure(ctx, err).issue, Error: err.Error()}
	}
	s.writeReply(ctx, conn, actor, request, reply)
}

// Issuance and delivery have different failure modes. A socket error after a
// grant cannot roll back the grant or make the approval reusable.
func (s controlServer) writeReply(ctx context.Context, w io.Writer, uid string, r controlRequest, reply controlReply) {
	err := json.NewEncoder(w).Encode(reply) //nolint:gosec // The authorized local peer receives its bearer once.
	if err == nil || r.Action != "change.issue-token" || reply.Secret == "" {
		return
	}
	s.recordDeliveryFailure(ctx, uid, r)
}

func (s controlServer) recordDeliveryFailure(ctx context.Context, uid string, r controlRequest) {
	audit, cancel := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
	defer cancel()
	_ = s.store.Record(audit, security.Event{
		Actor: "uid-" + uid, Operation: r.Action, Decision: "delivery_failed",
		Module: "netdisco", ChangeID: r.ID,
	})
}

func peerUID(conn *net.UnixConn) (uint32, error) {
	raw, err := conn.SyscallConn()
	if err != nil {
		return 0, fmt.Errorf("control socket descriptor: %w", err)
	}
	var uid uint32
	var credErr error
	if err := raw.Control(func(fd uintptr) { uid, credErr = socketUID(fd) }); err != nil {
		return 0, fmt.Errorf("control socket descriptor: %w", err)
	}
	return uid, credErr
}

func (s controlServer) call(ctx context.Context, uid string, r controlRequest) (controlReply, error) {
	reply, err := s.dispatch(ctx, uid, r)
	operation := "control.unknown"
	switch r.Action {
	case "token.issue", "token.rotate", "token.revoke", "change.approve":
		if err == nil {
			return reply, nil
		} // successful mutations already journal the peer atomically.
		operation = r.Action
	case "audit.list", "audit.show", "audit.export", "token.list", "change.review", "change.issue-token":
		operation = r.Action
	}
	e := security.Event{Actor: "uid-" + uid, Operation: operation, Decision: "read"}
	if err != nil {
		e.Decision = "denied"
	}
	if r.Action == "change.issue-token" && err == nil {
		e.ChangeID = r.ID
		e.Module = "netdisco"
		e.Decision = "issued"
	}
	if reply.Change != nil {
		e.ChangeID = reply.Change.ID
		e.Subject = reply.Change.Actor
		e.Module = reply.Change.Plan.Module
	}
	if auditErr := s.store.Record(ctx, e); auditErr != nil {
		errAudit := errors.New("control audit unavailable")
		if reply.Secret != "" || errors.Is(err, errControlUnconfirmed) {
			return controlReply{}, errors.Join(errControlUnconfirmed, errAudit)
		}
		return controlReply{}, errAudit
	}
	// The grant is already journaled. The initiating token, the peer binding
	// or its explicit permission may have changed during the upstream POST.
	if r.Action == "change.issue-token" && reply.Secret != "" && !s.canDeliver(ctx, uid, r.ID) {
		s.recordDeliveryFailure(ctx, uid, r)
		return controlReply{}, fmt.Errorf("token issued but delivery denied: %w", errControlUnconfirmed)
	}
	return reply, err
}

func (s controlServer) canDeliver(ctx context.Context, uid, id string) bool {
	policy, err := s.store.LoadPolicy(s.policyPath)
	if err != nil || policy.Environment() != s.environment {
		return false
	}
	change, _, err := s.authorizedChange(ctx, policy, uid, id)
	if err != nil || ctx.Err() != nil {
		return false
	}
	return change.Plan.Module == "netdisco" && change.Plan.Action == "token_issue" && change.Status == "verified"
}

func (s controlServer) dispatch(ctx context.Context, uid string, r controlRequest) (controlReply, error) {
	policy, err := s.store.LoadPolicy(s.policyPath)
	if err != nil || policy.Environment() != s.environment {
		return controlReply{}, errors.New("control policy unavailable")
	}
	if r.Action == "change.review" || r.Action == "change.approve" || r.Action == "change.issue-token" {
		return s.change(ctx, policy, uid, r)
	}
	if !policy.Maintainer(uid) {
		return controlReply{}, errControlDenied
	}
	by := "uid-" + uid
	switch r.Action {
	case "token.issue":
		if !policy.HasActor(r.Actor) {
			return controlReply{}, errors.New("unknown token owner")
		}
		t, secret, err := s.store.Issue(ctx, by, r.Actor, r.Limits, r.TTL)
		return controlReply{Token: &t, Secret: secret}, err
	case "token.rotate":
		t, secret, err := s.store.Rotate(ctx, by, r.ID, r.TTL)
		return controlReply{Token: &t, Secret: secret}, err
	case "token.revoke":
		return controlReply{}, s.store.Revoke(ctx, by, r.ID)
	case "token.list":
		tokens, err := s.store.Tokens(ctx)
		return controlReply{Tokens: tokens}, err
	case "audit.list", "audit.export", "audit.show":
		events, err := s.store.Events(ctx, r.Filter)
		if err == nil && r.Action == "audit.show" && len(events) == 0 {
			return controlReply{}, errors.New("audit event not found")
		}
		return controlReply{Events: events}, err
	default:
		return controlReply{}, errors.New("unknown control action")
	}
}

func (s controlServer) authorizedChange(
	ctx context.Context,
	policy *security.Policy,
	uid, id string,
) (security.Change, security.Token, error) {
	actor, ok := policy.Actor(uid)
	if !ok {
		return security.Change{}, security.Token{}, errControlDenied
	}
	change, err := s.store.Change(ctx, id)
	if err != nil || change.Actor != actor {
		return security.Change{}, security.Token{}, errChangeUnavailable
	}
	t, err := s.store.Token(ctx, change.TokenID)
	if err != nil || t.Actor != actor || !policy.Permits(t, change.Plan.Module, change.Plan.Permission(), change.Plan.Devices) {
		return security.Change{}, security.Token{}, errChangeUnavailable
	}
	return change, t, nil
}

func (s controlServer) change(ctx context.Context, policy *security.Policy, uid string, r controlRequest) (controlReply, error) {
	change, t, err := s.authorizedChange(ctx, policy, uid, r.ID)
	if err != nil {
		return controlReply{}, err
	}
	if r.Action == "change.issue-token" {
		if s.issue == nil || change.Plan.Module != "netdisco" || change.Plan.Action != "token_issue" || change.Status != "approved" {
			return controlReply{}, errChangeUnavailable
		}
		secret, err := s.issue.Issue(ctx, t, r.ID)
		if err != nil {
			return controlReply{}, fmt.Errorf("service token unavailable: %w", errControlUnconfirmed)
		}
		return controlReply{Secret: secret}, nil
	}
	if r.Action == "change.approve" {
		return controlReply{}, s.store.Approve(ctx, r.ID, change.Actor, uid, r.Digest, s.confirmationTTL)
	}
	return controlReply{Change: &change}, nil
}
