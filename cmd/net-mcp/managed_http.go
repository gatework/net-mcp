package main

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"golang.org/x/time/rate"

	"github.com/gatework/net-mcp/internal/security"
	"github.com/gatework/net-mcp/internal/server"
	"github.com/gatework/netops/v2/operator"
)

func parseCeiling(value string) (map[string]bool, error) {
	out := map[string]bool{"read": true, "online_read": true}
	if value == "" {
		return out, nil
	}
	for item := range strings.SplitSeq(value, ",") {
		p := strings.TrimSpace(item)
		if !operator.IsIdentityField(p) && !security.NetdiscoPermission(p) && !slices.Contains([]string{"read", "online_read", "collect", "collect_bulk", "plan", "verify", "save", "deploy", "rollback", "watch", "operator_cli", "sensitive_read", "discover"}, p) {
			return nil, fmt.Errorf("net-mcp: unknown deployment permission %q", p)
		}
		out[p] = true
	}
	return out, nil
}

type requestBudget struct {
	mu     sync.Mutex
	actors map[string]*actorBudget
}
type actorBudget struct {
	rate   *rate.Limiter
	active int
	used   time.Time
}

func (b *requestBudget) acquire(actor string) (func(), bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	a := b.actors[actor]
	now := time.Now()
	if a == nil {
		if len(b.actors) >= 1024 {
			for k, v := range b.actors {
				if v.active == 0 && now.Sub(v.used) > time.Minute {
					delete(b.actors, k)
				}
			}
			if len(b.actors) >= 1024 {
				return nil, false
			}
		}
		a = &actorBudget{rate: rate.NewLimiter(30, 100)}
		b.actors[actor] = a
	}
	a.used = now
	if a.active >= 8 || !a.rate.Allow() {
		return nil, false
	}
	a.active++
	return func() { b.mu.Lock(); a.active--; b.mu.Unlock() }, true
}

type managedService struct {
	unified                               *server.Unified
	modules                               map[string]*server.Managed
	store                                 *security.Store
	policyPath, environment, host, origin string
	logger                                *slog.Logger
	global                                *rate.Limiter
	budget                                requestBudget
	transport                             http.Handler
}

type viewKey struct{}

type requestStages struct{ auth, policy, view time.Duration }

func managedHTTP(modules map[string]*server.Managed, store *security.Store, policyPath, environment string, addr net.Addr, origin string, logger *slog.Logger) (http.Handler, error) {
	tcp, ok := addr.(*net.TCPAddr)
	if !ok || !tcp.IP.IsLoopback() {
		return nil, errors.New("net-mcp: production HTTP requires a loopback listener behind HTTPS")
	}
	host := addr.String()
	if origin != "" {
		u, err := url.Parse(origin)
		if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.Path != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
			return nil, errors.New("net-mcp: invalid external HTTPS origin")
		}
		host = u.Host
	}
	s := &managedService{unified: server.NewUnified(modules), modules: modules, store: store, policyPath: policyPath, environment: environment, host: host, origin: origin, logger: logger, global: rate.NewLimiter(150, 300), budget: requestBudget{actors: map[string]*actorBudget{}}}
	s.transport = mcp.NewStreamableHTTPHandler(func(r *http.Request) *mcp.Server { v, _ := r.Context().Value(viewKey{}).(*mcp.Server); return v }, &mcp.StreamableHTTPOptions{Stateless: true, PropagateRequestCancellation: true, MaxRequestBodyBytes: 1 << 20})
	return s, nil
}

func (s *managedService) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	// Authentication and a cold view build share the transport deadline.
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Minute)
	defer cancel()
	s.serveBounded(w, r.WithContext(ctx))
}

func (s *managedService) serveBounded(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	id := rand.Text()
	status := http.StatusOK
	module, found := s.modules[r.URL.Path]
	unified := r.URL.Path == "/mcp"
	path := safeEndpoint(r.URL.Path, found || unified)
	var t security.Token
	var stages requestStages
	defer func(logCtx context.Context) {
		s.logger.InfoContext(logCtx, "request", slog.String("request_id", id), slog.String("actor", t.Actor), slog.String("token_id", t.ID), slog.String("endpoint", path), slog.Int("status", status), slog.Duration("duration", time.Since(start)), slog.Int64("auth_us", stages.auth.Microseconds()), slog.Int64("policy_us", stages.policy.Microseconds()), slog.Int64("view_us", stages.view.Microseconds()))
	}(r.Context())
	privateHeaders(w, id)
	fail := func(code int) { status = code; http.Error(w, http.StatusText(code), code) }
	if !s.global.Allow() {
		fail(http.StatusTooManyRequests)
		return
	}
	if !s.trustedRequest(r) {
		fail(http.StatusForbidden)
		return
	}
	if !found && !unified {
		fail(http.StatusNotFound)
		return
	}
	stage := time.Now()
	t, err := s.authenticate(r)
	stages.auth = time.Since(stage)
	if err != nil {
		if !errors.Is(err, security.ErrDenied) {
			fail(http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("WWW-Authenticate", "Bearer")
		fail(http.StatusUnauthorized)
		return
	}
	release, ok := s.budget.acquire(t.Actor)
	if !ok {
		fail(http.StatusTooManyRequests)
		return
	}
	defer release()
	who, view, err := s.authorizedView(r.Context(), t, id, module, &stages)
	if err != nil {
		fail(http.StatusServiceUnavailable)
		return
	}
	if view == nil {
		err := s.store.Record(r.Context(), security.Event{RequestID: id, Actor: t.Actor, TokenID: t.ID, Module: strings.TrimPrefix(path, "/mcp/"), Operation: "endpoint", Decision: "denied", Code: "permission_denied"})
		if err != nil {
			fail(http.StatusServiceUnavailable)
			return
		}
		fail(http.StatusForbidden)
		return
	}
	s.dispatch(w, r, who, view, &status)
}

func (s *managedService) authorizedView(ctx context.Context, t security.Token, id string, module *server.Managed, stages *requestStages) (server.Identity, *mcp.Server, error) {
	start := time.Now()
	policy, err := s.store.LoadPolicy(s.policyPath)
	stages.policy = time.Since(start)
	if err != nil || policy.Environment() != s.environment {
		return server.Identity{}, nil, errors.New("policy unavailable")
	}
	who := server.Identity{Token: t, Policy: policy, RequestID: id}
	start = time.Now()
	var view *mcp.Server
	if module == nil {
		view, err = s.unified.View(ctx, who)
	} else {
		view, err = module.View(ctx, who)
	}
	stages.view = time.Since(start)
	return who, view, err
}

func (s *managedService) authenticate(r *http.Request) (security.Token, error) {
	auth := r.Header.Values("Authorization")
	if len(auth) != 1 {
		return security.Token{}, security.ErrDenied
	}
	scheme, bearer, ok := strings.Cut(auth[0], " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") || len(bearer) > 256 {
		return security.Token{}, security.ErrDenied
	}
	return s.store.Authenticate(r.Context(), bearer)
}

func (s *managedService) dispatch(w http.ResponseWriter, r *http.Request, who server.Identity, view *mcp.Server, status *int) {
	ctx := server.WithIdentity(r.Context(), who)
	ctx = context.WithValue(ctx, viewKey{}, view)
	ctx = context.WithValue(ctx, httpRequestContextKey{}, ctx)
	// MCP transport headers may allow streaming, but no authenticated response
	// may enter a shared HTTP cache.
	writer := &privateResponse{ResponseWriter: w, status: status}
	s.transport.ServeHTTP(writer, r.WithContext(ctx))
}

func (s *managedService) trustedRequest(r *http.Request) bool {
	if !strings.EqualFold(r.Host, s.host) {
		return false
	}
	if s.origin == "" {
		return validOrigin(r)
	}
	origins := r.Header.Values("Origin")
	return len(origins) == 0 || len(origins) == 1 && strings.EqualFold(origins[0], s.origin)
}

func privateHeaders(w http.ResponseWriter, id string) {
	w.Header().Set("Cache-Control", "private, no-store")
	w.Header().Add("Vary", "Authorization")
	w.Header().Set("X-Request-ID", id)
}

type privateResponse struct {
	http.ResponseWriter
	status *int
	wrote  bool
}

func (w *privateResponse) WriteHeader(code int) {
	if w.wrote {
		return
	}
	w.wrote = true
	*w.status = code
	w.Header().Set("Cache-Control", "private, no-store, no-transform")
	w.ResponseWriter.WriteHeader(code)
}
func (w *privateResponse) Unwrap() http.ResponseWriter { return w.ResponseWriter }
func (w *privateResponse) Write(b []byte) (int, error) {
	if !w.wrote {
		w.WriteHeader(http.StatusOK)
	}
	return w.ResponseWriter.Write(b)
}
func (w *privateResponse) Flush() {
	if !w.wrote {
		w.WriteHeader(http.StatusOK)
	}
	_ = http.NewResponseController(w.ResponseWriter).Flush()
}

func safeEndpoint(path string, known bool) string {
	if known {
		return path
	}
	return "unknown"
}
