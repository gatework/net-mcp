package main

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"fmt"
	"net/http"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/gatework/net-mcp/internal/server"
)

func moduleEndpoints(version, environment, artifacts, grants string) (map[string]*mcp.Server, error) {
	endpoints := make(map[string]*mcp.Server, len(httpModules))
	for _, module := range httpModules {
		s, err := server.New(version, module.operations(environment, artifacts), grants)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", module.path, err)
		}
		endpoints[module.path] = s
	}
	return endpoints, nil
}

func moduleHandler(endpoints map[string]*mcp.Server, token string) http.Handler {
	expected := sha256.Sum256([]byte(token))
	transport := mcp.NewStreamableHTTPHandler(func(r *http.Request) *mcp.Server { return endpoints[r.URL.Path] }, &mcp.StreamableHTTPOptions{
		Stateless: true, PropagateRequestCancellation: true,
	})
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !validOrigin(r) {
			http.Error(w, "origin forbidden", http.StatusForbidden)
			return
		}
		scheme, presented, _ := strings.Cut(r.Header.Get("Authorization"), " ")
		digest := sha256.Sum256([]byte(presented))
		if !strings.EqualFold(scheme, "Bearer") || subtle.ConstantTimeCompare(expected[:], digest[:]) != 1 {
			w.Header().Set("WWW-Authenticate", "Bearer")
			http.Error(w, "authentication required", http.StatusUnauthorized)
			return
		}
		// Older versions may omit the protocol header.
		if servesWatch(r.URL.Path) && r.Header.Get("Mcp-Protocol-Version") < "2026-07-28" {
			r = r.WithContext(context.WithValue(r.Context(), httpRequestContextKey{}, r.Context()))
		}
		transport.ServeHTTP(w, r)
	})
	mux := http.NewServeMux()
	for endpoint, server := range endpoints {
		if servesWatch(endpoint) {
			server.AddReceivingMiddleware(cancelWithHTTPRequest)
		}
		mux.Handle(endpoint, handler)
	}
	return mux
}
