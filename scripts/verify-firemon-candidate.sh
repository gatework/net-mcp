#!/bin/sh
# Exercise the selected dependency versions against sibling trees. Only the
# temporary module files may have local replacements. Publication is separate.
set -eu
root=$(CDPATH='' cd "$(dirname "$0")/.." && pwd -P)
cd "$root"
firemon=$(cd ../firemon && pwd -P)
suite=$(cd ../netops-cli && pwd -P)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
export GOWORK=off GOTOOLCHAIN=local
unset GOFLAGS
fm=github.com/gatework/firemon
cli=github.com/gatework/netops-cli
fv=v0.31.0
cv=v0.12.0

candidate() (
    cd "$1"
    mod=$work/$2.mod
    cp go.mod "$mod"
    cp go.sum "$work/$2.sum"
    go mod edit -modfile="$mod" -require="$fm@$fv" -replace="$fm=$firemon"
    if [ "$2" = mcp ]; then
        go mod edit -modfile="$mod" -require="$cli@$cv" -replace="$cli=$suite"
    fi
    go mod tidy -modfile="$mod"
    export GOFLAGS="-mod=readonly '-modfile=$mod'"
    test "$(go list -m -f '{{.Version}}' "$fm")" = "$fv"
    if [ "$2" = suite ]; then
        go test -count=1 ./suite
    else
        test "$(go list -m -f '{{.Version}}' "$cli")" = "$cv"
        go test -count=1 -run 'Test(Firemon|PublishedAccessBindings|StdioRouteContracts)' ./cmd/net-mcp ./internal/server
        python3 scripts/verify-routes.py --domains firemon
        python3 scripts/verify-managed-change.py --module firemon
        python3 scripts/verify-routing.py --mode offline
    fi
)

candidate "$suite" suite
candidate "$root" mcp
