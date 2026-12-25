#!/bin/sh
set -eu

go_cmd=$1
root=$(pwd -P)
scratch=$(mktemp -d)
trap 'rm -rf "$scratch"' EXIT
export GOWORK=off
cp go.mod "$scratch/candidate.mod"
cp go.sum "$scratch/candidate.sum"
for module in expect netops net-connector go-netdisco fabric wireless baseline bam bam-cli firemon swtele netops-cli; do
    checkout="$root/../$module"
    if [ ! -f "$checkout/go.mod" ]; then
        echo "Missing suite checkout: $checkout" >&2
        exit 1
    fi
    "$go_cmd" mod edit "-modfile=$scratch/candidate.mod" "-replace=github.com/gatework/$module=$checkout"
done

if [ "${2-}" = verify-managed ]; then
    "$go_cmd" mod tidy "-modfile=$scratch/candidate.mod"
    export GOFLAGS="-mod=readonly -modfile=$scratch/candidate.mod"
    for module in fabric wireless baseline firemon netops; do
        python3 scripts/verify-managed-change.py --module "$module"
    done
    python3 scripts/verify-managed-bam.py
    exit
fi

if [ "${2-}" = check ]; then
    "$go_cmd" mod tidy "-modfile=$scratch/candidate.mod"
    make GOWORK=off "GO=$go_cmd" "GOFLAGS=-mod=readonly -modfile=$scratch/candidate.mod" check
    exit
fi

mkdir -p bin
"$go_cmd" build -mod=mod "-modfile=$scratch/candidate.mod" -trimpath -o bin/ ./cmd/net-mcp \
    github.com/gatework/firemon/cmd/firemon github.com/gatework/fabric/cmd/fabric github.com/gatework/wireless/cmd/wireless \
    github.com/gatework/swtele/cmd/swtele github.com/gatework/baseline/cmd/baseline github.com/gatework/bam-cli/cmd/bam \
    github.com/gatework/netops-cli/cmd/netops
