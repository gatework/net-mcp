#!/bin/sh
set -eu

go_cmd=$1
root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd -P)
parent=$(dirname "$root")
consumers=$(CDPATH= cd -- "${GATEWORK_CONSUMERS_DIR:-$parent}" && pwd -P)
cd "$root"
scratch=$(mktemp -d)
trap 'rm -rf "$scratch"' EXIT
export GOWORK=off GOFLAGS=-mod=readonly
cp go.mod "$scratch/candidate.mod"
cp go.sum "$scratch/candidate.sum"
# Keep the four device modules on the same local netparse contract.
# The API-only modules can use their pinned versions when absent.
for module in expect netops net-connector netparse fabric wireless baseline bam-cli firemon swtele netops-cli go-netdisco go-zabbix bam; do
    case "$module" in
        fabric|wireless|baseline|bam-cli|firemon|swtele) checkout="$consumers/$module" ;;
        *) checkout="$parent/$module" ;;
    esac
    if [ ! -f "$checkout/go.mod" ]; then
        case "$module" in go-netdisco|go-zabbix|bam) continue ;; esac
        echo "Missing suite checkout: $checkout" >&2
        exit 1
    fi
    path=$("$go_cmd" -C "$checkout" list -m -f '{{.Path}}')
    case "$module/$path" in
        netops/github.com/gatework/netops/v2) ;;
        netops/*) echo "Expected github.com/gatework/netops/v2, found $path" >&2; exit 1 ;;
        "$module/github.com/gatework/$module") ;;
        *) echo "Unexpected module in $checkout: $path" >&2; exit 1 ;;
    esac
    "$go_cmd" mod edit "-modfile=$scratch/candidate.mod" "-replace=$path=$checkout"
done

mode=${2-}
dest=bin
if [ "$mode" = suite ]; then dest=${3:?suite output directory is required}; fi
set -- ./cmd/net-mcp ./cmd/netdisco ./cmd/zabbix github.com/gatework/firemon/cmd/firemon github.com/gatework/fabric/cmd/fabric \
    github.com/gatework/wireless/cmd/wireless github.com/gatework/swtele/cmd/swtele \
    github.com/gatework/baseline/cmd/baseline github.com/gatework/bam-cli/cmd/bam github.com/gatework/netops-cli/cmd/netops
if [ "$mode" = suite ]; then set -- "$@" github.com/gatework/netops-cli/cmd/tftp-archive; fi

# Only the candidate modfile is writable. Reject both direct and indirect
# legacy imports, even if a cached v1 release would make the build succeed.
"$go_cmd" mod tidy "-modfile=$scratch/candidate.mod"
"$go_cmd" list "-modfile=$scratch/candidate.mod" -deps -test -f '{{with .Module}}{{.Path}}{{end}}' ./... "$@" > "$scratch/deps"
if grep -Fxq 'github.com/gatework/netops' "$scratch/deps"; then
    echo "netops v1 remains in the dependency graph" >&2
    exit 1
fi

if [ "$mode" = verify-managed ]; then
    export GOFLAGS="-mod=readonly -modfile=$scratch/candidate.mod"
    for module in fabric wireless baseline swtele firemon netops; do
        python3 scripts/verify-managed-change.py --module "$module"
    done
    python3 scripts/verify-managed-bam.py
    exit
fi

if [ "$mode" = check ]; then
    make GOWORK=off "GO=$go_cmd" "GOFLAGS=-mod=readonly -modfile=$scratch/candidate.mod" check
    exit
fi

mkdir -p "$dest"
"$go_cmd" build -mod=readonly "-modfile=$scratch/candidate.mod" -trimpath -o "$dest/" "$@"
