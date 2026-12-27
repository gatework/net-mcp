package main

import (
	bam "github.com/gatework/bam-cli/operator"
	op "github.com/gatework/netops/v2/operator"
)

// The BAM provider owns environment scoping, refresh arguments and handoffs.
func bamOperations(environment, root string) []op.Operation {
	return bam.OperationsForEnvironment(environment, root)
}
