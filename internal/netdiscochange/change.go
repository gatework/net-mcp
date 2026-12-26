// Package netdiscochange defines the actions and outcomes shared by the
// Netdisco provider, the gateway and the durable approval journal.
package netdiscochange

import "errors"

// ReviewVersion identifies the frozen management review format. Discovery
// keeps its original independent format and approval digest.
const ReviewVersion = 1

// Action is a fixed gateway capability. It is never a user-supplied job name.
type Action string

// Reviewed Netdisco actions.
const (
	ActionUnset       Action = ""
	ActionDiscover    Action = "discover"
	ActionMACSuck     Action = "macsuck"
	ActionARPNip      Action = "arpnip"
	ActionImportNodes Action = "import_nodes"
	ActionImportARPs  Action = "import_arps"
	ActionQueueDelete Action = "queue_delete"
	ActionFieldWrite  Action = "field_write"
	ActionTokenIssue  Action = "token_issue"
	ActionTokenRevoke Action = "token_revoke"
)

// Permission is the one explicit grant required for this action.
func (a Action) Permission() string {
	switch a {
	case ActionUnset:
		return ""
	case ActionDiscover:
		return "discover"
	case ActionMACSuck, ActionARPNip:
		return "netdisco_collect"
	case ActionImportNodes, ActionImportARPs:
		return "netdisco_import"
	case ActionFieldWrite, ActionQueueDelete, ActionTokenIssue, ActionTokenRevoke:
		return "netdisco_" + a.String()
	}
	return ""
}

// IsAccount reports whether the target is a service account instead of a device.
func (a Action) IsAccount() bool { return a == ActionTokenIssue || a == ActionTokenRevoke }

// Valid reports whether the gateway recognizes this action.
func (a Action) Valid() bool { return a.Permission() != "" }

// String returns the journal and operation name.
func (a Action) String() string { return string(a) }

// MarshalText rejects unknown actions in reviews.
func (a Action) MarshalText() ([]byte, error) {
	if !a.Valid() {
		return nil, errors.New("netdiscochange: invalid action")
	}
	return []byte(a), nil
}

// UnmarshalText validates an action before publishing it.
func (a *Action) UnmarshalText(data []byte) error {
	next := Action(data)
	if !next.Valid() {
		return errors.New("netdiscochange: invalid action")
	}
	*a = next
	return nil
}

// Status describes a provider's terminal result, distinct from approval state.
type Status string

// Acknowledged queue operations are accepted. Only an inline write with
// independent evidence can be verified.
const (
	StatusUnset       Status = ""
	StatusFailed      Status = "failed"
	StatusUnconfirmed Status = "unconfirmed"
	StatusAccepted    Status = "accepted"
	StatusVerified    Status = "verified"
)

// String returns the persisted status.
func (s Status) String() string { return string(s) }

// Valid reports whether this is a known terminal result.
func (s Status) Valid() bool {
	return s == StatusFailed || s == StatusUnconfirmed || s == StatusAccepted || s == StatusVerified
}

// Outcome contains only non-secret execution evidence. An acknowledged zero
// count is distinct from a missing deletion acknowledgement.
type Outcome struct {
	Status      Status
	Receipt     string
	DeletedJobs *int64
}

// ValidFor checks the evidence required by each kind of operation.
func (o Outcome) ValidFor(a Action) bool {
	if !a.Valid() || !o.Status.Valid() {
		return false
	}
	inline := a.IsAccount() || a == ActionFieldWrite
	switch o.Status {
	case StatusFailed, StatusUnconfirmed:
		return o.DeletedJobs == nil
	case StatusAccepted:
		if inline || o.Receipt == "" {
			return false
		}
		if a == ActionQueueDelete {
			return o.DeletedJobs != nil && *o.DeletedJobs >= 0
		}
		return o.DeletedJobs == nil
	case StatusVerified:
		return inline && o.Receipt != "" && o.DeletedJobs == nil
	case StatusUnset:
		return false
	}
	return false
}
