package proxy

import (
	"encoding/json"
	"net/http"
	"strconv"
	"time"

	"github.com/keycardai/egress-proxy/internal/delegation"
	"github.com/keycardai/egress-proxy/internal/policy"
)

const (
	// PendingProblemType identifies the delegation_pending answer (RFC 9457
	// section 3.1.1).
	PendingProblemType = "https://keycard.ai/problems/egress-proxy/delegation-pending"
	// pendingError is the RFC 8628 section 3.5 code for an authorization the
	// owner has not answered.
	pendingError = "authorization_pending"
	pendingTitle = "Waiting for the owner to approve access"

	contentTypeProblem = "application/problem+json"
	// defaultRetryAfter is the RFC 8628 section 3.5 poll interval. The answer
	// uses it when no device authorization waits to name one.
	defaultRetryAfter = 5 * time.Second
)

// pendingProblem is the body of the delegation_pending answer.
//
// NEVER add the user code or verification_uri_complete. The workload relays
// this body to the owner, and a code the workload relays can be one from a
// device authorization of its own.
type pendingProblem struct {
	Type            string `json:"type"`
	Title           string `json:"title"`
	Status          int    `json:"status"`
	Error           string `json:"error"`
	Detail          string `json:"detail"`
	VerificationURI string `json:"verification_uri,omitempty"`
	ExpiresAt       string `json:"expires_at,omitempty"`
}

// writePending answers a request that waits for the owner's approval. The
// answer is a 511 (RFC 6585 section 6) that names the approval page and
// when to retry. It leaves the request body unread.
func (s *Server) writePending(w http.ResponseWriter, requestID string) {
	problem := pendingProblem{
		Type:   PendingProblemType,
		Title:  pendingTitle,
		Status: http.StatusNetworkAuthenticationRequired,
		Error:  pendingError,
		Detail: "Ask the operator of this proxy for the approval page and the code.",
	}
	retry := defaultRetryAfter
	if pending, ok := s.pending(); ok {
		problem.Detail = "Approve at " + pending.VerificationURI +
			". The code is available to the operator of this proxy."
		problem.VerificationURI = pending.VerificationURI
		problem.ExpiresAt = pending.ExpiresAt.UTC().Format(time.RFC3339Nano)
		if pending.Interval > 0 {
			retry = pending.Interval
		}
	}
	body, err := json.Marshal(problem)
	if err != nil {
		s.logger.Error("encode the pending answer", "error", err)
	}
	header := w.Header()
	denyHeaders(header, policy.ReasonDelegationPending, requestID)
	header.Set("Content-Type", contentTypeProblem)
	header.Set("Cache-Control", "no-store")
	header.Set("Retry-After", strconv.Itoa(int(retry/time.Second)))
	w.WriteHeader(http.StatusNetworkAuthenticationRequired)
	_, _ = w.Write(append(body, '\n'))
}

// pending reads the device authorization that waits. It reports false when
// the owner answered between the decision and this call.
func (s *Server) pending() (delegation.Pending, bool) {
	if s.opts.Pending == nil {
		return delegation.Pending{}, false
	}
	return s.opts.Pending()
}
