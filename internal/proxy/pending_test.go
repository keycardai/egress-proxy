package proxy_test

import (
	"bufio"
	"encoding/json"
	"fmt"
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keycardai/egress-proxy/internal/credential"
	"github.com/keycardai/egress-proxy/internal/delegation"
	"github.com/keycardai/egress-proxy/internal/policy"
	"github.com/keycardai/egress-proxy/internal/proxy"
)

// The pages a pending answer can name.
const (
	zonePage     = "https://zone.example/device"
	approvalPage = "https://coordinator.example/projects/p-123/requests"
)

// pendingSource refuses every resource with ErrDelegationPending, which is
// what a device delegation returns until the owner approves.
func pendingSource() refusingSource {
	return refusingSource{err: fmt.Errorf("resource %s: %w", headerResource, credential.ErrDelegationPending)}
}

// waiting is the device authorization a source reports while the owner has
// not answered.
func waiting(page string, interval time.Duration) func() (delegation.Pending, bool) {
	return func() (delegation.Pending, bool) {
		return delegation.Pending{
			VerificationURI: page,
			ExpiresAt:       time.Date(2026, time.December, 16, 18, 40, 0, 0, time.FixedZone("CST", -6*60*60)),
			Interval:        interval,
		}, true
	}
}

// TestThePendingAnswer pins every byte a workload reads while the owner has
// not approved. An agent passes the body to its harness, so the page it
// names is the only one the proxy vouches for.
func TestThePendingAnswer(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name      string
		pending   func() (delegation.Pending, bool)
		wantRetry string
		wantBody  string
	}{
		{
			name: "the zone's verification page", pending: waiting(zonePage, 7*time.Second), wantRetry: "7",
			wantBody: `{"type":"https://keycard.ai/problems/egress-proxy/delegation-pending",` +
				`"title":"Waiting for the owner to approve access","status":511,"error":"authorization_pending",` +
				`"detail":"Approve at https://zone.example/device. The code is available to the operator of this proxy.",` +
				`"verification_uri":"https://zone.example/device","expires_at":"2026-12-17T00:40:00Z"}` + "\n",
		},
		{
			name: "the configured approval page", pending: waiting(approvalPage, 5*time.Second), wantRetry: "5",
			wantBody: `{"type":"https://keycard.ai/problems/egress-proxy/delegation-pending",` +
				`"title":"Waiting for the owner to approve access","status":511,"error":"authorization_pending",` +
				`"detail":"Approve at https://coordinator.example/projects/p-123/requests. ` +
				`The code is available to the operator of this proxy.",` +
				`"verification_uri":"https://coordinator.example/projects/p-123/requests",` +
				`"expires_at":"2026-12-17T00:40:00Z"}` + "\n",
		},
		{
			name: "an authorization without an interval", pending: waiting(zonePage, 0), wantRetry: "5",
			wantBody: `{"type":"https://keycard.ai/problems/egress-proxy/delegation-pending",` +
				`"title":"Waiting for the owner to approve access","status":511,"error":"authorization_pending",` +
				`"detail":"Approve at https://zone.example/device. The code is available to the operator of this proxy.",` +
				`"verification_uri":"https://zone.example/device","expires_at":"2026-12-17T00:40:00Z"}` + "\n",
		},
		{
			// The owner answers between the decision and the answer.
			name:      "no authorization waits",
			pending:   func() (delegation.Pending, bool) { return delegation.Pending{}, false },
			wantRetry: "5",
			wantBody: `{"type":"https://keycard.ai/problems/egress-proxy/delegation-pending",` +
				`"title":"Waiting for the owner to approve access","status":511,"error":"authorization_pending",` +
				`"detail":"Ask the operator of this proxy for the approval page and the code."}` + "\n",
		},
		{
			name: "a proxy built without a pending reader", wantRetry: "5",
			wantBody: `{"type":"https://keycard.ai/problems/egress-proxy/delegation-pending",` +
				`"title":"Waiting for the owner to approve access","status":511,"error":"authorization_pending",` +
				`"detail":"Ask the operator of this proxy for the approval page and the code."}` + "\n",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			h := start(t, harnessOptions{
				upstream: httpbinUpstream(), endpoints: credentialEndpoints,
				credentials: pendingSource(), pending: tc.pending,
			})
			answer := fetch(t, h, h.upstreamURL("/anything/header/repos"), nil)
			assert.Equal(t, http.StatusNetworkAuthenticationRequired, answer.status, "response status")
			assert.Equal(t, policy.ReasonDelegationPending, answer.reason(), "response reason")
			assert.Equal(t, "application/problem+json", answer.header.Get("Content-Type"), "Content-Type")
			assert.Equal(t, "no-store", answer.header.Get("Cache-Control"), "Cache-Control")
			assert.Equal(t, tc.wantRetry, answer.header.Get("Retry-After"), "Retry-After")
			assert.Equal(t, tc.wantBody, answer.body, "the problem body")

			record := h.sink.find(t, tc.name, byRequest(answer.id()))
			assert.Equal(t, policy.VerdictDeny, record.Decision.Verdict, "record verdict")
			assert.Equal(t, policy.ReasonDelegationPending, record.Decision.Reason, "record reason")
			assert.Zero(t, h.upstream.connections.Load(), "a request without its credential reached the upstream")
		})
	}
}

// TestThePendingAnswerLeavesTheBodyUnread sends the header of a request and
// holds its body back. The answer arrives anyway, so a workload that waits
// for 100 Continue uploads nothing while the owner has not approved.
func TestThePendingAnswerLeavesTheBodyUnread(t *testing.T) {
	t.Parallel()
	h := start(t, harnessOptions{
		upstream: httpbinUpstream(), endpoints: credentialEndpoints,
		credentials: pendingSource(), pending: waiting(zonePage, 5*time.Second),
	})
	conn, err := h.tlsTunnel(t, upstreamHost)
	require.NoError(t, err, "the CONNECT answer and the handshake do not change while approval waits")
	answer := h.roundTrip(t, conn, bufio.NewReader(conn),
		"POST /anything/header/upload HTTP/1.1\r\nHost: "+h.upstreamAuthority()+
			"\r\nContent-Length: 1048576\r\nExpect: 100-continue\r\n\r\n")
	assert.Equal(t, http.StatusNetworkAuthenticationRequired, answer.status, "response status")
	assert.Equal(t, policy.ReasonDelegationPending, answer.reason(), "response reason")
	assert.Equal(t, proxy.PendingProblemType, problemType(t, answer.body), "the problem type")
}

// problemType reads the type member of a problem body.
func problemType(t *testing.T, body string) string {
	t.Helper()
	var problem struct {
		Type string `json:"type"`
	}
	require.NoError(t, json.Unmarshal([]byte(body), &problem), "the body is not JSON:\n%s", body)
	return problem.Type
}
