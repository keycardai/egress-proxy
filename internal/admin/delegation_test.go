package admin_test

import (
	"context"
	"errors"
	"io"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sync/errgroup"

	"github.com/keycardai/egress-proxy/internal/admin"
	"github.com/keycardai/egress-proxy/internal/delegation"
)

// errZone stands in for a zone that does not answer.
var errZone = errors.New("the zone did not answer")

// fakeDelegation is a delegation whose answers the test sets. It counts the
// calls that change the delegation.
type fakeDelegation struct {
	status       delegation.Status
	authorizeErr error
	revokeErr    error
	authorized   atomic.Int32
	revoked      atomic.Int32
}

func (f *fakeDelegation) Status() delegation.Status { return f.status }

func (f *fakeDelegation) Authorize(context.Context) error {
	f.authorized.Add(1)
	return f.authorizeErr
}

func (f *fakeDelegation) Revoke(context.Context) error {
	f.revoked.Add(1)
	return f.revokeErr
}

// serve runs an admin socket over source and stops it when the test ends. A
// nil source is a process outside device mode.
func serve(t *testing.T, source admin.Delegation) string {
	t.Helper()
	path := socketPath(t)
	server, err := admin.New(t.Context(), admin.Options{Path: path, Info: nilInfo, Delegation: source})
	require.NoError(t, err, "admin.New")
	ctx, cancel := context.WithCancel(t.Context())
	var group errgroup.Group
	group.Go(func() error { return server.Run(ctx) })
	t.Cleanup(func() {
		cancel()
		require.NoError(t, group.Wait(), "Run after cancellation")
	})
	return path
}

// call returns the status and body of one request on the socket.
func call(t *testing.T, path, method, route string) (int, string) {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), method, "http://admin"+route, nil)
	require.NoError(t, err)
	resp, err := client(path).Do(req)
	require.NoError(t, err, "%s %s", method, route)
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	return resp.StatusCode, string(body)
}

// pendingStatus is the JSON of a delegation that waits for the owner.
const pendingStatus = `{
  "state": "pending",
  "user_code": "WDJB-MJHT",
  "verification_uri": "https://zone.example/device",
  "verification_uri_complete": "https://zone.example/device?user_code=WDJB-MJHT",
  "expires_at": "2026-12-16T18:40:00Z"
}
`

// TestDelegationRoutes pins the status and body of each delegation route.
// An orchestrator reads the user code from the answer and decides from the
// status whether to retry.
func TestDelegationRoutes(t *testing.T) {
	t.Parallel()
	pending := delegation.Status{
		State:                   delegation.StatePending,
		UserCode:                "WDJB-MJHT",
		VerificationURI:         "https://zone.example/device",
		VerificationURIComplete: "https://zone.example/device?user_code=WDJB-MJHT",
		ExpiresAt:               time.Date(2026, time.December, 16, 18, 40, 0, 0, time.UTC),
	}
	tests := []struct {
		name           string
		method         string
		route          string
		source         *fakeDelegation
		wantStatus     int
		wantBody       string
		wantAuthorized int32
		wantRevoked    int32
	}{
		{
			name: "the status of a delegation that waits", method: http.MethodGet, route: "/delegation",
			source: &fakeDelegation{status: pending}, wantStatus: http.StatusOK, wantBody: pendingStatus,
		},
		{
			name: "the status before any request", method: http.MethodGet, route: "/delegation",
			source:     &fakeDelegation{status: delegation.Status{State: delegation.StateUnauthorized}},
			wantStatus: http.StatusOK, wantBody: "{\n  \"state\": \"unauthorized\"\n}\n",
		},
		{
			name: "authorize starts a device authorization", method: http.MethodPost, route: "/delegation/authorize",
			source: &fakeDelegation{status: pending}, wantStatus: http.StatusAccepted, wantBody: pendingStatus,
			wantAuthorized: 1,
		},
		{
			name: "authorize in a state that cannot start one", method: http.MethodPost, route: "/delegation/authorize",
			source:     &fakeDelegation{authorizeErr: delegation.ErrConflict},
			wantStatus: http.StatusConflict,
			wantBody:   "the delegation state does not allow a new device authorization\n", wantAuthorized: 1,
		},
		{
			name: "authorize when the zone fails", method: http.MethodPost, route: "/delegation/authorize",
			source:     &fakeDelegation{authorizeErr: errZone},
			wantStatus: http.StatusBadGateway, wantBody: "the zone did not answer\n", wantAuthorized: 1,
		},
		{
			name: "revoke", method: http.MethodPost, route: "/delegation/revoke",
			source:     &fakeDelegation{status: delegation.Status{State: delegation.StateRevoked}},
			wantStatus: http.StatusOK, wantBody: "{\n  \"state\": \"revoked\"\n}\n", wantRevoked: 1,
		},
		{
			name: "revoke when the zone fails", method: http.MethodPost, route: "/delegation/revoke",
			source:     &fakeDelegation{revokeErr: errZone},
			wantStatus: http.StatusBadGateway, wantBody: "the zone did not answer\n", wantRevoked: 1,
		},
		{
			// A GET must not change the delegation. A browser or a probe
			// that follows a link sends one.
			name: "a GET does not authorize", method: http.MethodGet, route: "/delegation/authorize",
			source: &fakeDelegation{}, wantStatus: http.StatusMethodNotAllowed, wantBody: "Method Not Allowed\n",
		},
		{
			name: "a GET does not revoke", method: http.MethodGet, route: "/delegation/revoke",
			source: &fakeDelegation{}, wantStatus: http.StatusMethodNotAllowed, wantBody: "Method Not Allowed\n",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			status, body := call(t, serve(t, tc.source), tc.method, tc.route)
			assert.Equal(t, tc.wantStatus, status, "status")
			assert.Equal(t, tc.wantBody, body, "body")
			assert.Equal(t, tc.wantAuthorized, tc.source.authorized.Load(), "calls to Authorize")
			assert.Equal(t, tc.wantRevoked, tc.source.revoked.Load(), "calls to Revoke")
		})
	}
}

// TestDelegationRoutesNeedDeviceMode covers a process in impersonate mode.
// It has no delegation to report or to change, so each route answers 404.
func TestDelegationRoutesNeedDeviceMode(t *testing.T) {
	t.Parallel()
	path := serve(t, nil)
	tests := []struct {
		method string
		route  string
	}{
		{method: http.MethodGet, route: "/delegation"},
		{method: http.MethodPost, route: "/delegation/authorize"},
		{method: http.MethodPost, route: "/delegation/revoke"},
	}
	for _, tc := range tests {
		status, body := call(t, path, tc.method, tc.route)
		assert.Equal(t, http.StatusNotFound, status, "%s %s status", tc.method, tc.route)
		assert.Equal(t, "404 page not found\n", body, "%s %s body", tc.method, tc.route)
	}
}

// hangingDelegation is a delegation whose Revoke waits for the test. It
// reports the context error it sees once the caller has gone.
type hangingDelegation struct {
	started chan struct{}
	release chan struct{}
	seen    chan error
}

func (*hangingDelegation) Status() delegation.Status       { return delegation.Status{} }
func (*hangingDelegation) Authorize(context.Context) error { return nil }

func (h *hangingDelegation) Revoke(ctx context.Context) error {
	close(h.started)
	<-h.release
	h.seen <- ctx.Err()
	return nil
}

// TestRevokeOutlivesTheCaller hangs up while the zone call is in flight.
// Revoke has dropped the tokens by then, so a cancelled call leaves the
// grant alive at the zone with nothing to revoke it with.
func TestRevokeOutlivesTheCaller(t *testing.T) {
	t.Parallel()
	source := &hangingDelegation{
		started: make(chan struct{}), release: make(chan struct{}), seen: make(chan error, 1),
	}
	path := serve(t, source)
	ctx, cancel := context.WithCancel(t.Context())
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://admin/delegation/revoke", nil)
	require.NoError(t, err)
	hungUp := make(chan error, 1)
	go func() {
		resp, err := client(path).Do(req)
		if err == nil {
			_ = resp.Body.Close()
		}
		hungUp <- err
	}()
	<-source.started
	cancel()
	require.ErrorIs(t, <-hungUp, context.Canceled, "the caller hangs up")

	// The server cancels a request context when it reads the end of the
	// connection. A status request on a new connection gives it the time.
	status, _ := call(t, path, http.MethodGet, "/delegation")
	require.Equal(t, http.StatusOK, status)
	close(source.release)
	assert.NoError(t, <-source.seen, "the context of a revocation whose caller hung up")
}
