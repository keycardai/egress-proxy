package delegation_test

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keycardai/egress-proxy/internal/credential"
	"github.com/keycardai/egress-proxy/internal/delegation"
	"github.com/keycardai/egress-proxy/internal/zone"
	"github.com/keycardai/egress-proxy/test/fakeas"
)

const (
	clientID     = "egress-proxy"
	clientSecret = "client-secret-value"
	resource     = "https://api.example.com"
	other        = "https://other.example.com"
	approvalURL  = "https://approve.example.com/sandbox"

	grantDevice  = "urn:ietf:params:oauth:grant-type:device_code"
	grantRefresh = "refresh_token"

	interval = 5 * time.Second
	lifetime = 10 * time.Minute
	// tokenLifetime is the expires_in of every access token the fixture
	// issues.
	tokenLifetime = 300 * time.Second
)

// manualClock is the clock of the source and of the fixture. A wait ends only
// when the test moves the time.
type manualClock struct {
	mu     sync.Mutex
	now    time.Time
	timers []timer
	// waits receives the duration of each wait a poll starts.
	waits chan time.Duration
}

type timer struct {
	due  time.Time
	fire chan time.Time
}

func newClock() *manualClock {
	return &manualClock{now: time.Now(), waits: make(chan time.Duration, 64)}
}

func (c *manualClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *manualClock) After(d time.Duration) <-chan time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	fire := make(chan time.Time, 1)
	c.timers = append(c.timers, timer{due: c.now.Add(d), fire: fire})
	c.waits <- d
	return fire
}

// advance moves the time and ends every wait that is due.
func (c *manualClock) advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
	var waiting []timer
	for _, t := range c.timers {
		if t.due.After(c.now) {
			waiting = append(waiting, t)
			continue
		}
		t.fire <- c.now
	}
	c.timers = waiting
}

// harness is a source against a fake zone over TLS.
type harness struct {
	t      *testing.T
	zone   *fakeas.Server
	clock  *manualClock
	source *delegation.Source
	// changes receives each state the source enters.
	changes chan delegation.State

	mu sync.Mutex
	// secrets holds every device code and token the zone issued.
	secrets []string
	// refreshTokens holds every refresh token the zone issued, in order.
	refreshTokens []string
}

type setup struct {
	zone fakeas.Options
	// front answers a request in place of the fixture when it returns true.
	front       func(w http.ResponseWriter, r *http.Request) bool
	approvalURL string
	timeout     time.Duration
	denyAddr    func(netip.Addr) bool
	// onChange, when set, runs in OnChange before the state goes to changes.
	onChange func(delegation.State)
}

func newHarness(t *testing.T, cfg setup) *harness {
	t.Helper()
	h := &harness{t: t, clock: newClock(), changes: make(chan delegation.State, 64)}
	cfg.zone.ClientSecrets = map[string]string{clientID: clientSecret}
	cfg.zone.Interval, cfg.zone.DeviceLifetime, cfg.zone.Now = interval, lifetime, h.clock.Now
	h.zone = fakeas.New(cfg.zone)
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if cfg.front != nil && cfg.front(w, r) {
			return
		}
		recorder := httptest.NewRecorder()
		h.zone.ServeHTTP(recorder, r)
		h.remember(recorder.Body.Bytes())
		maps.Copy(w.Header(), recorder.Header())
		w.WriteHeader(recorder.Code)
		_, _ = w.Write(recorder.Body.Bytes())
	}))
	t.Cleanup(server.Close)
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())

	source, err := delegation.New(delegation.Options{
		ZoneURL: server.URL, ClientID: clientID, ClientSecret: clientSecret,
		ApprovalURL: cfg.approvalURL, Timeout: cfg.timeout, Roots: roots, Clock: h.clock,
		DenyAddr: cfg.denyAddr,
		OnChange: func(state delegation.State) {
			if cfg.onChange != nil {
				cfg.onChange(state)
			}
			h.changes <- state
		},
	})
	require.NoError(t, err, "New")
	h.source = source

	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- source.Run(ctx) }()
	t.Cleanup(func() {
		cancel()
		assert.NoError(t, <-done, "Run returns nil when its context ends")
	})
	return h
}

// remember keeps the device code and the tokens of a zone response.
func (h *harness) remember(body []byte) {
	var response struct {
		DeviceCode   string `json:"device_code"`
		AccessToken  string `json:"access_token"`
		RefreshToken string `json:"refresh_token"`
	}
	if json.Unmarshal(body, &response) != nil {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	for _, secret := range []string{response.DeviceCode, response.AccessToken, response.RefreshToken} {
		if secret != "" {
			h.secrets = append(h.secrets, secret)
		}
	}
	if response.RefreshToken != "" {
		h.refreshTokens = append(h.refreshTokens, response.RefreshToken)
	}
}

func (h *harness) issued() []string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]string(nil), h.secrets...)
}

// lastRefreshToken is the refresh token the zone issued most recently.
func (h *harness) lastRefreshToken() string {
	h.mu.Lock()
	defer h.mu.Unlock()
	require.NotEmpty(h.t, h.refreshTokens, "refresh tokens the zone issued")
	return h.refreshTokens[len(h.refreshTokens)-1]
}

// count is the number of requests the fixture answered for a grant. An empty
// grant counts the device authorization requests.
func (h *harness) count(grant string) int {
	n := 0
	for _, request := range h.zone.Requests() {
		if grant == "" && request.Path == fakeas.DevicePath || grant != "" && request.Grant == grant {
			n++
		}
	}
	return n
}

// entered waits for the next state change and requires it to be want.
func (h *harness) entered(want delegation.State) {
	h.t.Helper()
	select {
	case got := <-h.changes:
		require.Equal(h.t, want, got, "the state the source entered")
	case <-time.After(10 * time.Second):
		require.FailNow(h.t, "the source entered no state", "want %s", want)
	}
}

// polling waits until the poll loop waits for its next poll and returns the
// duration it passed to After.
func (h *harness) polling() time.Duration {
	h.t.Helper()
	select {
	case d := <-h.clock.waits:
		return d
	case <-time.After(10 * time.Second):
		require.FailNow(h.t, "the poll loop started no wait")
		return 0
	}
}

// pending moves the source from unauthorized to pending with one request.
func (h *harness) pending() {
	h.t.Helper()
	_, err := h.source.Credential(h.t.Context(), resource)
	require.ErrorIs(h.t, err, credential.ErrDelegationPending, "Credential in unauthorized")
	h.entered(delegation.StatePending)
	h.polling()
}

// authorized moves the source from unauthorized to authorized.
func (h *harness) authorized() {
	h.t.Helper()
	h.pending()
	require.NoError(h.t, h.zone.Approve(h.source.Status().UserCode), "approve")
	h.clock.advance(interval)
	h.entered(delegation.StateAuthorized)
}

// denied moves the source from unauthorized to denied.
func (h *harness) denied() {
	h.t.Helper()
	h.pending()
	require.NoError(h.t, h.zone.Deny(h.source.Status().UserCode), "deny")
	h.clock.advance(interval)
	h.entered(delegation.StateDenied)
}

func (h *harness) credential(resource string) (credential.Issued, error) {
	h.t.Helper()
	return h.source.Credential(h.t.Context(), resource) //nolint:wrapcheck // the test compares the error
}

func TestNewContactsNoZone(t *testing.T) {
	t.Parallel()
	h := newHarness(t, setup{})
	assert.Equal(t, delegation.Status{State: delegation.StateUnauthorized}, h.source.Status())
	assert.Empty(t, h.zone.Requests(), "requests before a credential is needed")
	_, ok := h.source.Pending()
	assert.False(t, ok, "Pending in unauthorized")
}

// TestStateTransitions drives each transition of the state machine. want is
// the state after act, err is what Credential returns in that state, and
// authorizations is how many device authorizations the zone saw in total.
func TestStateTransitions(t *testing.T) {
	t.Parallel()
	invalidGrant := fakeas.Options{RefusedResources: map[string]fakeas.Refusal{other: {Code: "invalid_grant"}}}
	tests := []struct {
		name           string
		zone           fakeas.Options
		front          func(w http.ResponseWriter, r *http.Request) bool
		act            func(h *harness)
		want           delegation.State
		err            error
		authorizations int
		lastErr        string
	}{
		{
			name: "unauthorized to pending on a request",
			act:  func(h *harness) { h.pending() },
			want: delegation.StatePending, err: credential.ErrDelegationPending, authorizations: 1,
		},
		{
			name: "unauthorized to pending on Authorize",
			act: func(h *harness) {
				require.NoError(h.t, h.source.Authorize(h.t.Context()))
				h.entered(delegation.StatePending)
			},
			want: delegation.StatePending, err: credential.ErrDelegationPending, authorizations: 1,
		},
		{
			name: "pending stays pending while the owner has not decided",
			act: func(h *harness) {
				h.pending()
				h.clock.advance(interval)
				h.polling()
			},
			want: delegation.StatePending, err: credential.ErrDelegationPending, authorizations: 1,
		},
		{
			name: "pending to authorized on approval",
			act:  func(h *harness) { h.authorized() },
			want: delegation.StateAuthorized, authorizations: 1,
		},
		{
			name: "pending to denied on refusal",
			act:  func(h *harness) { h.denied() },
			want: delegation.StateDenied, err: credential.ErrDelegationMissing, authorizations: 1,
			lastErr: "the owner refused the device authorization",
		},
		{
			name: "pending to unauthorized on expiry",
			act: func(h *harness) {
				h.pending()
				h.clock.advance(lifetime + time.Second)
				h.entered(delegation.StateUnauthorized)
			},
			// The request that reads the state starts the next authorization.
			want: delegation.StateUnauthorized, err: credential.ErrDelegationPending, authorizations: 2,
			lastErr: "poll for the owner's decision: oauth error expired_token",
		},
		{
			name: "pending to denied on a non-expiry poll error",
			front: func(w http.ResponseWriter, r *http.Request) bool {
				if r.URL.Path != fakeas.TokenPath {
					return false
				}
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusBadRequest)
				_, _ = w.Write([]byte(`{"error":"invalid_client","error_description":"bad client"}`))
				return true
			},
			act: func(h *harness) {
				h.pending()
				h.clock.advance(interval)
				h.entered(delegation.StateDenied)
			},
			want: delegation.StateDenied, err: credential.ErrDelegationMissing, authorizations: 1,
			lastErr: "poll for the owner's decision: oauth error invalid_client (HTTP 400)",
		},
		{
			name: "pending to revoked on Revoke",
			act: func(h *harness) {
				h.pending()
				require.NoError(h.t, h.source.Revoke(h.t.Context()))
				h.entered(delegation.StateRevoked)
			},
			want: delegation.StateRevoked, err: credential.ErrDelegationMissing, authorizations: 1,
		},
		{
			name: "denied to pending on Authorize",
			act: func(h *harness) {
				h.denied()
				require.NoError(h.t, h.source.Authorize(h.t.Context()))
				h.entered(delegation.StatePending)
			},
			want: delegation.StatePending, err: credential.ErrDelegationPending, authorizations: 2,
		},
		{
			name: "authorized to pending when the zone answers a refresh with invalid_grant",
			zone: invalidGrant,
			act: func(h *harness) {
				h.authorized()
				_, err := h.credential(other)
				require.ErrorIs(h.t, err, credential.ErrDelegationPending)
				h.entered(delegation.StateUnauthorized)
				h.entered(delegation.StatePending)
			},
			want: delegation.StatePending, err: credential.ErrDelegationPending, authorizations: 2,
			lastErr: "refresh the grant: oauth error invalid_grant (HTTP 400)",
		},
		{
			name: "authorized to revoked on Revoke",
			act: func(h *harness) {
				h.authorized()
				require.NoError(h.t, h.source.Revoke(h.t.Context()))
				h.entered(delegation.StateRevoked)
			},
			want: delegation.StateRevoked, err: credential.ErrDelegationMissing, authorizations: 1,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			h := newHarness(t, setup{zone: tc.zone, front: tc.front})
			tc.act(h)
			status := h.source.Status()
			assert.Equal(t, tc.want, status.State, "state")
			assert.Equal(t, tc.lastErr, status.Error, "last error")

			issued, err := h.credential(resource)
			if tc.err == nil {
				require.NoError(t, err, "Credential")
				assert.NotEmpty(t, issued.Value, "access token")
				assert.Nil(t, issued.Token, "a Bearer token goes where the endpoint placement says")
			} else {
				require.ErrorIs(t, err, tc.err, "Credential")
				assert.Equal(t, credential.Issued{}, issued)
			}
			assert.Equal(t, tc.authorizations, h.count(""), "device authorizations")
		})
	}
}

func TestAuthorizeConflicts(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		act  func(h *harness)
		want string
	}{
		{"pending", func(h *harness) { h.pending() }, "it is pending"},
		{"authorized", func(h *harness) { h.authorized() }, "it is authorized"},
		{"revoked", func(h *harness) { require.NoError(h.t, h.source.Revoke(h.t.Context())) }, "it is revoked"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			h := newHarness(t, setup{})
			tc.act(h)
			before := h.count("")
			err := h.source.Authorize(t.Context())
			require.ErrorIs(t, err, delegation.ErrConflict)
			require.ErrorContains(t, err, tc.want)
			assert.Equal(t, before, h.count(""), "device authorizations")
		})
	}
}

// TestTheDeviceAuthorizationAsksForOfflineAccessAndNoResource pins the wire
// form of the grant.
func TestTheDeviceAuthorizationAsksForOfflineAccessAndNoResource(t *testing.T) {
	t.Parallel()
	h := newHarness(t, setup{})
	h.authorized()
	_, err := h.credential(resource)
	require.NoError(t, err)

	requests := h.zone.Requests()
	require.Len(t, requests, 3)
	assert.Equal(t, fakeas.DevicePath, requests[0].Path)
	assert.Equal(t, "openid offline_access", requests[0].Form.Get("scope"))
	assert.False(t, requests[0].Form.Has("resource"), "the device authorization names no resource")
	assert.Equal(t, grantDevice, requests[1].Grant)
	assert.Equal(t, grantRefresh, requests[2].Grant)
	assert.Equal(t, []string{resource}, requests[2].Form["resource"])
	assert.False(t, requests[2].Form.Has("scope"), "the refresh names no scope")
}

func TestRefreshErrorMapping(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		refusal fakeas.Refusal
		want    error
		state   delegation.State
	}{
		{
			name: "access_denied", refusal: fakeas.Refusal{Code: "access_denied"},
			want: credential.ErrExchangeDenied, state: delegation.StateAuthorized,
		},
		{
			name: "unauthorized_client", refusal: fakeas.Refusal{Code: "unauthorized_client"},
			want: credential.ErrExchangeDenied, state: delegation.StateAuthorized,
		},
		{
			name: "invalid_target", refusal: fakeas.Refusal{Code: "invalid_target"},
			want: credential.ErrExchangeDenied, state: delegation.StateAuthorized,
		},
		{
			name: "insufficient_authorization", refusal: fakeas.Refusal{Code: "insufficient_authorization"},
			want: credential.ErrExchangeDenied, state: delegation.StateAuthorized,
		},
		{
			name: "server_error", refusal: fakeas.Refusal{Code: "server_error", Status: http.StatusInternalServerError},
			want: credential.ErrExchangeFailed, state: delegation.StateAuthorized,
		},
		{
			name: "invalid_grant", refusal: fakeas.Refusal{Code: "invalid_grant"},
			want: credential.ErrDelegationPending, state: delegation.StatePending,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			h := newHarness(t, setup{zone: fakeas.Options{RefusedResources: map[string]fakeas.Refusal{other: tc.refusal}}})
			h.authorized()
			issued, err := h.credential(other)
			require.ErrorIs(t, err, tc.want)
			assert.Equal(t, credential.Issued{}, issued)
			assert.Equal(t, tc.state, h.source.Status().State, "state after the refusal")
			for _, sentinel := range []error{
				credential.ErrExchangeDenied, credential.ErrExchangeFailed,
				credential.ErrDelegationPending, credential.ErrDelegationMissing,
			} {
				if !errors.Is(sentinel, tc.want) {
					require.NotErrorIs(t, err, sentinel)
				}
			}
			if tc.state == delegation.StateAuthorized {
				_, err = h.credential(resource)
				assert.NoError(t, err, "the grant still serves another resource")
			}
		})
	}
}

// TestTheCacheHonorsExpiryAndSkew moves the clock after the first refresh.
// The second request reuses the token only while more than 30 s remain.
func TestTheCacheHonorsExpiryAndSkew(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name      string
		advance   time.Duration
		refreshes int
	}{
		{"at once", 0, 1},
		{"31 s before expiry", tokenLifetime - 31*time.Second, 1},
		{"30 s before expiry", tokenLifetime - 30*time.Second, 2},
		{"at expiry", tokenLifetime, 2},
		{"after expiry", tokenLifetime + time.Hour, 2},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			h := newHarness(t, setup{})
			h.authorized()
			first, err := h.credential(resource)
			require.NoError(t, err)
			h.clock.advance(tc.advance)
			second, err := h.credential(resource)
			require.NoError(t, err)

			assert.Equal(t, tc.refreshes, h.count(grantRefresh), "refreshes")
			assert.Equal(t, tc.refreshes == 1, first.Value == second.Value, "the second request reuses the token")
		})
	}
}

func TestTheCacheIsPerResource(t *testing.T) {
	t.Parallel()
	h := newHarness(t, setup{})
	h.authorized()
	first, err := h.credential(resource)
	require.NoError(t, err)
	second, err := h.credential(other)
	require.NoError(t, err)
	assert.NotEqual(t, first.Value, second.Value)
	assert.Equal(t, 2, h.count(grantRefresh), "refreshes")
}

// withoutExpiresIn answers a refresh with the fixture's response less
// expires_in.
func withoutExpiresIn(h **harness) func(http.ResponseWriter, *http.Request) bool {
	return func(w http.ResponseWriter, r *http.Request) bool {
		if r.URL.Path != fakeas.TokenPath || r.ParseForm() != nil || r.PostForm.Get("grant_type") != grantRefresh {
			return false
		}
		recorder := httptest.NewRecorder()
		(*h).zone.ServeHTTP(recorder, r)
		var body map[string]any
		if json.Unmarshal(recorder.Body.Bytes(), &body) != nil {
			return false
		}
		delete(body, "expires_in")
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(body)
		return true
	}
}

func TestAResponseWithoutExpiresInIsNotCached(t *testing.T) {
	t.Parallel()
	var h *harness
	h = newHarness(t, setup{front: withoutExpiresIn(&h)})
	h.authorized()
	first, err := h.credential(resource)
	require.NoError(t, err)
	second, err := h.credential(resource)
	require.NoError(t, err)
	assert.NotEqual(t, first.Value, second.Value, "each request gets a new token")
	assert.Equal(t, 2, h.count(grantRefresh), "refreshes")
}

// TestConcurrentRefreshesKeepTheRotatedToken refreshes for many resources at
// once against a zone that rotates the refresh token on every use. A refresh
// that sends a stale token gets invalid_grant, which ends the grant.
func TestConcurrentRefreshesKeepTheRotatedToken(t *testing.T) {
	t.Parallel()
	const callers = 16
	h := newHarness(t, setup{zone: fakeas.Options{RotateRefreshTokens: true}})
	h.authorized()

	errs := make([]error, callers)
	var group sync.WaitGroup
	for i := range callers {
		group.Go(func() {
			// Two callers share each resource, so some find the cache filled.
			_, errs[i] = h.credential(fmt.Sprintf("https://api-%d.example.com", i/2))
		})
	}
	group.Wait()
	for i, err := range errs {
		require.NoError(t, err, "caller %d", i)
	}
	assert.Equal(t, callers/2, h.count(grantRefresh), "one refresh per resource")
	assert.Equal(t, delegation.StateAuthorized, h.source.Status().State)
	for _, request := range h.zone.Requests() {
		assert.Empty(t, request.Error, "the zone refused a %s request", request.Grant)
	}
}

func TestConcurrentRequestsStartOneAuthorization(t *testing.T) {
	t.Parallel()
	const callers = 16
	h := newHarness(t, setup{})
	errs := make([]error, callers)
	var group sync.WaitGroup
	for i := range callers {
		group.Go(func() { _, errs[i] = h.credential(resource) })
	}
	group.Wait()
	for i, err := range errs {
		require.ErrorIs(t, err, credential.ErrDelegationPending, "caller %d", i)
	}
	assert.Equal(t, 1, h.count(""), "device authorizations")
}

// TestARetryingWorkloadAsksTheOwnerOnce sends requests in every state without
// a grant. Only the first one starts a device authorization.
func TestARetryingWorkloadAsksTheOwnerOnce(t *testing.T) {
	t.Parallel()
	h := newHarness(t, setup{})
	h.pending()
	for range 5 {
		_, err := h.credential(resource)
		require.ErrorIs(t, err, credential.ErrDelegationPending)
	}
	require.NoError(t, h.zone.Deny(h.source.Status().UserCode))
	h.clock.advance(interval)
	h.entered(delegation.StateDenied)
	for range 5 {
		_, err := h.credential(resource)
		require.ErrorIs(t, err, credential.ErrDelegationMissing)
	}
	assert.Equal(t, 1, h.count(""), "device authorizations")
}

func TestPendingNamesTheApprovalPage(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name        string
		approvalURL string
		want        func(delegation.Status) string
	}{
		{"approval_url when set", approvalURL, func(delegation.Status) string { return approvalURL }},
		{"the zone's verification_uri otherwise", "", func(s delegation.Status) string { return s.VerificationURI }},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			h := newHarness(t, setup{approvalURL: tc.approvalURL})
			h.pending()
			status := h.source.Status()
			require.NotEmpty(t, status.UserCode)
			assert.True(t, strings.HasSuffix(status.VerificationURI, fakeas.VerificationPath), status.VerificationURI)
			assert.Equal(t, status.VerificationURI+"?user_code="+status.UserCode, status.VerificationURIComplete)
			assert.Equal(t, h.clock.Now().Add(lifetime), status.ExpiresAt)

			pending, ok := h.source.Pending()
			require.True(t, ok, "Pending in pending")
			assert.Equal(t, delegation.Pending{
				VerificationURI: tc.want(status), ExpiresAt: status.ExpiresAt, Interval: interval,
			}, pending)
			assert.NotContains(t, fmt.Sprintf("%+v", pending), status.UserCode, "Pending holds no user code")
		})
	}
}

// TestThePollResumesAfterATransientFailure drops the first poll connection so
// the SDK doubles the poll interval, then verifies that the resumed poll runs
// at exactly the doubled wait.
func TestThePollResumesAfterATransientFailure(t *testing.T) {
	t.Parallel()
	var failed sync.Once
	var polls atomic.Int32
	h := newHarness(t, setup{front: func(w http.ResponseWriter, r *http.Request) bool {
		if r.URL.Path != fakeas.TokenPath {
			return false
		}
		polls.Add(1)
		drop := false
		failed.Do(func() { drop = true })
		if !drop {
			return false
		}
		hj, ok := w.(http.Hijacker)
		if !ok {
			w.WriteHeader(http.StatusServiceUnavailable)
			return true
		}
		conn, _, err := hj.Hijack()
		if err == nil {
			_ = conn.Close()
		}
		return true
	}})
	h.pending()
	h.clock.advance(interval)
	resumedWait := h.polling()
	assert.Equal(t, 2*interval, resumedWait, "resumed poll passes 2*interval to After")
	status := h.source.Status()
	assert.Equal(t, delegation.StatePending, status.State)
	assert.Equal(t, "poll for the owner's decision: zone request failed", status.Error,
		"the last error names the failed poll")

	require.NoError(t, h.zone.Approve(status.UserCode))
	// Advancing by one original interval must not fire the resumed poll yet.
	h.clock.advance(interval)
	assert.Equal(t, int32(1), polls.Load(), "no second poll before the doubled interval")

	// Advancing by the remaining interval fires the resumed poll at exactly 2*interval.
	h.clock.advance(interval)
	h.entered(delegation.StateAuthorized)
	assert.Empty(t, h.source.Status().Error)
	assert.Equal(t, 1, h.count(""), "device authorizations")
}

// TestThePollWaitsAsTheZoneAsks answers the first poll with each answer that
// keeps the device authorization open and reads the wait before the next
// poll. RFC 8628 section 3.5 sets the waits.
func TestThePollWaitsAsTheZoneAsks(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name   string
		status int
		body   string
		// raw, when set, is written to the connection in place of an answer,
		// and the connection closes.
		raw      string
		wantWait time.Duration
		wantErr  string
	}{
		{name: "authorization_pending", wantWait: interval},
		{
			name: "authorization_pending cut before its chunked trailer",
			raw: "HTTP/1.1 400 Bad Request\r\nContent-Type: application/json\r\n" +
				"Transfer-Encoding: chunked\r\n\r\n21\r\n{\"error\":\"authorization_pending\"}\r\n0\r\n",
			wantWait: 2 * interval,
			wantErr:  "poll for the owner's decision: zone request failed",
		},
		{
			name: "slow_down", status: http.StatusBadRequest, body: `{"error":"slow_down"}`,
			wantWait: interval + 5*time.Second,
		},
		{
			name: "a 503", status: http.StatusServiceUnavailable, wantWait: interval,
			wantErr: "poll for the owner's decision: zone returned HTTP 503",
		},
		{
			name: "a 429", status: http.StatusTooManyRequests, wantWait: interval,
			wantErr: "poll for the owner's decision: zone returned HTTP 429",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var first sync.Once
			h := newHarness(t, setup{front: func(w http.ResponseWriter, r *http.Request) bool {
				if (tc.status == 0 && tc.raw == "") || r.URL.Path != fakeas.TokenPath {
					return false
				}
				answered := false
				first.Do(func() {
					answered = true
					if tc.raw != "" {
						writeRaw(w, tc.raw)
						return
					}
					if tc.body != "" {
						w.Header().Set("Content-Type", "application/json")
					}
					w.WriteHeader(tc.status)
					_, _ = io.WriteString(w, tc.body)
				})
				return answered
			}})
			h.pending()
			h.clock.advance(interval)
			assert.Equal(t, tc.wantWait, h.polling(), "the wait before the next poll")
			status := h.source.Status()
			assert.Equal(t, delegation.StatePending, status.State)
			assert.Equal(t, tc.wantErr, status.Error)
		})
	}
}

// writeRaw writes raw to the connection of w and closes it.
func writeRaw(w http.ResponseWriter, raw string) {
	hijacker, ok := w.(http.Hijacker)
	if !ok {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	conn, buf, err := hijacker.Hijack()
	if err != nil {
		return
	}
	_, _ = buf.WriteString(raw)
	_ = buf.Flush()
	_ = conn.Close()
}

// echo answers path with a refusal whose code is code and whose description
// is the secret form parameter the request sent.
func echo(path, parameter, code string) func(http.ResponseWriter, *http.Request) bool {
	return refuse(path, parameter, func(secret string) map[string]string {
		return map[string]string{"error": code, "error_description": "refused " + secret}
	})
}

// refuse answers path with a 400 and the body that refusal builds from the
// secret form parameter the request sent. A refresh is refused only for other,
// so a refresh for resource still fills the cache.
func refuse(
	path, parameter string, refusal func(secret string) map[string]string,
) func(http.ResponseWriter, *http.Request) bool {
	return func(w http.ResponseWriter, r *http.Request) bool {
		if r.URL.Path != path || r.ParseForm() != nil || r.PostForm.Get(parameter) == "" {
			return false
		}
		if parameter == "refresh_token" && r.PostForm.Get("resource") != other {
			return false
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(refusal(r.PostForm.Get(parameter)))
		return true
	}
}

// TestNothingShowsTheDeviceCodeOrAToken collects every device code and token
// the zone issues. It then reads everything the source reports in each state.
// The zone echoes the refresh token in its refusals, so an error that
// repeated the zone would hold it.
func TestNothingShowsTheDeviceCodeOrAToken(t *testing.T) {
	t.Parallel()
	refreshEcho := echo(fakeas.TokenPath, "refresh_token", "invalid_request")
	revokeEcho := echo(fakeas.RevokePath, "token", "invalid_request")
	h := newHarness(t, setup{front: func(w http.ResponseWriter, r *http.Request) bool {
		return refreshEcho(w, r) || revokeEcho(w, r)
	}})

	var seen []string
	report := func(errs ...error) {
		status, err := json.Marshal(h.source.Status())
		require.NoError(t, err)
		pending, _ := h.source.Pending()
		var log bytes.Buffer
		slog.New(slog.NewJSONHandler(&log, nil)).Info("delegation", "source", h.source, "status", h.source.Status())
		seen = append(seen, string(status), log.String(), h.source.Describe(),
			fmt.Sprintf("%v %+v %#v %s", h.source, h.source, h.source, h.source),
			fmt.Sprintf("%+v %#v %+v %#v", h.source.Status(), h.source.Status(), pending, pending))
		for _, err := range errs {
			seen = append(seen, err.Error(), fmt.Sprintf("%+v %#v", err, err))
		}
	}

	h.pending()
	report()
	require.NoError(t, h.zone.Approve(h.source.Status().UserCode))
	h.clock.advance(interval)
	h.entered(delegation.StateAuthorized)
	_, err := h.credential(resource)
	require.NoError(t, err)
	_, refreshErr := h.credential(other)
	require.ErrorIs(t, refreshErr, credential.ErrExchangeFailed)
	assert.Equal(t, credential.ErrExchangeFailed.Error()+": refresh the grant: oauth error invalid_request (HTTP 400)",
		refreshErr.Error())
	report(refreshErr)
	revokeErr := h.source.Revoke(t.Context())
	assert.Equal(t, "revoke the grant at the zone: oauth error invalid_request (HTTP 400)", revokeErr.Error())
	report(revokeErr)
	assert.Equal(t, revokeErr.Error(), h.source.Status().Error)

	secrets := h.issued()
	// One device code, the device grant's two tokens and one refreshed token.
	require.Len(t, secrets, 4, "device codes and tokens the zone issued")
	for _, text := range seen {
		for _, secret := range secrets {
			assert.NotContains(t, text, secret)
		}
		assert.NotContains(t, text, clientSecret)
	}
}

// TestADeniedRefreshHidesTheRefreshToken has the zone repeat the refresh
// token in the description of a refusal that maps to ErrExchangeDenied.
func TestADeniedRefreshHidesTheRefreshToken(t *testing.T) {
	t.Parallel()
	for _, code := range []string{"access_denied", "unauthorized_client", "invalid_target", "insufficient_authorization"} {
		t.Run(code, func(t *testing.T) {
			t.Parallel()
			h := newHarness(t, setup{front: echo(fakeas.TokenPath, "refresh_token", code)})
			h.authorized()
			_, err := h.credential(other)
			require.ErrorIs(t, err, credential.ErrExchangeDenied)
			assert.Equal(
				t,
				fmt.Sprintf("%s: refresh the grant: oauth error %s (HTTP 400)", credential.ErrExchangeDenied, code),
				err.Error(),
			)
			for _, secret := range h.issued() {
				assert.NotContains(t, fmt.Sprintf("%+v %#v", err, err), secret)
			}
		})
	}
}

// TestAPollErrorHidesTheDeviceCode has the zone repeat the device code in the
// description of the error that answers a poll.
func TestAPollErrorHidesTheDeviceCode(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name   string
		status int
		want   delegation.State
	}{
		{"a poll the source resumes", http.StatusServiceUnavailable, delegation.StatePending},
		{"a poll that ends the authorization", http.StatusBadRequest, delegation.StateDenied},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			codes := make(chan string, 1)
			h := newHarness(t, setup{front: func(w http.ResponseWriter, r *http.Request) bool {
				if r.URL.Path != fakeas.TokenPath || r.ParseForm() != nil {
					return false
				}
				code := r.PostForm.Get("device_code")
				select {
				case codes <- code:
				default:
				}
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(tc.status)
				_ = json.NewEncoder(w).Encode(map[string]string{
					"error": "invalid_request", "error_description": "refused " + code,
				})
				return true
			}})
			h.pending()
			h.clock.advance(interval)
			if tc.want == delegation.StatePending {
				h.polling()
			} else {
				h.entered(tc.want)
			}

			code := <-codes
			require.NotEmpty(t, code, "the device code the poll sent")
			status := h.source.Status()
			assert.Equal(t, tc.want, status.State)
			assert.Equal(
				t,
				fmt.Sprintf("poll for the owner's decision: oauth error invalid_request (HTTP %d)", tc.status),
				status.Error,
			)
			assert.NotContains(t, status.Error, code)
			encoded, err := json.Marshal(status)
			require.NoError(t, err)
			assert.NotContains(t, string(encoded)+h.source.Describe()+fmt.Sprintf("%+v %#v", h.source, status), code)
		})
	}
}

// TestAnUnknownErrorCodeHidesTheSecret has the zone answer with the secret
// the request sent as the error code itself. The code is not a standard OAuth
// code, so the source names it unknown and the secret appears nowhere.
func TestAnUnknownErrorCodeHidesTheSecret(t *testing.T) {
	t.Parallel()
	asCode := func(secret string) map[string]string { return map[string]string{"error": secret} }
	tests := []struct {
		name      string
		parameter string
		// act drives the request the zone refuses and returns its error, or
		// nil when the request returns none.
		act       func(h *harness) error
		wantErr   string
		wantState delegation.State
		wantLast  string
	}{
		{
			name:      "refresh echoes the refresh token",
			parameter: "refresh_token",
			act: func(h *harness) error {
				h.authorized()
				_, err := h.credential(other)
				require.ErrorIs(h.t, err, credential.ErrExchangeFailed)
				return err
			},
			wantErr:   credential.ErrExchangeFailed.Error() + ": refresh the grant: oauth error unknown (HTTP 400)",
			wantState: delegation.StateAuthorized,
		},
		{
			name:      "poll echoes the device code",
			parameter: "device_code",
			act: func(h *harness) error {
				h.pending()
				h.clock.advance(interval)
				h.entered(delegation.StateDenied)
				return nil
			},
			wantState: delegation.StateDenied,
			wantLast:  "poll for the owner's decision: oauth error unknown (HTTP 400)",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			h := newHarness(t, setup{front: refuse(fakeas.TokenPath, tc.parameter, asCode)})
			err := tc.act(h)

			status := h.source.Status()
			assert.Equal(t, tc.wantState, status.State)
			assert.Equal(t, tc.wantLast, status.Error, "Status().Error")
			encoded, jsonErr := json.Marshal(status)
			require.NoError(t, jsonErr)
			var log bytes.Buffer
			slog.New(slog.NewJSONHandler(&log, nil)).Info("delegation", "source", h.source, "status", status)
			seen := []string{status.Error, string(encoded), log.String(), fmt.Sprintf("%+v %#v", h.source, status)}
			if tc.wantErr != "" {
				require.Error(t, err)
				assert.Equal(t, tc.wantErr, err.Error())
				seen = append(seen, err.Error(), fmt.Sprintf("%+v %#v", err, err))
			}

			secrets := h.issued()
			require.NotEmpty(t, secrets, "device codes and tokens the zone issued")
			for _, text := range seen {
				for _, secret := range secrets {
					assert.NotContains(t, text, secret)
				}
			}
		})
	}
}

// TestRevokeEndsTheGrantWhenTheZoneFails answers the revocation with a 500
// and confirms the source enters StateRevoked and refuses further requests.
func TestRevokeEndsTheGrantWhenTheZoneFails(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name   string
		status int
	}{
		{"the zone revokes", 0},
		{"the zone fails", http.StatusInternalServerError},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			h := newHarness(t, setup{front: func(w http.ResponseWriter, r *http.Request) bool {
				if tc.status == 0 || r.URL.Path != fakeas.RevokePath {
					return false
				}
				w.WriteHeader(tc.status)
				return true
			}})
			h.authorized()
			_, err := h.credential(resource)
			require.NoError(t, err, "fill the cache")

			err = h.source.Revoke(t.Context())
			if tc.status == 0 {
				require.NoError(t, err)
				revoked := h.zone.Requests()
				assert.Equal(t, fakeas.RevokePath, revoked[len(revoked)-1].Path)
			} else {
				require.ErrorContains(t, err, "revoke the grant at the zone")
			}
			h.entered(delegation.StateRevoked)
			issued, err := h.credential(resource)
			require.ErrorIs(t, err, credential.ErrDelegationMissing)
			assert.Equal(t, credential.Issued{}, issued)
			assert.Equal(t, 1, h.count(grantRefresh), "refreshes")
			assert.Equal(t, 1, h.count(""), "device authorizations")
			require.ErrorIs(t, h.source.Authorize(t.Context()), delegation.ErrConflict)
		})
	}
}

// TestReauthorizationDropsEarlierCachedTokens verifies that when a grant ends
// with invalid_grant and the owner approves a new grant, cached access tokens
// from the earlier grant are not served.
func TestReauthorizationDropsEarlierCachedTokens(t *testing.T) {
	t.Parallel()
	h := newHarness(t, setup{zone: fakeas.Options{
		RefusedResources: map[string]fakeas.Refusal{other: {Code: "invalid_grant"}},
	}})
	h.authorized()
	first, err := h.credential(resource)
	require.NoError(t, err)
	assert.Equal(t, 1, h.count(grantRefresh), "first refresh fills the cache")

	_, err = h.credential(other)
	require.ErrorIs(t, err, credential.ErrDelegationPending)
	h.entered(delegation.StateUnauthorized)
	h.entered(delegation.StatePending)
	h.polling()

	require.NoError(t, h.zone.Approve(h.source.Status().UserCode))
	h.clock.advance(interval)
	h.entered(delegation.StateAuthorized)

	second, err := h.credential(resource)
	require.NoError(t, err)
	assert.NotEqual(t, first.Value, second.Value, "new grant must not serve the earlier grant's cached token")
	assert.Equal(t, 3, h.count(grantRefresh), "second grant refreshes rather than hitting the old cache")
}

// TestRevokeRetriesUntilTheZoneAccepts verifies that a failed revocation keeps
// the refresh token in the revoke-only slot and preserves Status.Error until a
// later Revoke succeeds at the zone.
func TestRevokeRetriesUntilTheZoneAccepts(t *testing.T) {
	t.Parallel()
	var attempts atomic.Int32
	h := newHarness(t, setup{front: func(w http.ResponseWriter, r *http.Request) bool {
		if r.URL.Path != fakeas.RevokePath {
			return false
		}
		if attempts.Add(1) <= 2 {
			w.WriteHeader(http.StatusInternalServerError)
			return true
		}
		return false
	}})
	h.authorized()

	err := h.source.Revoke(t.Context())
	require.ErrorContains(t, err, "revoke the grant at the zone")
	h.entered(delegation.StateRevoked)
	assert.NotEmpty(t, h.source.Status().Error, "first failure stays in Status.Error")

	err = h.source.Revoke(t.Context())
	require.ErrorContains(t, err, "revoke the grant at the zone")
	assert.NotEmpty(t, h.source.Status().Error, "second failure keeps Status.Error")
	assert.Equal(t, int32(2), attempts.Load(), "second Revoke retries the zone call")

	require.NoError(t, h.source.Revoke(t.Context()), "third Revoke succeeds at the zone")
	assert.Empty(t, h.source.Status().Error, "successful Revoke clears Status.Error")
	assert.Equal(t, int32(3), attempts.Load(), "third Revoke called the zone")

	require.NoError(t, h.source.Revoke(t.Context()), "fourth Revoke is a no-op")
	assert.Equal(t, int32(3), attempts.Load(), "no zone call once nothing is left to revoke")
}

// TestRevokeStopsCachedTokensWhileARefreshRuns verifies that Revoke transitions
// to StateRevoked immediately without waiting for an in-flight refresh, refuses
// cached tokens meanwhile, and sends the rotated refresh token returned by the
// in-flight refresh to the zone.
func TestRevokeStopsCachedTokensWhileARefreshRuns(t *testing.T) {
	t.Parallel()
	refreshArrived := make(chan struct{})
	releaseRefresh := make(chan struct{})
	var holdOnce sync.Once
	var revokedToken atomic.Value
	var sentRefreshToken atomic.Value
	h := newHarness(t, setup{
		zone: fakeas.Options{RotateRefreshTokens: true},
		front: func(_ http.ResponseWriter, r *http.Request) bool {
			if r.URL.Path == fakeas.RevokePath && r.ParseForm() == nil {
				revokedToken.Store(r.PostForm.Get("token"))
				return false
			}
			if r.URL.Path != fakeas.TokenPath || r.ParseForm() != nil {
				return false
			}
			if r.PostForm.Get("grant_type") == grantRefresh && r.PostForm.Get("resource") == other {
				sentRefreshToken.Store(r.PostForm.Get("refresh_token"))
				holdOnce.Do(func() {
					close(refreshArrived)
					<-releaseRefresh
				})
			}
			return false
		},
	})
	h.authorized()
	_, err := h.credential(resource)
	require.NoError(t, err, "fill the cache for resource")

	// Start a refresh for other and block it at the zone.
	refreshDone := make(chan error, 1)
	go func() {
		_, rErr := h.credential(other)
		refreshDone <- rErr
	}()
	select {
	case <-refreshArrived:
	case <-time.After(5 * time.Second):
		require.FailNow(t, "refresh did not reach the zone")
	}

	// Start Revoke while the refresh is still blocked.
	revokeDone := make(chan error, 1)
	go func() { revokeDone <- h.source.Revoke(t.Context()) }()
	h.entered(delegation.StateRevoked)

	// Cached tokens must be refused immediately even while the refresh is blocked.
	for range 3 {
		issued, cErr := h.credential(resource)
		require.ErrorIs(t, cErr, credential.ErrDelegationMissing)
		assert.Equal(t, credential.Issued{}, issued)
	}

	close(releaseRefresh)
	select {
	case rErr := <-refreshDone:
		require.ErrorIs(t, rErr, credential.ErrDelegationMissing)
	case <-time.After(5 * time.Second):
		require.FailNow(t, "in-flight refresh did not finish")
	}
	select {
	case revErr := <-revokeDone:
		require.NoError(t, revErr)
	case <-time.After(5 * time.Second):
		require.FailNow(t, "Revoke did not finish")
	}

	// storeRefresh keeps the rotated token before it releases the semaphore,
	// so Revoke sends the rotated token to the zone.
	gotRevoked, _ := revokedToken.Load().(string)
	oldToken, _ := sentRefreshToken.Load().(string)
	rotated := h.lastRefreshToken()
	require.NotEqual(t, oldToken, rotated, "the refresh for other rotated the refresh token")
	assert.Equal(t, rotated, gotRevoked, "Revoke sent the refresh token the in-flight refresh rotated to")
}

// TestRevokeLetsAPollInFlightFinish holds a poll's answer at the zone while
// Revoke runs. When the owner has approved, the zone has issued the tokens
// before the answer, and Revoke must revoke the refresh token in it. In the
// other rows the poll stops at its next wait. It must not send another request
// or record a failure.
func TestRevokeLetsAPollInFlightFinish(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		approve bool
		// status, when set, replaces the zone's answer.
		status int
	}{
		{name: "the zone issued the tokens", approve: true},
		{name: "the zone answers authorization_pending"},
		{name: "the zone fails the poll", status: http.StatusServiceUnavailable},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			pollArrived := make(chan struct{})
			releasePoll := make(chan struct{})
			var revokedToken atomic.Value
			revokedToken.Store("")
			var h *harness
			h = newHarness(t, setup{front: func(w http.ResponseWriter, r *http.Request) bool {
				if r.URL.Path == fakeas.RevokePath && r.ParseForm() == nil {
					revokedToken.Store(r.PostForm.Get("token"))
					return false
				}
				if r.URL.Path != fakeas.TokenPath || r.ParseForm() != nil || r.PostForm.Get("grant_type") != grantDevice {
					return false
				}
				recorder := httptest.NewRecorder()
				h.zone.ServeHTTP(recorder, r)
				h.remember(recorder.Body.Bytes())
				close(pollArrived)
				<-releasePoll
				if tc.status != 0 {
					w.WriteHeader(tc.status)
					return true
				}
				maps.Copy(w.Header(), recorder.Header())
				w.WriteHeader(recorder.Code)
				_, _ = w.Write(recorder.Body.Bytes())
				return true
			}})
			h.pending()
			if tc.approve {
				require.NoError(t, h.zone.Approve(h.source.Status().UserCode), "approve")
			}
			h.clock.advance(interval)
			select {
			case <-pollArrived:
			case <-time.After(5 * time.Second):
				require.FailNow(t, "the poll did not reach the zone")
			}

			revokeDone := make(chan error, 1)
			go func() { revokeDone <- h.source.Revoke(t.Context()) }()
			h.entered(delegation.StateRevoked)
			close(releasePoll)
			select {
			case err := <-revokeDone:
				require.NoError(t, err, "Revoke")
			case <-time.After(5 * time.Second):
				require.FailNow(t, "Revoke did not finish")
			}

			want := ""
			if tc.approve {
				want = h.lastRefreshToken()
			}
			assert.Equal(t, want, revokedToken.Load(), "the refresh token Revoke sent to the zone")
			assert.Equal(t, delegation.Status{State: delegation.StateRevoked}, h.source.Status())
			h.clock.advance(lifetime)
			assert.Equal(t, 1, h.count(grantDevice), "polls")
		})
	}
}

// TestRevokeDuringAWaitSendsNoPoll revokes while the poll waits between
// requests. Revoke returns after the poll stops. The test then moves the clock
// past the device code's lifetime and checks that the zone saw no poll.
func TestRevokeDuringAWaitSendsNoPoll(t *testing.T) {
	t.Parallel()
	h := newHarness(t, setup{})
	h.pending()
	done := make(chan error, 1)
	go func() { done <- h.source.Revoke(t.Context()) }()
	select {
	case err := <-done:
		require.NoError(t, err, "Revoke")
	case <-time.After(5 * time.Second):
		require.FailNow(t, "Revoke waited for a poll that only waits")
	}
	h.entered(delegation.StateRevoked)
	h.clock.advance(lifetime)
	assert.Zero(t, h.count(grantDevice), "polls after Revoke")
}

// TestRevokeDuringARefreshThatEndsTheGrantStaysRevoked holds a refresh that
// the zone answers with invalid_grant until Revoke has run. The answer must
// not move the source out of StateRevoked or start a device authorization.
func TestRevokeDuringARefreshThatEndsTheGrantStaysRevoked(t *testing.T) {
	t.Parallel()
	refreshArrived := make(chan struct{})
	releaseRefresh := make(chan struct{})
	var holdOnce sync.Once
	h := newHarness(t, setup{
		zone: fakeas.Options{RefusedResources: map[string]fakeas.Refusal{other: {Code: "invalid_grant"}}},
		front: func(_ http.ResponseWriter, r *http.Request) bool {
			if r.URL.Path == fakeas.TokenPath && r.ParseForm() == nil && r.PostForm.Get("resource") == other {
				holdOnce.Do(func() {
					close(refreshArrived)
					<-releaseRefresh
				})
			}
			return false
		},
	})
	h.authorized()
	refreshDone := make(chan error, 1)
	go func() {
		_, err := h.credential(other)
		refreshDone <- err
	}()
	select {
	case <-refreshArrived:
	case <-time.After(5 * time.Second):
		require.FailNow(t, "the refresh did not reach the zone")
	}
	revokeDone := make(chan error, 1)
	go func() { revokeDone <- h.source.Revoke(t.Context()) }()
	h.entered(delegation.StateRevoked)
	close(releaseRefresh)

	select {
	case err := <-refreshDone:
		require.ErrorIs(t, err, credential.ErrDelegationMissing, "the refresh the zone refused")
	case <-time.After(5 * time.Second):
		require.FailNow(t, "the refresh did not finish")
	}
	select {
	case err := <-revokeDone:
		require.NoError(t, err, "Revoke")
	case <-time.After(5 * time.Second):
		require.FailNow(t, "Revoke did not finish")
	}
	assert.Equal(t, delegation.StateRevoked, h.source.Status().State)
	assert.Equal(t, 1, h.count(""), "device authorizations")
}

// TestARefreshWaitingBehindAnotherStopsWithItsContext holds one refresh at
// the zone and starts a second with a context that has already ended. The
// second must return the context error while the first still runs. That shows
// refresh waits for the semaphore with the caller's context. The context ends
// before the call, so the result does not depend on scheduling. The semaphore
// API cannot show that a caller is queued. The test relies on x/sync's Acquire
// to return ctx.Err() when ctx ends while it blocks.
func TestARefreshWaitingBehindAnotherStopsWithItsContext(t *testing.T) {
	t.Parallel()
	refreshArrived := make(chan struct{})
	releaseRefresh := make(chan struct{})
	var holdOnce sync.Once
	h := newHarness(t, setup{front: func(_ http.ResponseWriter, r *http.Request) bool {
		if r.URL.Path == fakeas.TokenPath && r.ParseForm() == nil && r.PostForm.Get("resource") == other {
			holdOnce.Do(func() {
				close(refreshArrived)
				<-releaseRefresh
			})
		}
		return false
	}})
	h.authorized()

	firstDone := make(chan error, 1)
	go func() {
		_, err := h.credential(other)
		firstDone <- err
	}()
	select {
	case <-refreshArrived:
	case <-time.After(5 * time.Second):
		require.FailNow(t, "the first refresh did not reach the zone")
	}
	defer func() {
		close(releaseRefresh)
		require.NoError(t, <-firstDone, "the first refresh")
		assert.Equal(t, 1, h.count(grantRefresh), "refreshes that reached the zone")
	}()

	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	secondDone := make(chan error, 1)
	go func() {
		_, err := h.source.Credential(ctx, resource)
		secondDone <- err
	}()
	select {
	case err := <-secondDone:
		require.ErrorIs(t, err, credential.ErrExchangeFailed)
		require.ErrorIs(t, err, context.Canceled)
	case <-time.After(5 * time.Second):
		require.FailNow(t, "the waiting refresh ignored its context")
	}
}

// TestOnChangeCanCallTheSource has the callback read the source on every
// change. The source calls OnChange without its lock held, so each call
// returns and the callback sees the states in order. The calls that change
// the state run in a goroutine so a deadlock fails the test instead of
// hanging it.
func TestOnChangeCanCallTheSource(t *testing.T) {
	t.Parallel()
	var h *harness
	reads := make(chan delegation.State, 16)
	h = newHarness(t, setup{onChange: func(delegation.State) {
		_, _ = h.source.Pending()
		reads <- h.source.Status().State
	}})
	within := func(name string, call func() error) {
		t.Helper()
		done := make(chan error, 1)
		go func() { done <- call() }()
		select {
		case err := <-done:
			require.NoError(t, err, name)
		case <-time.After(5 * time.Second):
			require.FailNow(t, "the source deadlocked when OnChange called it", name)
		}
	}

	within("Authorize", func() error { return h.source.Authorize(t.Context()) })
	h.entered(delegation.StatePending)
	h.polling()
	require.NoError(t, h.zone.Approve(h.source.Status().UserCode), "approve")
	h.clock.advance(interval)
	h.entered(delegation.StateAuthorized)
	within("Revoke", func() error { return h.source.Revoke(t.Context()) })
	h.entered(delegation.StateRevoked)

	close(reads)
	var seen []delegation.State
	for state := range reads {
		seen = append(seen, state)
	}
	assert.Equal(t, []delegation.State{
		delegation.StatePending, delegation.StateAuthorized, delegation.StateRevoked,
	}, seen, "the state Status reports inside each OnChange call")
}

// TestStartDropsAuthorizationAfterRevoke holds RequestDeviceAuthorization at
// the zone while Revoke runs and verifies the source stays revoked.
func TestStartDropsAuthorizationAfterRevoke(t *testing.T) {
	t.Parallel()
	deviceArrived := make(chan struct{})
	releaseDevice := make(chan struct{})
	var holdOnce sync.Once
	h := newHarness(t, setup{front: func(_ http.ResponseWriter, r *http.Request) bool {
		if r.URL.Path == fakeas.DevicePath {
			holdOnce.Do(func() {
				close(deviceArrived)
				<-releaseDevice
			})
		}
		return false
	}})

	credDone := make(chan error, 1)
	go func() {
		_, err := h.credential(resource)
		credDone <- err
	}()
	select {
	case <-deviceArrived:
	case <-time.After(5 * time.Second):
		require.FailNow(t, "device authorization did not reach the zone")
	}
	defer close(releaseDevice)
	// The source is pending while the zone holds the request.
	h.entered(delegation.StatePending)
	_, ok := h.source.Pending()
	assert.False(t, ok, "Pending before the zone answers")

	require.NoError(t, h.source.Revoke(t.Context()))
	h.entered(delegation.StateRevoked)

	select {
	case err := <-credDone:
		require.ErrorIs(t, err, credential.ErrDelegationMissing)
	case <-time.After(5 * time.Second):
		require.FailNow(t, "Credential did not return after release")
	}
	assert.Equal(t, delegation.StateRevoked, h.source.Status().State, "revoked must remain terminal")
}

// TestShutdownStopsPollInPending cancels Run's context while the poll loop
// waits and asserts Run returns promptly with the source still pending.
func TestShutdownStopsPollInPending(t *testing.T) {
	t.Parallel()
	clock := newClock()
	changes := make(chan delegation.State, 16)
	zone := fakeas.New(fakeas.Options{
		ClientSecrets:  map[string]string{clientID: clientSecret},
		Interval:       interval,
		DeviceLifetime: lifetime,
		Now:            clock.Now,
	})
	server := httptest.NewTLSServer(zone)
	t.Cleanup(server.Close)
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())

	source, err := delegation.New(delegation.Options{
		ZoneURL: server.URL, ClientID: clientID, ClientSecret: clientSecret,
		Roots: roots, Clock: clock,
		OnChange: func(state delegation.State) { changes <- state },
	})
	require.NoError(t, err)

	runCtx, cancelRun := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- source.Run(runCtx) }()

	_, err = source.Credential(t.Context(), resource)
	require.ErrorIs(t, err, credential.ErrDelegationPending)
	select {
	case got := <-changes:
		require.Equal(t, delegation.StatePending, got)
	case <-time.After(5 * time.Second):
		require.FailNow(t, "source did not enter pending")
	}
	select {
	case <-clock.waits:
	case <-time.After(5 * time.Second):
		require.FailNow(t, "poll did not start waiting")
	}

	cancelRun()
	select {
	case runErr := <-done:
		require.NoError(t, runErr)
	case <-time.After(5 * time.Second):
		require.FailNow(t, "Run did not stop when its context was cancelled")
	}
	assert.Equal(t, delegation.StatePending, source.Status().State, "shutdown leaves state pending")
}

// TestShutdownLetsAPollInFlightFinish stops Run while the zone holds a poll
// that answers with the owner's approval. The poll must reach its answer, so
// the source holds the refresh token and Revoke can revoke it at the zone.
func TestShutdownLetsAPollInFlightFinish(t *testing.T) {
	t.Parallel()
	clock := newClock()
	zone := fakeas.New(fakeas.Options{
		ClientSecrets:  map[string]string{clientID: clientSecret},
		Interval:       interval,
		DeviceLifetime: lifetime,
		Now:            clock.Now,
	})
	pollArrived := make(chan struct{})
	releasePoll := make(chan struct{})
	release := sync.OnceFunc(func() { close(releasePoll) })
	var revoked atomic.Value
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == fakeas.TokenPath && r.ParseForm() == nil && r.PostForm.Get("grant_type") == grantDevice {
			close(pollArrived)
			<-releasePoll
		}
		if r.URL.Path == fakeas.RevokePath && r.ParseForm() == nil {
			revoked.Store(r.PostForm.Get("token"))
		}
		zone.ServeHTTP(w, r)
	}))
	t.Cleanup(server.Close)
	t.Cleanup(release)
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())

	source, err := delegation.New(delegation.Options{
		ZoneURL: server.URL, ClientID: clientID, ClientSecret: clientSecret,
		Roots: roots, Clock: clock,
	})
	require.NoError(t, err)
	runCtx, cancelRun := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- source.Run(runCtx) }()

	_, err = source.Credential(t.Context(), resource)
	require.ErrorIs(t, err, credential.ErrDelegationPending)
	select {
	case <-clock.waits:
	case <-time.After(5 * time.Second):
		require.FailNow(t, "poll did not start waiting")
	}
	require.NoError(t, zone.Approve(source.Status().UserCode), "approve")
	clock.advance(interval)
	select {
	case <-pollArrived:
	case <-time.After(5 * time.Second):
		require.FailNow(t, "the poll did not reach the zone")
	}

	cancelRun()
	release()
	select {
	case runErr := <-done:
		require.NoError(t, runErr)
	case <-time.After(5 * time.Second):
		require.FailNow(t, "Run did not stop after the poll answered")
	}
	assert.Equal(t, delegation.StateAuthorized, source.Status().State, "the poll in flight settled the state")

	require.NoError(t, source.Revoke(t.Context()))
	assert.NotEmpty(t, revoked.Load(), "Revoke sent the refresh token from the poll to the zone")
}

// TestRefreshRotationSurvivesCallerCancellation cancels the caller's context
// while a rotating refresh is in flight at the zone and verifies the rotated
// refresh token is still stored so subsequent refreshes succeed.
func TestRefreshRotationSurvivesCallerCancellation(t *testing.T) {
	t.Parallel()
	refreshArrived := make(chan struct{})
	releaseRefresh := make(chan struct{})
	var holdOnce sync.Once
	h := newHarness(t, setup{
		zone: fakeas.Options{RotateRefreshTokens: true},
		front: func(_ http.ResponseWriter, r *http.Request) bool {
			if r.URL.Path == fakeas.TokenPath && r.ParseForm() == nil && r.PostForm.Get("grant_type") == grantRefresh {
				holdOnce.Do(func() {
					close(refreshArrived)
					<-releaseRefresh
				})
			}
			return false
		},
	})
	h.authorized()

	reqCtx, cancelReq := context.WithCancel(t.Context())
	firstDone := make(chan error, 1)
	go func() {
		_, err := h.source.Credential(reqCtx, resource)
		firstDone <- err
	}()
	select {
	case <-refreshArrived:
	case <-time.After(5 * time.Second):
		require.FailNow(t, "refresh did not reach the zone")
	}

	// Cancel the caller while the zone is rotating the refresh token.
	cancelReq()
	close(releaseRefresh)
	select {
	case err := <-firstDone:
		require.NoError(t, err)
	case <-time.After(5 * time.Second):
		require.FailNow(t, "first refresh did not finish")
	}

	// A second refresh for another resource must succeed with the rotated token.
	issued, err := h.credential(other)
	require.NoError(t, err, "rotated refresh token was kept despite caller cancellation")
	assert.NotEmpty(t, issued.Value)
	assert.Equal(t, delegation.StateAuthorized, h.source.Status().State)
}

// TestDiscoveryEndpointsMustBeHTTPS checks that a cleartext endpoint named by
// discovery is never dialed for device authorization, token polling, or
// revocation.
func TestDiscoveryEndpointsMustBeHTTPS(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name     string
		override string
		exercise func(t *testing.T, h *harness)
	}{
		{
			name:     "device_authorization_endpoint",
			override: "device_authorization_endpoint",
			exercise: func(t *testing.T, h *harness) {
				t.Helper()
				_, err := h.credential(resource)
				require.ErrorIs(t, err, credential.ErrExchangeFailed)
				require.ErrorContains(t, err, "must be https")
			},
		},
		{
			name:     "token_endpoint",
			override: "token_endpoint",
			exercise: func(t *testing.T, h *harness) {
				t.Helper()
				h.pending()
				h.clock.advance(interval)
				h.polling()
				assert.Contains(t, h.source.Status().Error, "must be https")
			},
		},
		{
			// The SDK refuses a cleartext revocation endpoint before the zone
			// client dials. The row checks that the source names that refusal
			// and that the cleartext sink is never dialed.
			name:     "revocation_endpoint",
			override: "revocation_endpoint",
			exercise: func(t *testing.T, h *harness) {
				t.Helper()
				h.authorized()
				err := h.source.Revoke(t.Context())
				const want = "the zone metadata does not name a usable endpoint"
				require.ErrorContains(t, err, "revoke the grant at the zone")
				assert.Equal(t, "revoke the grant at the zone: "+want, err.Error())
				assert.Equal(t, "revoke the grant at the zone: "+want, h.source.Status().Error)
			},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var dialed atomic.Bool
			sink := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				dialed.Store(true)
				w.WriteHeader(http.StatusOK)
			}))
			t.Cleanup(sink.Close)

			var zoneHandler *fakeas.Server
			h := newHarness(t, setup{front: func(w http.ResponseWriter, r *http.Request) bool {
				if r.URL.Path != fakeas.MetadataPath {
					return false
				}
				rec := httptest.NewRecorder()
				zoneHandler.ServeHTTP(rec, r)
				var meta map[string]any
				if err := json.Unmarshal(rec.Body.Bytes(), &meta); err != nil {
					w.WriteHeader(http.StatusInternalServerError)
					return true
				}
				meta[tc.override] = sink.URL + "/" + tc.override
				w.Header().Set("Content-Type", "application/json")
				encoded, err := json.Marshal(meta)
				if err != nil {
					w.WriteHeader(http.StatusInternalServerError)
					return true
				}
				_, _ = w.Write(encoded)
				return true
			}})
			zoneHandler = h.zone

			tc.exercise(t, h)
			assert.False(t, dialed.Load(), "cleartext %s is NEVER dialed", tc.override)
		})
	}
}

// TestZoneFailuresNameAFixedPhrase sends a request to a zone that fails in one
// way per row. A row starts a device authorization, or refreshes for other when
// refresh is set. The zone guards and the SDK errors can quote a URL, so the
// returned error and Status().Error must be our own phrase and nothing more.
func TestZoneFailuresNameAFixedPhrase(t *testing.T) {
	t.Parallel()
	const oneMiB = 1 << 20
	metadata := func(body func(issuer string) string) func(http.ResponseWriter, *http.Request) bool {
		return func(w http.ResponseWriter, r *http.Request) bool {
			if r.URL.Path != fakeas.MetadataPath {
				return false
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, body("https://"+r.Host))
			return true
		}
	}
	tests := []struct {
		name     string
		front    func(w http.ResponseWriter, r *http.Request) bool
		denyAddr func(netip.Addr) bool
		refresh  bool
		want     string
	}{
		{
			name: "the zone redirects the device authorization",
			front: func(w http.ResponseWriter, r *http.Request) bool {
				if r.URL.Path != fakeas.DevicePath {
					return false
				}
				http.Redirect(w, r, "/elsewhere", http.StatusTemporaryRedirect)
				return true
			},
			want: zone.ErrRedirect.Error(),
		},
		{
			name: "the zone answers the device authorization with more than 1 MiB",
			front: func(w http.ResponseWriter, r *http.Request) bool {
				if r.URL.Path != fakeas.DevicePath {
					return false
				}
				w.Header().Set("Content-Type", "application/json")
				_, _ = io.WriteString(w, strings.Repeat("a", oneMiB+1))
				return true
			},
			want: zone.ErrTooLarge.Error(),
		},
		{
			// The SDK wraps the guard in an OAuthError with code
			// invalid_response, so the guard must take precedence.
			name: "the zone answers a refresh with more than 1 MiB",
			front: func(w http.ResponseWriter, r *http.Request) bool {
				if r.URL.Path != fakeas.TokenPath || r.ParseForm() != nil || r.PostForm.Get("resource") != other {
					return false
				}
				w.Header().Set("Content-Type", "application/json")
				_, _ = io.WriteString(w, strings.Repeat("a", oneMiB+1))
				return true
			},
			refresh: true,
			want:    zone.ErrTooLarge.Error(),
		},
		{
			name:     "the zone resolves to a denied address",
			denyAddr: func(addr netip.Addr) bool { return addr.IsLoopback() },
			want:     zone.ErrDenied.Error(),
		},
		{
			name: "the metadata names another issuer",
			front: metadata(func(string) string {
				return `{"issuer":"https://other.example","token_endpoint":"https://other.example/token"}`
			}),
			want: "the zone metadata names another issuer",
		},
		{
			name:  "the metadata does not decode",
			front: metadata(func(string) string { return `not json` }),
			want:  "the zone metadata does not decode",
		},
		{
			name: "the metadata omits the device authorization endpoint",
			front: metadata(func(issuer string) string {
				return fmt.Sprintf(`{"issuer":%q,"token_endpoint":%q}`, issuer, issuer+fakeas.TokenPath)
			}),
			want: "the zone metadata does not name a usable endpoint",
		},
		{
			name: "discovery fails in transit",
			front: func(w http.ResponseWriter, r *http.Request) bool {
				if r.URL.Path != fakeas.MetadataPath {
					return false
				}
				conn, _, err := http.NewResponseController(w).Hijack()
				if err == nil {
					_ = conn.Close()
				}
				return true
			},
			want: "zone discovery failed",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			h := newHarness(t, setup{front: tc.front, denyAddr: tc.denyAddr})
			var err error
			if tc.refresh {
				// A refresh failure other than invalid_grant leaves the state
				// and Status().Error alone.
				h.authorized()
				_, err = h.credential(other)
				require.ErrorIs(t, err, credential.ErrExchangeFailed)
				assert.Equal(t, credential.ErrExchangeFailed.Error()+": refresh the grant: "+tc.want, err.Error())
				assert.Equal(t, delegation.Status{State: delegation.StateAuthorized}, h.source.Status())
			} else {
				err = h.source.Authorize(t.Context())
				require.Error(t, err, "Authorize")
				assert.Equal(t, "request a device authorization: "+tc.want, err.Error())
				assert.Equal(
					t,
					delegation.Status{State: delegation.StateUnauthorized, Error: "request a device authorization: " + tc.want},
					h.source.Status(),
				)
			}
			for _, text := range []string{err.Error(), h.source.Status().Error} {
				assert.NotContains(t, text, "://", "a URL")
				assert.NotContains(t, text, "127.0.0.1", "the zone address")
			}
		})
	}
}

// TestAZoneThatStopsAnsweringSpendsOneBudget holds one kind of zone request
// until the client gives up. The budget is far below zone.DefaultTimeout, so
// a call that returns within a second shows that Options.Timeout bounds it.
func TestAZoneThatStopsAnsweringSpendsOneBudget(t *testing.T) {
	t.Parallel()
	const budget = 200 * time.Millisecond
	ask := func(h *harness) error {
		_, err := h.credential(resource)
		return err
	}
	tests := []struct {
		name string
		path string
		// grant, when set, holds only token requests of this grant type.
		grant      string
		authorized bool
		call       func(h *harness) error
		wantIs     error
		wantErr    string
	}{
		{
			name: "the device authorization request", path: fakeas.DevicePath, call: ask,
			wantIs:  credential.ErrExchangeFailed,
			wantErr: credential.ErrExchangeFailed.Error() + ": request a device authorization: zone request timed out",
		},
		{
			name: "a refresh", path: fakeas.TokenPath, grant: grantRefresh, authorized: true, call: ask,
			wantIs:  credential.ErrExchangeFailed,
			wantErr: credential.ErrExchangeFailed.Error() + ": refresh the grant: zone request timed out",
		},
		{
			name: "a revocation", path: fakeas.RevokePath, authorized: true,
			call:    func(h *harness) error { return h.source.Revoke(h.t.Context()) },
			wantErr: "revoke the grant at the zone: zone request timed out",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			// The server does not always see the client hang up, so the test
			// releases a held request before the server closes.
			release := make(chan struct{})
			h := newHarness(t, setup{timeout: budget, front: func(_ http.ResponseWriter, r *http.Request) bool {
				if r.URL.Path != tc.path {
					return false
				}
				if tc.grant != "" && (r.ParseForm() != nil || r.PostForm.Get("grant_type") != tc.grant) {
					return false
				}
				select {
				case <-r.Context().Done():
				case <-release:
				}
				return true
			}})
			t.Cleanup(func() { close(release) })
			if tc.authorized {
				h.authorized()
			}
			start := time.Now()
			err := tc.call(h)
			elapsed := time.Since(start)
			require.Error(t, err)
			if tc.wantIs != nil {
				require.ErrorIs(t, err, tc.wantIs)
			}
			assert.Equal(t, tc.wantErr, err.Error())
			assert.Less(t, elapsed, time.Second, "the call returns within the budget")
		})
	}
}
