package delegation_test

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keycardai/egress-proxy/internal/credential"
	"github.com/keycardai/egress-proxy/internal/delegation"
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
	// waits receives one value for each wait a poll starts.
	waits chan struct{}
}

type timer struct {
	due  time.Time
	fire chan time.Time
}

func newClock() *manualClock {
	return &manualClock{now: time.Now(), waits: make(chan struct{}, 64)}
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
	c.waits <- struct{}{}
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
}

type setup struct {
	zone fakeas.Options
	// front answers a request in place of the fixture when it returns true.
	front       func(w http.ResponseWriter, r *http.Request) bool
	approvalURL string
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
		ApprovalURL: cfg.approvalURL, Roots: roots, Clock: h.clock,
		OnChange: func(state delegation.State) { h.changes <- state },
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
}

func (h *harness) issued() []string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]string(nil), h.secrets...)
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

// polling waits until the poll loop waits for its next poll.
func (h *harness) polling() {
	h.t.Helper()
	select {
	case <-h.clock.waits:
	case <-time.After(10 * time.Second):
		require.FailNow(h.t, "the poll loop started no wait")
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
			lastErr: "oauth error expired_token: the device code expired before the request was approved",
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
			h := newHarness(t, setup{zone: tc.zone})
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
			want: credential.ErrExchangeFailed, state: delegation.StateAuthorized,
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

// TestThePollResumesAfterATransientFailure answers the first poll with a 503.
func TestThePollResumesAfterATransientFailure(t *testing.T) {
	t.Parallel()
	var failed sync.Once
	h := newHarness(t, setup{front: func(w http.ResponseWriter, r *http.Request) bool {
		fail := false
		if r.URL.Path == fakeas.TokenPath {
			failed.Do(func() { fail = true })
		}
		if fail {
			w.WriteHeader(http.StatusServiceUnavailable)
		}
		return fail
	}})
	h.pending()
	h.clock.advance(interval)
	h.polling()
	status := h.source.Status()
	assert.Equal(t, delegation.StatePending, status.State)
	assert.NotEmpty(t, status.Error, "the last error names the failed poll")

	require.NoError(t, h.zone.Approve(status.UserCode))
	// The failure can lengthen the wait, so move well past one interval.
	h.clock.advance(time.Minute)
	h.entered(delegation.StateAuthorized)
	assert.Empty(t, h.source.Status().Error)
	assert.Equal(t, 1, h.count(""), "device authorizations")
}

// echo answers path with a refusal whose code is code and whose description
// is the secret form parameter the request sent.
func echo(path, parameter, code string) func(http.ResponseWriter, *http.Request) bool {
	return func(w http.ResponseWriter, r *http.Request) bool {
		if r.URL.Path != path || r.ParseForm() != nil || r.PostForm.Get(parameter) == "" {
			return false
		}
		if path == fakeas.TokenPath && r.PostForm.Get("resource") != other {
			return false
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]string{
			"error": code, "error_description": "refused " + r.PostForm.Get(parameter),
		})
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
	require.ErrorContains(t, refreshErr, "refused [redacted]")
	report(refreshErr)
	revokeErr := h.source.Revoke(t.Context())
	require.ErrorContains(t, revokeErr, "refused [redacted]")
	report(revokeErr)
	assert.Equal(t, "revoke the grant at the zone: "+h.source.Status().Error, revokeErr.Error())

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
	for _, code := range []string{"access_denied", "unauthorized_client"} {
		t.Run(code, func(t *testing.T) {
			t.Parallel()
			h := newHarness(t, setup{front: echo(fakeas.TokenPath, "refresh_token", code)})
			h.authorized()
			_, err := h.credential(other)
			require.ErrorIs(t, err, credential.ErrExchangeDenied)
			assert.Equal(t, credential.ErrExchangeDenied.Error()+": refused [redacted]", err.Error())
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
		{"a poll that ends the authorization", http.StatusBadRequest, delegation.StateUnauthorized},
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
			assert.Contains(t, status.Error, "invalid_request: refused [redacted]")
			assert.NotContains(t, status.Error, code)
			encoded, err := json.Marshal(status)
			require.NoError(t, err)
			assert.NotContains(t, string(encoded)+h.source.Describe()+fmt.Sprintf("%+v %#v", h.source, status), code)
		})
	}
}

// TestRevokeEndsTheGrantWhenTheZoneFails answers the revocation with a 500.
// The cached token would serve the request if Revoke kept it.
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
