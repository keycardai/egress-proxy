package delegation

import (
	"context"
	"crypto/x509"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/keycardai/go-sdk/oauth"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keycardai/egress-proxy/internal/credential"
	"github.com/keycardai/egress-proxy/internal/zone"
	"github.com/keycardai/egress-proxy/test/fakeas"
)

// TestSettleSavesRefreshTokenAfterRevoke verifies that if Revoke ran before
// settle processed an approved poll response, settle parks the refresh token
// so a subsequent Revoke revokes it at the zone.
func TestSettleSavesRefreshTokenAfterRevoke(t *testing.T) {
	t.Parallel()
	const clientID, clientSecret = "egress-proxy", "client-secret-value"
	const lateToken = "late-approved-refresh-token"

	var revokedToken atomic.Value
	zone := fakeas.New(fakeas.Options{
		ClientSecrets: map[string]string{clientID: clientSecret},
	})
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == fakeas.RevokePath && r.ParseForm() == nil {
			revokedToken.Store(r.PostForm.Get("token"))
		}
		zone.ServeHTTP(w, r)
	}))
	t.Cleanup(server.Close)
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())

	source, err := New(Options{
		ZoneURL: server.URL, ClientID: clientID, ClientSecret: clientSecret, Roots: roots,
	})
	require.NoError(t, err)

	require.NoError(t, source.Revoke(t.Context()))
	assert.Equal(t, StateRevoked, source.Status().State)

	// Simulate an approved poll whose context was cancelled by Revoke.
	cancelled, cancel := context.WithCancel(t.Context())
	cancel()
	source.settle(cancelled, flow{generation: 0}, &oauth.TokenResponse{RefreshToken: lateToken}, nil)
	assert.Equal(t, StateRevoked, source.Status().State, "revoked stays terminal")

	require.NoError(t, source.Revoke(t.Context()))
	assert.Equal(t, lateToken, revokedToken.Load(), "subsequent Revoke sends the late refresh token to the zone")
}

// TestRevokeWaitsForPollToSettle verifies that Revoke waits for an active poll
// to finish settling before reading unrevokedToken, so a token parked by settle
// is revoked by that same Revoke call.
func TestRevokeWaitsForPollToSettle(t *testing.T) {
	t.Parallel()
	const clientID, clientSecret = "egress-proxy", "client-secret-value"
	//nolint:gosec // G101: test fixture, not a credential
	const lateToken = "racing-poll-refresh-token"

	var revokedToken atomic.Value
	zone := fakeas.New(fakeas.Options{
		ClientSecrets: map[string]string{clientID: clientSecret},
	})
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == fakeas.RevokePath && r.ParseForm() == nil {
			revokedToken.Store(r.PostForm.Get("token"))
		}
		zone.ServeHTTP(w, r)
	}))
	t.Cleanup(server.Close)
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())

	source, err := New(Options{
		ZoneURL: server.URL, ClientID: clientID, ClientSecret: clientSecret, Roots: roots,
	})
	require.NoError(t, err)

	pollDone := make(chan struct{})
	pollCancelled := make(chan struct{})
	source.mu.Lock()
	source.state = StatePending
	source.stopPoll = func() { close(pollCancelled) }
	source.pollDone = pollDone
	source.mu.Unlock()

	revokeDone := make(chan error, 1)
	go func() { revokeDone <- source.Revoke(t.Context()) }()

	select {
	case <-pollCancelled:
	case <-time.After(5 * time.Second):
		require.FailNow(t, "Revoke did not cancel the active poll")
	}

	cancelled, cancel := context.WithCancel(t.Context())
	cancel()
	source.settle(cancelled, flow{generation: 0}, &oauth.TokenResponse{RefreshToken: lateToken}, nil)
	close(pollDone)

	select {
	case revErr := <-revokeDone:
		require.NoError(t, revErr)
	case <-time.After(5 * time.Second):
		require.FailNow(t, "Revoke did not finish after pollDone closed")
	}
	assert.Equal(t, lateToken, revokedToken.Load(), "first Revoke revokes the token parked by settle")
}

// TestConcurrentFailedStartSendsOneRequestAndRespectsContext verifies that
// concurrent callers share a failing device authorization request without
// sending duplicates, and that a waiter stops when its context is cancelled.
func TestConcurrentFailedStartSendsOneRequestAndRespectsContext(t *testing.T) {
	t.Parallel()
	const (
		callers      = 8
		clientID     = "egress-proxy"
		clientSecret = "client-secret-value"
		resource     = "https://api.example.com"
	)

	deviceArrived := make(chan struct{})
	releaseDevice := make(chan struct{})
	var deviceCalls atomic.Int32
	zone := fakeas.New(fakeas.Options{
		ClientSecrets: map[string]string{clientID: clientSecret},
	})
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == fakeas.DevicePath {
			if deviceCalls.Add(1) == 1 {
				close(deviceArrived)
				<-releaseDevice
			}
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		zone.ServeHTTP(w, r)
	}))
	t.Cleanup(server.Close)
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())

	source, err := New(Options{
		ZoneURL: server.URL, ClientID: clientID, ClientSecret: clientSecret, Roots: roots,
	})
	require.NoError(t, err)
	waiting := make(chan struct{}, callers)
	source.onStartWait = func() { waiting <- struct{}{} }

	errs := make([]error, callers)
	var group sync.WaitGroup
	group.Go(func() { _, errs[0] = source.Credential(t.Context(), resource) })
	select {
	case <-deviceArrived:
	case <-time.After(5 * time.Second):
		require.FailNow(t, "first device authorization did not reach the zone")
	}

	for i := 1; i < callers; i++ {
		group.Go(func() { _, errs[i] = source.Credential(t.Context(), resource) })
	}
	for range callers - 1 {
		select {
		case <-waiting:
		case <-time.After(5 * time.Second):
			require.FailNow(t, "waiter did not join the in-flight start")
		}
	}

	waiterCtx, cancelWaiter := context.WithCancel(t.Context())
	waiterDone := make(chan error, 1)
	go func() {
		_, wErr := source.Credential(waiterCtx, resource)
		waiterDone <- wErr
	}()
	select {
	case <-waiting:
	case <-time.After(5 * time.Second):
		require.FailNow(t, "cancellable waiter did not join the in-flight start")
	}
	cancelWaiter()
	select {
	case wErr := <-waiterDone:
		require.ErrorIs(t, wErr, context.Canceled)
	case <-time.After(5 * time.Second):
		require.FailNow(t, "start waiter ignored context cancellation")
	}

	close(releaseDevice)
	group.Wait()
	for i, callErr := range errs {
		require.ErrorIs(t, callErr, credential.ErrExchangeFailed, "caller %d", i)
	}
	assert.Equal(t, int32(1), deviceCalls.Load(), "only one device authorization request reached the zone")
}

// TestAcquireStopsWhenContextEndsWhileBlocked verifies that a caller blocked
// inside acquire's select returns context.Canceled when its context ends.
func TestAcquireStopsWhenContextEndsWhileBlocked(t *testing.T) {
	t.Parallel()
	const clientID, clientSecret = "egress-proxy", "client-secret-value"
	source, err := New(Options{
		ZoneURL: "https://zone.example", ClientID: clientID, ClientSecret: clientSecret,
	})
	require.NoError(t, err)

	// Hold the semaphore so the waiter must enter the blocking select.
	source.refreshing <- struct{}{}
	defer func() { <-source.refreshing }()

	blocked := make(chan struct{})
	source.onAcquireWait = func() { close(blocked) }

	waiterCtx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- source.acquire(waiterCtx) }()

	select {
	case <-blocked:
	case <-time.After(5 * time.Second):
		require.FailNow(t, "waiter did not reach acquire's blocking select")
	}
	cancel()
	select {
	case acquireErr := <-done:
		require.ErrorIs(t, acquireErr, context.Canceled)
	case <-time.After(5 * time.Second):
		require.FailNow(t, "acquire ignored context cancellation while blocked")
	}
}

// TestRevokeClearsCache checks that Revoke drops every cached access token
// whether or not the zone call happens, and when the zone refuses it.
func TestRevokeClearsCache(t *testing.T) {
	t.Parallel()
	const clientID, clientSecret = "egress-proxy", "client-secret-value"
	tests := []struct {
		name         string
		refreshToken string
		wantErr      string
	}{
		{name: "no refresh token, so no zone call"},
		{
			name:         "the zone fails the revocation",
			refreshToken: "refresh-token-to-revoke",
			wantErr:      "revoke the grant at the zone: zone returned HTTP 500",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var revocations atomic.Int32
			fake := fakeas.New(fakeas.Options{ClientSecrets: map[string]string{clientID: clientSecret}})
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == fakeas.RevokePath {
					revocations.Add(1)
					w.WriteHeader(http.StatusInternalServerError)
					return
				}
				fake.ServeHTTP(w, r)
			}))
			t.Cleanup(server.Close)
			roots := x509.NewCertPool()
			roots.AddCert(server.Certificate())
			source, err := New(Options{
				ZoneURL: server.URL, ClientID: clientID, ClientSecret: clientSecret, Roots: roots,
			})
			require.NoError(t, err)

			source.mu.Lock()
			source.state = StateAuthorized
			source.refreshToken = tc.refreshToken
			source.cache["https://api.example.com"] = token{
				issued:  credential.Issued{Value: "cached-access-token"},
				expires: time.Now().Add(time.Hour),
			}
			source.mu.Unlock()

			err = source.Revoke(t.Context())
			if tc.wantErr == "" {
				require.NoError(t, err)
				assert.Zero(t, revocations.Load(), "zone revocations")
			} else {
				require.ErrorIs(t, err, errRevokeFailed)
				assert.Equal(t, tc.wantErr, err.Error())
				assert.Equal(t, int32(1), revocations.Load(), "zone revocations")
			}
			source.mu.Lock()
			remaining := len(source.cache)
			source.mu.Unlock()
			assert.Zero(t, remaining, "Revoke clears every cached access token")
			assert.Equal(t, StateRevoked, source.Status().State)
		})
	}
}

// TestZoneErrorText builds each zone failure the way the SDK wraps it, with a
// URL in every message, and checks the fixed phrase. Rows that wrap one
// failure in another check the order of precedence.
func TestZoneErrorText(t *testing.T) {
	t.Parallel()
	const leak = "https://zone.example/secret-path"
	inTransit := fmt.Errorf("fetching %s: %w", leak, io.ErrUnexpectedEOF)
	discovery := func(err error) error {
		return &oauth.TokenEndpointDiscoveryError{Message: "discovering token endpoint for " + leak, Err: err}
	}
	tests := []struct {
		name string
		err  error
		want string
	}{
		{
			name: "a guard inside an OAuthError",
			err: &oauth.OAuthError{
				ErrorCode: "invalid_response", Message: leak, Err: fmt.Errorf("reading: %w", zone.ErrTooLarge),
			},
			want: zone.ErrTooLarge.Error(),
		},
		{
			name: "a guard inside a discovery error",
			err:  discovery(fmt.Errorf("%w to %s", zone.ErrRedirect, leak)),
			want: zone.ErrRedirect.Error(),
		},
		{
			name: "an OAuthError with a known code",
			err:  &oauth.OAuthError{ErrorCode: "invalid_grant", Message: leak, Status: 400},
			want: "oauth error invalid_grant (HTTP 400)",
		},
		{
			name: "an OAuthError with an unknown code",
			err:  &oauth.OAuthError{ErrorCode: leak, Message: leak},
			want: "oauth error unknown",
		},
		{
			name: "an HTTPError inside a discovery error",
			err:  discovery(&oauth.HTTPError{Message: leak, Status: 404}),
			want: "zone returned HTTP 404",
		},
		{
			name: "a timeout inside a discovery error",
			err:  discovery(fmt.Errorf("%s: %w", leak, context.DeadlineExceeded)),
			want: "zone request timed out",
		},
		{
			name: "a cancellation",
			err:  fmt.Errorf("%s: %w", leak, context.Canceled),
			want: "zone request cancelled",
		},
		{
			name: "an issuer mismatch inside a discovery error",
			err:  discovery(&oauth.IssuerMismatchError{Message: leak}),
			want: "the zone metadata names another issuer",
		},
		{
			name: "metadata that does not decode",
			err:  &oauth.DeviceAuthorizationDiscoveryError{Message: leak, Err: &oauth.InvalidMetadataError{Message: leak}},
			want: "the zone metadata does not decode",
		},
		{
			name: "a configuration error",
			err:  &oauth.ConfigurationError{Message: "token_endpoint " + leak + " is not an http or https URL"},
			want: "the zone metadata does not name a usable endpoint",
		},
		{
			name: "a workload token failure",
			err:  &oauth.WorkloadIdentityRuntimeError{Message: "reading " + leak},
			want: "the workload token is not usable",
		},
		{
			name: "a device discovery failure in transit",
			err:  &oauth.DeviceAuthorizationDiscoveryError{Message: leak, Err: inTransit},
			want: "zone discovery failed",
		},
		{
			name: "a token endpoint discovery failure in transit",
			err:  discovery(inTransit),
			want: "zone discovery failed",
		},
		{
			name: "any other failure",
			err:  inTransit,
			want: "zone request failed",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := zoneErrorText(tc.err)
			assert.Equal(t, tc.want, got)
			assert.NotContains(t, got, "zone.example", "the URL in the SDK message")
		})
	}
}
