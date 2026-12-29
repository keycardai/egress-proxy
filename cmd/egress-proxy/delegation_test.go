package main

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sync/errgroup"

	"github.com/keycardai/egress-proxy/internal/admin"
	"github.com/keycardai/egress-proxy/internal/config"
	"github.com/keycardai/egress-proxy/internal/credential"
	"github.com/keycardai/egress-proxy/internal/delegation"
	"github.com/keycardai/egress-proxy/test/fakeas"
)

// errZoneDown stands in for a zone that does not answer a revocation.
var errZoneDown = errors.New("the zone did not answer")

// stubDelegation is a delegation with fixed answers.
type stubDelegation struct {
	state        delegation.State
	authorizeErr error
	revokeErr    error
}

func (s stubDelegation) Status() delegation.Status       { return delegation.Status{State: s.state} }
func (s stubDelegation) Authorize(context.Context) error { return s.authorizeErr }
func (s stubDelegation) Revoke(context.Context) error    { return s.revokeErr }

// serveDelegation runs an admin socket and stops it when the test ends. A
// nil source is a process outside device mode.
func serveDelegation(t *testing.T, source admin.Delegation) string {
	t.Helper()
	path := socketPath(t)
	server, err := admin.New(t.Context(), admin.Options{Path: path, Delegation: source})
	require.NoError(t, err, "admin.New")
	ctx, cancel := context.WithCancel(t.Context())
	var group errgroup.Group
	group.Go(func() error { return server.Run(ctx) })
	t.Cleanup(func() {
		cancel()
		require.NoError(t, group.Wait(), "the admin server stopped with an error")
	})
	return path
}

// TestDelegationSubcommand drives the command line against an admin socket.
// A wrapper script decides from the exit status, so every status outside
// 2xx is an error and a 202 is not.
func TestDelegationSubcommand(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		action  string
		source  admin.Delegation
		wantOut string
		wantErr string
	}{
		{
			name: "status prints the JSON", action: "status",
			source:  stubDelegation{state: delegation.StateAuthorized},
			wantOut: "{\n  \"state\": \"authorized\"\n}\n",
		},
		{
			name: "authorize accepts a 202", action: "authorize",
			source:  stubDelegation{state: delegation.StatePending},
			wantOut: "{\n  \"state\": \"pending\"\n}\n",
		},
		{
			name: "authorize in a state that cannot start one", action: "authorize",
			source:  stubDelegation{state: delegation.StateAuthorized, authorizeErr: delegation.ErrConflict},
			wantOut: "the delegation state does not allow a new device authorization\n",
			wantErr: "delegation: authorize on %s answered 409",
		},
		{
			name: "revoke", action: "revoke",
			source:  stubDelegation{state: delegation.StateRevoked},
			wantOut: "{\n  \"state\": \"revoked\"\n}\n",
		},
		{
			name: "revoke when the zone fails", action: "revoke",
			source:  stubDelegation{state: delegation.StateRevoked, revokeErr: errZoneDown},
			wantOut: "the zone did not answer\n",
			wantErr: "delegation: revoke on %s answered 502",
		},
		{
			name: "status outside device mode", action: "status",
			wantOut: "404 page not found\n",
			wantErr: "delegation: status on %s answered 404",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			socket := serveDelegation(t, tc.source)
			var out strings.Builder
			cmd := command(&out, &strings.Builder{}, nil)
			err := cmd.Run(t.Context(), []string{"egress-proxy", "--admin", socket, "delegation", tc.action})
			if tc.wantErr == "" {
				require.NoError(t, err, "delegation %s", tc.action)
			} else {
				require.ErrorIs(t, err, errDelegation, "delegation %s", tc.action)
				require.EqualError(t, err, strings.Replace(tc.wantErr, "%s", socket, 1))
			}
			assert.Equal(t, tc.wantOut, out.String(), "delegation %s prints the answer", tc.action)
		})
	}
}

// TestDelegationSubcommandWithNoSocket covers a proxy that is not running.
func TestDelegationSubcommandWithNoSocket(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "absent.sock")
	var out strings.Builder
	err := runDelegation(t.Context(), delegationActions()[0], path, &out)
	require.ErrorIs(t, err, errDelegation, "status against a socket that is not there")
	require.ErrorContains(t, err, path, "the failure names the socket")
	assert.Empty(t, out.String(), "nothing is printed when there is no answer")
}

// slowZone is a delegation whose Revoke takes delay, as a zone that is slow
// to answer makes it. It fails if its context ends first.
type slowZone struct{ delay time.Duration }

func (slowZone) Status() delegation.Status       { return delegation.Status{State: delegation.StateRevoked} }
func (slowZone) Authorize(context.Context) error { return nil }

func (s slowZone) Revoke(ctx context.Context) error {
	select {
	case <-ctx.Done():
		return fmt.Errorf("the caller left: %w", ctx.Err())
	case <-time.After(s.delay):
		return nil
	}
}

// TestRevokeWaitsForAZoneSlowerThanAProbe covers a zone that answers after
// the probe timeout and within its own. The subcommand must read that
// answer: a caller that gives up first learns nothing about the grant at
// the zone.
func TestRevokeWaitsForAZoneSlowerThanAProbe(t *testing.T) {
	t.Parallel()
	require.Greater(t, delegationTimeout, config.DefaultExchangeTimeout,
		"an action waits longer than the zone call it starts")
	socket := serveDelegation(t, slowZone{delay: probeTimeout + 500*time.Millisecond})
	var out strings.Builder
	cmd := command(&out, &strings.Builder{}, nil)
	err := cmd.Run(t.Context(), []string{"egress-proxy", "--admin", socket, "delegation", "revoke"})
	require.NoError(t, err, "revoke against a zone slower than a probe")
	assert.JSONEq(t, `{"state": "revoked"}`, out.String(), "revoke prints the status")
}

// TestStopRevokesTheGrant authorizes a source against a fake zone, stops it,
// and runs the revoke at stop against a zone that accepts, fails or does not
// answer. The process must log which one happened. A zone that does not answer
// must not hold the stop past limits.exchange_timeout.
func TestStopRevokesTheGrant(t *testing.T) {
	t.Parallel()
	const clientID, clientSecret = "egress-proxy", "client-secret-value"
	const exchangeTimeout = 500 * time.Millisecond
	const notRevoked = `"level":"WARN","msg":"delegation not revoked at stop","error":"revoke the grant at the zone: `
	tests := []struct {
		name    string
		revoke  func(w http.ResponseWriter, r *http.Request, zone http.Handler, release <-chan struct{})
		wantLog string
	}{
		{
			name: "the zone revokes the grant",
			revoke: func(w http.ResponseWriter, r *http.Request, zone http.Handler, _ <-chan struct{}) {
				zone.ServeHTTP(w, r)
			},
			wantLog: `"level":"INFO","msg":"delegation revoked at stop"`,
		},
		{
			name: "the zone fails the revocation",
			revoke: func(w http.ResponseWriter, _ *http.Request, _ http.Handler, _ <-chan struct{}) {
				w.WriteHeader(http.StatusInternalServerError)
			},
			wantLog: notRevoked + `zone returned HTTP 500"`,
		},
		{
			name: "the zone does not answer",
			revoke: func(_ http.ResponseWriter, _ *http.Request, _ http.Handler, release <-chan struct{}) {
				<-release
			},
			wantLog: notRevoked + `zone request timed out"`,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			zone := fakeas.New(
				fakeas.Options{ClientSecrets: map[string]string{clientID: clientSecret}, Interval: time.Second},
			)
			release := make(chan struct{})
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == fakeas.RevokePath {
					tc.revoke(w, r, zone, release)
					return
				}
				zone.ServeHTTP(w, r)
			}))
			t.Cleanup(server.Close)
			t.Cleanup(func() { close(release) })
			roots := x509.NewCertPool()
			roots.AddCert(server.Certificate())
			changes := make(chan delegation.State, 8)
			source, err := delegation.New(delegation.Options{
				ZoneURL: server.URL, ClientID: clientID, ClientSecret: clientSecret, Roots: roots,
				OnChange: func(state delegation.State) { changes <- state },
			})
			require.NoError(t, err)
			runCtx, stopRun := context.WithCancel(t.Context())
			ran := make(chan error, 1)
			go func() { ran <- source.Run(runCtx) }()

			_, err = source.Credential(t.Context(), "https://api.example.com")
			require.ErrorIs(t, err, credential.ErrDelegationPending)
			require.NoError(t, zone.Approve(source.Status().UserCode), "approve")
			for state := delegation.StatePending; state != delegation.StateAuthorized; {
				select {
				case state = <-changes:
				case <-time.After(10 * time.Second):
					require.FailNow(t, "the source was not authorized", "last state %s", state)
				}
			}
			stopRun()
			require.NoError(t, <-ran)

			var logs strings.Builder
			proc := &process{
				cfg:        &config.Config{Limits: config.Limits{ExchangeTimeout: config.Duration(exchangeTimeout)}},
				logger:     slog.New(slog.NewJSONHandler(&logs, nil)),
				delegation: source,
			}
			started := time.Now()
			proc.revokeOnStop(t.Context())
			assert.Less(t, time.Since(started), exchangeTimeout+time.Second, "the revoke at stop is capped")
			assert.Contains(t, logs.String(), tc.wantLog)
			assert.Equal(t, delegation.StateRevoked, source.Status().State)
		})
	}
}
