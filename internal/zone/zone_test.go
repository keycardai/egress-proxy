package zone_test

import (
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/keycardai/go-sdk/oauth"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keycardai/egress-proxy/internal/zone"
)

const (
	clientID     = "app-cred-1"
	clientSecret = "s3cr3t-from-the-zone"
)

func writeToken(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "token")
	require.NoError(t, os.WriteFile(path, []byte(content), 0o600), "write the token file")
	return path
}

// TestClientRefusesUnsafeResponses checks the transport guards that every zone
// request shares: redirects, responses over 1 MiB, and cleartext endpoints.
func TestClientRefusesUnsafeResponses(t *testing.T) {
	t.Parallel()
	const oneMiB = 1 << 20

	tests := []struct {
		name      string
		cleartext bool
		handler   func(reached *atomic.Bool) http.HandlerFunc
		path      string
		wantErr   string
		wantBody  int
		wantReach bool
	}{
		{
			name: "the endpoint redirects",
			path: "/start",
			handler: func(reached *atomic.Bool) http.HandlerFunc {
				return func(w http.ResponseWriter, r *http.Request) {
					if r.URL.Path == "/somewhere-else" {
						reached.Store(true)
						w.WriteHeader(http.StatusOK)
						return
					}
					http.Redirect(w, r, "/somewhere-else", http.StatusTemporaryRedirect)
				}
			},
			wantErr: "redirected the request",
		},
		{
			name: "the response is at the 1 MiB limit",
			handler: func(reached *atomic.Bool) http.HandlerFunc {
				return func(w http.ResponseWriter, _ *http.Request) {
					reached.Store(true)
					_, _ = io.WriteString(w, strings.Repeat("a", oneMiB))
				}
			},
			wantBody:  oneMiB,
			wantReach: true,
		},
		{
			name: "the response is larger than the limit",
			handler: func(reached *atomic.Bool) http.HandlerFunc {
				return func(w http.ResponseWriter, _ *http.Request) {
					reached.Store(true)
					_, _ = io.WriteString(w, strings.Repeat("a", oneMiB+1))
				}
			},
			wantErr:   "1 MiB",
			wantReach: true,
		},
		{
			name:      "a cleartext endpoint is never dialed",
			cleartext: true,
			path:      "/oauth2/token",
			handler: func(reached *atomic.Bool) http.HandlerFunc {
				return func(w http.ResponseWriter, _ *http.Request) {
					reached.Store(true)
					w.WriteHeader(http.StatusOK)
				}
			},
			wantErr: "must be https",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var reached atomic.Bool
			var server *httptest.Server
			opts := zone.Options{
				ZoneURL: "https://zone.example", ClientID: clientID, ClientSecret: clientSecret,
			}
			if tc.cleartext {
				server = httptest.NewServer(tc.handler(&reached))
			} else {
				server = httptest.NewTLSServer(tc.handler(&reached))
				roots := x509.NewCertPool()
				roots.AddCert(server.Certificate())
				opts.ZoneURL = server.URL
				opts.Roots = roots
			}
			t.Cleanup(server.Close)

			client, err := zone.New(opts)
			require.NoError(t, err, "New")

			req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, server.URL+tc.path, nil)
			require.NoError(t, err)
			resp, err := client.HTTP.Do(req)
			var body []byte
			if err == nil {
				body, err = io.ReadAll(resp.Body)
				_ = resp.Body.Close()
			}
			if tc.wantErr != "" {
				require.ErrorContains(t, err, tc.wantErr)
			} else {
				require.NoError(t, err)
				assert.Len(t, body, tc.wantBody)
			}
			assert.Equal(t, tc.wantReach, reached.Load(), "handler reached")
		})
	}
}

// TestADeniedZoneAddressIsNotDialed checks the deny list on the zone leg. A
// TestTransportFailuresAreMarked checks which failures wrap ErrTransport. A
// caller retries a failure that wraps it. An answer from the zone must not wrap
// it.
func TestTransportFailuresAreMarked(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name          string
		handler       http.HandlerFunc
		wantTransport bool
		wantErr       error
	}{
		{
			name:    "a whole answer",
			handler: func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "{}") },
		},
		{
			name:          "the connection closes before an answer",
			handler:       hijack(""),
			wantTransport: true,
		},
		{
			name: "the answer ends before its chunked trailer",
			handler: hijack("HTTP/1.1 400 Bad Request\r\nContent-Type: application/json\r\n" +
				"Transfer-Encoding: chunked\r\n\r\n21\r\n{\"error\":\"authorization_pending\"}\r\n0\r\n"),
			wantTransport: true,
		},
		{
			name: "the answer is larger than the limit",
			handler: func(w http.ResponseWriter, _ *http.Request) {
				_, _ = io.WriteString(w, strings.Repeat("a", 1<<20+1))
			},
			wantErr: zone.ErrTooLarge,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			server := httptest.NewTLSServer(tc.handler)
			t.Cleanup(server.Close)
			roots := x509.NewCertPool()
			roots.AddCert(server.Certificate())
			client, err := zone.New(zone.Options{
				ZoneURL: server.URL, ClientID: clientID, ClientSecret: clientSecret, Roots: roots,
			})
			require.NoError(t, err, "New")

			req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, server.URL, nil)
			require.NoError(t, err)
			resp, err := client.HTTP.Do(req)
			if err == nil {
				_, err = io.ReadAll(resp.Body)
				_ = resp.Body.Close()
			}
			assert.Equal(t, tc.wantTransport, errors.Is(err, zone.ErrTransport), "marked as a transport failure: %v", err)
			switch {
			case tc.wantErr != nil:
				require.ErrorIs(t, err, tc.wantErr)
			case !tc.wantTransport:
				require.NoError(t, err)
			}
		})
	}
}

// hijack answers with raw bytes and closes the connection.
func hijack(raw string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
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
}

// denied address reaches no socket, so the client secret is never offered.
func TestADeniedZoneAddressIsNotDialed(t *testing.T) {
	t.Parallel()
	var reached atomic.Bool
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		reached.Store(true)
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(server.Close)
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())

	client, err := zone.New(zone.Options{
		ZoneURL: server.URL, ClientID: clientID, ClientSecret: clientSecret, Roots: roots,
		DenyAddr: func(addr netip.Addr) bool { return addr.IsLoopback() },
	})
	require.NoError(t, err, "New")

	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, server.URL, nil)
	require.NoError(t, err)
	resp, err := client.HTTP.Do(req)
	if resp != nil {
		_ = resp.Body.Close()
	}
	require.ErrorContains(t, err, "deny list")
	assert.False(t, reached.Load(), "a denied address is NEVER dialed")
}

// TestTheZoneIssuerMustMatchTheConfiguredZone checks RFC 8414 section 3.3. A
// server with another issuer is not the configured zone, so discovery fails
// before the client posts credentials.
func TestTheZoneIssuerMustMatchTheConfiguredZone(t *testing.T) {
	t.Parallel()
	const metadata = `{"issuer":"https://other.example","token_endpoint":"https://other.example/token"}`
	impostor := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprint(w, metadata)
	}))
	t.Cleanup(impostor.Close)
	roots := x509.NewCertPool()
	roots.AddCert(impostor.Certificate())

	client, err := zone.New(zone.Options{
		ZoneURL: impostor.URL, ClientID: clientID, ClientSecret: clientSecret, Roots: roots,
	})
	require.NoError(t, err, "New")

	_, err = oauth.FetchAuthorizationServerMetadata(
		t.Context(), impostor.URL, oauth.WithDiscoveryHTTPClient(client.HTTP),
	)
	require.ErrorContains(t, err, "does not match")
}

// TestNewRefusals rejects invalid zone client configuration at start-up.
func TestNewRefusals(t *testing.T) {
	t.Parallel()
	present := writeToken(t, "projected-token")
	empty := writeToken(t, "")
	blank := writeToken(t, " \n\t\n")

	tests := []struct {
		name    string
		opts    zone.Options
		zoneURL string
		wantErr string
	}{
		{
			name:    "neither mechanism",
			wantErr: "names no workload token file and no client secret",
		},
		{
			name:    "both mechanisms",
			opts:    zone.Options{WorkloadTokenFile: present, ClientSecret: clientSecret},
			wantErr: "names a workload token file and a client secret",
		},
		{
			name:    "a workload token file that is not there",
			opts:    zone.Options{WorkloadTokenFile: filepath.Join(t.TempDir(), "absent")},
			wantErr: "no such file",
		},
		{
			name:    "a workload token file that is not a regular file",
			opts:    zone.Options{WorkloadTokenFile: t.TempDir()},
			wantErr: "it is not a regular file",
		},
		{
			name:    "a workload token file that is empty",
			opts:    zone.Options{WorkloadTokenFile: empty},
			wantErr: "token file is empty",
		},
		{
			name:    "a workload token file that holds only whitespace",
			opts:    zone.Options{WorkloadTokenFile: blank},
			wantErr: "token file is empty",
		},
		{
			name:    "a cleartext zone",
			opts:    zone.Options{ClientSecret: clientSecret},
			zoneURL: "http://zone.example",
			wantErr: "the zone must be https",
		},
		{
			name:    "a zone with no scheme",
			opts:    zone.Options{ClientSecret: clientSecret},
			zoneURL: "zone.example",
			wantErr: "the zone must be https",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			opts := tc.opts
			opts.ZoneURL, opts.ClientID = "https://zone.example", clientID
			if tc.zoneURL != "" {
				opts.ZoneURL = tc.zoneURL
			}
			client, err := zone.New(opts)
			require.Error(t, err, "New must refuse this configuration")
			require.ErrorContains(t, err, tc.wantErr)
			assert.Nil(t, client)
		})
	}
}

// TestTheWorkloadTokenIsReadOnEveryRequest checks that rotating the projected
// token file takes effect on the next request without restarting the process.
func TestTheWorkloadTokenIsReadOnEveryRequest(t *testing.T) {
	t.Parallel()
	const firstToken = "projected-token-v1"
	const secondToken = "projected-token-v2"
	path := writeToken(t, firstToken)

	client, err := zone.New(zone.Options{
		ZoneURL: "https://zone.example", ClientID: clientID, WorkloadTokenFile: path,
	})
	require.NoError(t, err, "New")

	first, err := client.Application.PrepareTokenExchangeRequest(
		t.Context(), "subject", "https://api.example.com", nil,
	)
	require.NoError(t, err, "first request")
	assert.Equal(t, firstToken, first.ClientAssertion)

	require.NoError(t, os.WriteFile(path, []byte(secondToken), 0o600), "rotate the token file")

	second, err := client.Application.PrepareTokenExchangeRequest(
		t.Context(), "subject", "https://api.example.com", nil,
	)
	require.NoError(t, err, "second request")
	assert.Equal(t, secondToken, second.ClientAssertion)
}
