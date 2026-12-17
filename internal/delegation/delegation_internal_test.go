package delegation

import (
	"context"
	"crypto/x509"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/keycardai/go-sdk/oauth"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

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
