package proxy_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"testing"

	"github.com/keycardai/go-sdk/oauth"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keycardai/egress-proxy/internal/credential"
	"github.com/keycardai/egress-proxy/internal/policy"
)

// The resources the method source holds, and the values its tokens write.
//
//nolint:gosec // G101: test fixtures, not credentials
const (
	apiKeyResource   = "https://apikey.example/"
	passwordResource = "https://password.example/"
	dpopResource     = "https://dpop.example/"
	bannedResource   = "https://banned.example/"
	zoneAPIKey       = "zone-api-key"
	zonePassword     = "zone-password"
	zoneUsername     = "zone-user"
)

// methodSource returns a token with a method for each resource, the way the
// exchange does for Keycard-API-Key and Keycard-Password.
type methodSource map[string]*oauth.TokenResponse

func (s methodSource) Credential(_ context.Context, resource string) (credential.Issued, error) {
	token, ok := s[resource]
	if !ok {
		return credential.Issued{}, credential.ErrUnavailable
	}
	return credential.Issued{Value: token.AccessToken, Token: token}, nil
}

func (methodSource) Describe() string { return "a source of tokens with a method" }

func zoneTokens() methodSource {
	return methodSource{
		apiKeyResource: {
			AccessToken: zoneAPIKey, TokenType: oauth.TokenTypeKeycardAPIKey,
			Method: json.RawMessage(`{"in":"header","name":"X-Api-Key"}`),
		},
		passwordResource: {
			AccessToken: zonePassword, TokenType: oauth.TokenTypeKeycardPassword, Username: zoneUsername,
			Method: json.RawMessage(`{"username":{"in":"query","name":"user"},"password":{"in":"query","name":"pass"}}`),
		},
		dpopResource: {AccessToken: zoneAPIKey, TokenType: "DPoP"},
		bannedResource: {
			AccessToken: zoneAPIKey, TokenType: oauth.TokenTypeKeycardAPIKey,
			Method: json.RawMessage(`{"in":"header","name":"Proxy-Authorization"}`),
		},
	}
}

// methodEndpoints name a placement the method must override: a header
// placement for the API key and a query placement for the password.
func methodEndpoints(port int) []policy.Endpoint {
	return []policy.Endpoint{
		{
			Host: upstreamHost, Port: port, PathPrefix: "/anything/apikey/",
			Resource: apiKeyResource, Credential: &headerPlacement,
		},
		{
			Host: upstreamHost, Port: port, PathPrefix: "/anything/password/",
			Resource: passwordResource, Credential: &queryPlacement,
		},
		{
			Host: upstreamHost, Port: port, PathPrefix: "/anything/dpop/",
			Resource: dpopResource, Credential: &headerPlacement,
		},
		{
			Host: upstreamHost, Port: port, PathPrefix: "/anything/banned/",
			Resource: bannedResource, Credential: &headerPlacement,
		},
	}
}

// TestAZoneMethodWinsOverTheEndpointPlacement checks what reaches the upstream
// for a token with a method. The credential goes where the method says. The
// proxy removes what the workload sent at the endpoint placement and in
// Authorization.
func TestAZoneMethodWinsOverTheEndpointPlacement(t *testing.T) {
	t.Parallel()
	h := start(t, harnessOptions{upstream: httpbinUpstream(), endpoints: methodEndpoints, credentials: zoneTokens()})
	tests := []struct {
		name     string
		path     string
		wantArgs url.Values
		// wantHeaders are the values the upstream received under each name.
		wantHeaders map[string][]string
	}{
		{
			name: "an API key in the header the method names", path: "/anything/apikey/things?q=here",
			wantArgs:    url.Values{"q": {"here"}, "key": {"placeholder"}},
			wantHeaders: map[string][]string{"X-Api-Key": {zoneAPIKey}, "Authorization": nil},
		},
		{
			name:        "a username and password in the query parameters the method names",
			path:        "/anything/password/things?q=here&pass=placeholder",
			wantArgs:    url.Values{"q": {"here"}, "user": {zoneUsername}, "pass": {zonePassword}},
			wantHeaders: map[string][]string{"X-Api-Key": {"placeholder"}, "Authorization": nil},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			target := h.upstreamURL(tc.path) + "&key=placeholder"
			answer := fetch(t, h, target, http.Header{
				"Authorization": {"Bearer placeholder"}, "X-Api-Key": {"placeholder"},
			})
			require.Equal(t, http.StatusOK, answer.status, "response status, body %s", answer.body)
			var got arrived
			require.NoError(t, json.Unmarshal([]byte(answer.body), &got), "decode %s", answer.body)
			assert.Equal(t, tc.wantArgs, got.Args, "the query the upstream received")
			for name, want := range tc.wantHeaders {
				assert.Equal(t, want, got.Headers.Values(name), "the %s header the upstream received", name)
			}
		})
	}
}

// TestATokenTheProxyCannotWriteIsRefused checks that the proxy denies a
// token_type it does not know, and a method naming a header it refuses, with
// credential_unavailable and does not dial the upstream.
func TestATokenTheProxyCannotWriteIsRefused(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name     string
		path     string
		endpoint string
		wantErr  string
	}{
		{
			name: "an unknown token_type", path: "/anything/dpop/thing", endpoint: "/anything/dpop/",
			wantErr: `unsupported_token_type for token_type "DPoP"`,
		},
		{
			name: "a method naming Proxy-Authorization", path: "/anything/banned/thing", endpoint: "/anything/banned/",
			wantErr: `header name "Proxy-Authorization" in method.name is not allowed`,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			h := start(t, harnessOptions{upstream: httpbinUpstream(), endpoints: methodEndpoints, credentials: zoneTokens()})
			answer := fetch(t, h, h.upstreamURL(tc.path), http.Header{"Authorization": {"Bearer placeholder"}})
			assert.Equal(t, http.StatusForbidden, answer.status, "response status")
			assert.Equal(t, policy.ReasonCredentialUnavailable, answer.reason(), "response reason")
			record := h.sink.find(t, tc.name, byRequest(answer.id()))
			assert.Equal(t, policy.VerdictDeny, record.Decision.Verdict, "record verdict")
			assert.Equal(t, policy.ReasonCredentialUnavailable, record.Decision.Reason, "record reason")
			assert.Equal(t, h.upstreamAuthority()+tc.endpoint, record.Decision.Endpoint, "record endpoint")
			assert.Contains(t, record.Decision.Error, tc.wantErr, "record error")
			assert.NotContains(t, record.Decision.Error, zoneAPIKey, "record error holds the credential")
			assert.Zero(t, h.upstream.connections.Load(), "a request without its credential reached the upstream")
		})
	}
}
