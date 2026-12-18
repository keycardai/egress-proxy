package exchange_test

import (
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/keycardai/go-sdk/oauth"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keycardai/egress-proxy/internal/credential"
	"github.com/keycardai/egress-proxy/internal/exchange"
	"github.com/keycardai/egress-proxy/test/fakeas"
)

// The fixture uses a ServiceAccount named after the user because the zone
// policy requires that match.
const (
	user         = "igmua2g0fwapl21qll7tczdw7t"
	clientID     = "app-cred-1"
	clientSecret = "s3cr3t-from-the-zone"
	namespace    = "agents"
	resource     = "https://api.github.com/"
	granted      = "gho_the_upstream_credential"
)

// serviceAccount is the subject of a projected token for the ServiceAccount
// that matches the user.
const serviceAccount = "system:serviceaccount:" + namespace + ":" + user

// The issuer and audience of a projected token in a cluster. The fixture
// verifies both, so the tokens these tests mint hold them.
const (
	zoneIssuer   = "https://kubernetes.default.svc.cluster.local"
	zoneAudience = "keycard"
)

// The fixture's signing key and the token it minted for each subject. One key
// for the whole test binary, and one token per subject, so the value a test
// writes to a file is the value it compares the exchange against.
//
//nolint:gochecknoglobals // one signing key and one token per subject for the test binary
var (
	fixtureKey = sync.OnceValues(func() (*fakeas.Signer, error) {
		return fakeas.NewSigner(zoneIssuer, zoneAudience)
	})
	fixtureMu     sync.Mutex
	fixtureTokens = map[string]string{}
)

// signer is the key the fixture verifies a client assertion against.
func signer(t *testing.T) *fakeas.Signer {
	t.Helper()
	key, err := fixtureKey()
	require.NoError(t, err, "build the fixture signing key")
	return key
}

// zone is a fake authorization server over TLS. The exchange refuses a
// cleartext zone, so every fixture here serves https.
type fakeZone struct {
	// server records the token requests that reached the fixture.
	server *fakeas.Server
	url    string
	roots  *x509.CertPool
	// stop closes the listener. A test calls it to make the zone unreachable
	// at the URL the source already holds.
	stop func()
}

// newZone starts a fixture. front, when set, answers the token endpoint in
// place of the fixture. Discovery still comes from the fixture, so the
// metadata names this server as its issuer.
func newZone(t *testing.T, front http.HandlerFunc) *fakeZone {
	t.Helper()
	fixture := fakeas.New(fakeas.Options{
		Credentials:      map[string]string{resource: granted},
		ClientSecrets:    map[string]string{clientID: clientSecret},
		AssertionClients: []string{clientID},
		Namespace:        namespace,
		Assertions:       signer(t).Verifier(),
	})
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if front != nil && r.URL.Path == fakeas.TokenPath {
			front(w, r)
			return
		}
		fixture.ServeHTTP(w, r)
	})
	server := httptest.NewTLSServer(handler)
	t.Cleanup(server.Close)
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	return &fakeZone{server: fixture, url: server.URL, roots: roots, stop: server.Close}
}

// source builds a Source against the zone. Each option argument adjusts the
// configuration before New reads it.
func (z *fakeZone) source(t *testing.T, adjust ...func(*exchange.Options)) *exchange.Source {
	t.Helper()
	opts := exchange.Options{
		ZoneURL: z.url, ClientID: clientID, ImpersonateUser: user,
		ClientSecret: clientSecret, Roots: z.roots,
	}
	for _, apply := range adjust {
		apply(&opts)
	}
	source, err := exchange.New(opts)
	require.NoError(t, err, "New")
	return source
}

// workloadIdentity switches a source onto the projected token for subject. It
// also returns the token file path, so a test can rotate or break the file.
func workloadIdentity(t *testing.T, subject string) (func(*exchange.Options), string) {
	t.Helper()
	path := tokenFile(t, subject)
	return func(o *exchange.Options) {
		o.ClientSecret = ""
		o.WorkloadTokenFile = path
	}, path
}

// tokenFile writes a projected token whose sub is subject and returns its
// path.
func tokenFile(t *testing.T, subject string) string {
	t.Helper()
	return writeToken(t, projectedToken(t, subject))
}

// writeToken writes content to a token file and returns its path.
func writeToken(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "token")
	require.NoError(t, os.WriteFile(path, []byte(content), 0o600), "write the token file")
	return path
}

// projectedToken is the projected ServiceAccount token for subject, signed by
// the key the fixture verifies. It is minted once per subject, because the
// claims hold the time it was minted and a test compares the exchange against
// the value it wrote.
func projectedToken(t *testing.T, subject string) string {
	t.Helper()
	fixtureMu.Lock()
	defer fixtureMu.Unlock()
	if token, ok := fixtureTokens[subject]; ok {
		return token
	}
	token, err := signer(t).Token(subject)
	require.NoError(t, err, "mint the projected token for %s", subject)
	fixtureTokens[subject] = token
	return token
}

// TestTheWireForm checks every exchange parameter for both client
// authentication mechanisms. The zone reads these values, so they define its
// request contract.
func TestTheWireForm(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		// adjust selects the client authentication mechanism. Nil keeps the client
		// secret.
		adjust func(t *testing.T) func(*exchange.Options)
		// wantForm lists every form parameter the request must include.
		wantForm map[string]string
		// wantAbsent lists every form parameter the request must omit.
		wantAbsent []string
		// wantActor is the ServiceAccount that the zone reads from the assertion.
		wantActor string
		// wantBasic reports whether the request must send basic credentials.
		// The form alone cannot tell the mechanisms apart, because client_id is
		// the same value in both.
		wantBasic bool
	}{
		{
			name: "workload identity sends the projected token as a client assertion",
			adjust: func(t *testing.T) func(*exchange.Options) {
				t.Helper()
				apply, _ := workloadIdentity(t, serviceAccount)
				return apply
			},
			//nolint:gosec // G101: protocol URNs, not credentials
			wantForm: map[string]string{
				"grant_type":            "urn:ietf:params:oauth:grant-type:token-exchange",
				"subject_token":         substituteUser(t, user),
				"subject_token_type":    "urn:keycard:params:oauth:token-type:substitute-user",
				"resource":              resource,
				"client_assertion_type": "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
				"client_assertion":      projectedToken(t, serviceAccount),
				// The token-federation credential uses client_id to identify the
				// client.
				"client_id": clientID,
			},
			wantAbsent: []string{"actor_token", "actor_token_type", "client_secret", "scope", "audience"},
			wantActor:  serviceAccount,
			// RFC 6749 section 2.3: a client sends one authentication method.
			wantBasic: false,
		},
		{
			name: "a client secret authenticates with basic credentials and no assertion",
			//nolint:gosec // G101: protocol URNs, not credentials
			wantForm: map[string]string{
				"grant_type":         "urn:ietf:params:oauth:grant-type:token-exchange",
				"subject_token":      substituteUser(t, user),
				"subject_token_type": "urn:keycard:params:oauth:token-type:substitute-user",
				"resource":           resource,
			},
			// The secret uses the Authorization header. It does not appear in the
			// form or request log.
			wantAbsent: []string{
				"client_assertion", "client_assertion_type", "client_secret", "client_id",
				"actor_token", "actor_token_type", "scope", "audience",
			},
			wantBasic: true,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			zone := newZone(t, nil)
			var adjust []func(*exchange.Options)
			if tc.adjust != nil {
				adjust = append(adjust, tc.adjust(t))
			}
			source := zone.source(t, adjust...)

			value, err := source.Credential(t.Context(), resource)
			require.NoError(t, err, "Credential")
			assert.Equal(t, credential.Issued{Value: granted}, value, "a Bearer token goes where the endpoint placement says")

			requests := zone.server.Requests()
			require.Len(t, requests, 1, "one exchange per call")
			form := requests[0].Form
			for key, want := range tc.wantForm {
				assert.Equal(t, want, form.Get(key), "form parameter %s", key)
			}
			for _, key := range tc.wantAbsent {
				assert.NotContains(t, form, key, "the form must not include %s", key)
			}
			assert.Len(t, form, len(tc.wantForm), "the form holds exactly the parameters pinned above")
			assert.Equal(t, clientID, requests[0].ClientID, "the client the zone authenticated")
			assert.Equal(t, tc.wantBasic, requests[0].HasBasic, "basic credentials on the request")
			assert.Equal(t, tc.wantActor, requests[0].Actor, "the acting ServiceAccount")
			assert.Equal(t, user, requests[0].Subject, "the impersonated user")
		})
	}
}

// substituteUser is the unsigned subject token that the exchange sends. The
// trailing dot marks the absent signature.
func substituteUser(t *testing.T, subject string) string {
	t.Helper()
	payload, err := json.Marshal(map[string]string{"sub": subject})
	require.NoError(t, err, "encode the claims")
	encode := base64.RawURLEncoding.EncodeToString
	return encode([]byte(`{"typ":"vnd.kc.su+jwt","alg":"none"}`)) + "." + encode(payload) + "."
}

// TestFailuresAreTwoClasses records the reason for each failure. A zone
// policy refusal is exchange_denied. Every other failure is exchange_failed.
// Each case points the source at the fixture, so the exchange count says
// whether the zone was asked for a token. A case that breaks the projected
// token wants zero exchanges: an unreadable token must deny rather than post
// a request the client did not authenticate.
func TestFailuresAreTwoClasses(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		// secret authenticates the client. An empty value uses the known secret.
		secret string
		// tokenSubject selects workload identity and sets this subject in the
		// projected token.
		tokenSubject string
		// clientID overrides the application credential that the source names.
		clientID string
		// breakToken damages the projected token after New has read it, so the
		// failure comes from the exchange and not from start-up. It selects
		// workload identity on its own.
		breakToken func(t *testing.T, path string)
		// stall holds the token endpoint open until the case ends, so only
		// the budget can end the exchange.
		stall bool
		// noMetadata makes discovery answer 404 and leaves the token endpoint
		// on the fixture, so a token request would still be recorded.
		noMetadata bool
		// unreachable closes the zone before the exchange.
		unreachable bool
		timeout     time.Duration
		resource    string
		wantErr     error
		// wantMessage names the failure in the error text. Empty checks no text.
		wantMessage string
		// wantExchange is the number of token requests the fixture recorded.
		wantExchange int
	}{
		{
			name:         "the zone's policy does not grant the resource",
			resource:     "https://not-granted.example/",
			wantErr:      credential.ErrExchangeDenied,
			wantExchange: 1,
		},
		{
			name:         "the ServiceAccount is not the one the impersonated user is named after",
			tokenSubject: "system:serviceaccount:" + namespace + ":another-user",
			wantErr:      credential.ErrExchangeDenied,
			wantExchange: 1,
		},
		{
			name:   "the client secret is not the one the zone holds",
			secret: "not-the-secret",
			// invalid_client is not a policy denial. The proxy did not
			// authenticate, so the zone did not read policy.
			wantErr:      credential.ErrExchangeFailed,
			wantExchange: 1,
		},
		{
			name:         "the zone does not know the client that the assertion names",
			tokenSubject: serviceAccount,
			clientID:     "not-an-application-credential",
			// invalid_client is not a policy denial.
			wantErr:      credential.ErrExchangeFailed,
			wantExchange: 1,
		},
		{
			name: "the kubelet removed the projected token",
			breakToken: func(t *testing.T, path string) {
				t.Helper()
				require.NoError(t, os.Remove(path), "remove the token file")
			},
			wantErr:      credential.ErrExchangeFailed,
			wantMessage:  "reading token file",
			wantExchange: 0,
		},
		{
			name: "the projected token is empty",
			breakToken: func(t *testing.T, path string) {
				t.Helper()
				require.NoError(t, os.WriteFile(path, nil, 0o600), "truncate the token file")
			},
			wantErr:      credential.ErrExchangeFailed,
			wantMessage:  "token file is empty",
			wantExchange: 0,
		},
		{
			name: "the projected token holds only whitespace",
			breakToken: func(t *testing.T, path string) {
				t.Helper()
				require.NoError(t, os.WriteFile(path, []byte(" \n\t\n"), 0o600), "blank the token file")
			},
			wantErr:      credential.ErrExchangeFailed,
			wantMessage:  "token file is empty",
			wantExchange: 0,
		},
		{
			name:         "discovery finds no metadata",
			noMetadata:   true,
			wantErr:      credential.ErrExchangeFailed,
			wantExchange: 0,
		},
		{
			name:         "the zone is unreachable",
			unreachable:  true,
			wantErr:      credential.ErrExchangeFailed,
			wantExchange: 0,
		},
		{
			name:         "the zone accepts the request and never answers",
			stall:        true,
			timeout:      200 * time.Millisecond,
			wantErr:      credential.ErrExchangeFailed,
			wantExchange: 0,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var front http.HandlerFunc
			release := make(chan struct{})
			if tc.stall {
				front = func(http.ResponseWriter, *http.Request) { <-release }
			}
			zone := newZone(t, front)
			if tc.noMetadata {
				zone = newZoneWithoutMetadata(t)
			}
			// Closing the listener waits for the stalled handler, so let it
			// go first. Cleanups run in reverse order of registration.
			t.Cleanup(func() { close(release) })
			adjust := []func(*exchange.Options){overrideClient(tc.secret, tc.clientID, tc.timeout)}
			apply, tokenPath := workloadFor(t, tc.tokenSubject, tc.breakToken != nil)
			if apply != nil {
				adjust = append(adjust, apply)
			}
			source := zone.source(t, adjust...)
			if tc.breakToken != nil {
				tc.breakToken(t, tokenPath)
			}
			if tc.unreachable {
				zone.stop()
			}

			want := tc.resource
			if want == "" {
				want = resource
			}
			// A spent budget must not cancel with the caller's context.
			value, err := source.Credential(context.WithoutCancel(t.Context()), want)
			require.ErrorIs(t, err, tc.wantErr, "the failure class")
			assert.Empty(t, value, "a failed exchange yields no credential")
			assert.Len(t, zone.server.Requests(), tc.wantExchange, "token requests the zone recorded")
			if tc.wantMessage != "" {
				require.ErrorContains(t, err, tc.wantMessage, "the message names the failure")
			}
		})
	}
}

// overrideClient applies the per-case client authentication and budget. An
// empty value keeps what the fixture set.
func overrideClient(secret, clientID string, timeout time.Duration) func(*exchange.Options) {
	return func(o *exchange.Options) {
		if secret != "" {
			o.ClientSecret = secret
		}
		if clientID != "" {
			o.ClientID = clientID
		}
		o.Timeout = timeout
	}
}

// workloadFor selects workload identity when a case names a token subject or
// breaks the token file. It returns a nil adjuster for a client secret case.
func workloadFor(t *testing.T, subject string, breaks bool) (func(*exchange.Options), string) {
	t.Helper()
	if subject == "" && !breaks {
		return nil, ""
	}
	if subject == "" {
		subject = serviceAccount
	}
	return workloadIdentity(t, subject)
}

// newZoneWithoutMetadata answers discovery with 404 and leaves the token
// endpoint on the fixture. A token request would be recorded, so an exchange
// count of zero proves that failed discovery stops the exchange.
func newZoneWithoutMetadata(t *testing.T) *fakeZone {
	t.Helper()
	zone := newZone(t, nil)
	fixture := zone.server
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == fakeas.MetadataPath {
			http.NotFound(w, r)
			return
		}
		fixture.ServeHTTP(w, r)
	})
	server := httptest.NewTLSServer(handler)
	t.Cleanup(server.Close)
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	return &fakeZone{server: fixture, url: server.URL, roots: roots, stop: server.Close}
}

// TestAPolicyRefusalIsExchangeDenied pins the OAuth error codes that mean the
// zone read its policy and said no. Each one denies with 403, so an agent
// does not retry a refusal that will not change. The SDK documents
// unauthorized_client and invalid_grant for this grant in
// oauth/impersonate.go.
func TestAPolicyRefusalIsExchangeDenied(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		code    string
		status  int
		wantErr error
	}{
		{
			name:    "the zone's policy does not grant the resource",
			code:    "access_denied",
			status:  http.StatusForbidden,
			wantErr: credential.ErrExchangeDenied,
		},
		{
			name:    "this client may not impersonate",
			code:    "unauthorized_client",
			status:  http.StatusBadRequest,
			wantErr: credential.ErrExchangeDenied,
		},
		{
			name:    "the user is unknown or not impersonatable",
			code:    "invalid_grant",
			status:  http.StatusBadRequest,
			wantErr: credential.ErrExchangeDenied,
		},
		{
			name:    "the client did not authenticate",
			code:    "invalid_client",
			status:  http.StatusUnauthorized,
			wantErr: credential.ErrExchangeFailed,
		},
		{
			name:    "the zone rejected the request shape",
			code:    "invalid_request",
			status:  http.StatusBadRequest,
			wantErr: credential.ErrExchangeFailed,
		},
		{
			name:    "the zone failed on its own",
			code:    "server_error",
			status:  http.StatusInternalServerError,
			wantErr: credential.ErrExchangeFailed,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			zone := newZone(t, func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(tc.status)
				fmt.Fprintf(w, `{"error":%q,"error_description":"the zone said so"}`, tc.code)
			})

			value, err := zone.source(t).Credential(t.Context(), resource)
			require.ErrorIs(t, err, tc.wantErr, "the failure class for %s", tc.code)
			assert.Empty(t, value, "a failed exchange yields no credential")
		})
	}
}

// TestTheSourceReachesTheZoneOnlyOnCredential checks that building a source
// makes no request, and that one call makes one exchange.
func TestTheSourceReachesTheZoneOnlyOnCredential(t *testing.T) {
	t.Parallel()
	zone := newZone(t, nil)
	source := zone.source(t)
	assert.Empty(t, zone.server.Requests(), "constructing the source reaches no zone")

	_, err := source.Credential(t.Context(), resource)
	require.NoError(t, err, "Credential")
	assert.Len(t, zone.server.Requests(), 1, "one exchange for one call")
}

// TestNewRefusals rejects exchange-specific configuration that the source
// cannot use at start-up. Shared zone client refusals live in internal/zone.
func TestNewRefusals(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		opts    exchange.Options
		wantErr string
	}{
		{
			name:    "no user to impersonate",
			opts:    exchange.Options{ClientSecret: clientSecret},
			wantErr: "names no user to impersonate",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			opts := tc.opts
			opts.ZoneURL, opts.ClientID = "https://zone.example", clientID
			source, err := exchange.New(opts)
			require.Error(t, err, "New must refuse this configuration")
			require.ErrorContains(t, err, tc.wantErr, "the message names the problem")
			assert.Nil(t, source, "a refused configuration yields no source")
		})
	}
}

// TestDescribeNamesTheSourceAndNoSecret checks the text that the start-up log
// and /info print. It must contain no value that outlives a request.
func TestDescribeNamesTheSourceAndNoSecret(t *testing.T) {
	t.Parallel()
	path := tokenFile(t, serviceAccount)

	tests := []struct {
		name string
		opts exchange.Options
		want []string
	}{
		{
			name: "workload identity names the token file",
			opts: exchange.Options{WorkloadTokenFile: path},
			want: []string{"https://zone.example", user, "workload token", path},
		},
		{
			name: "a client secret names the mechanism and not the secret",
			opts: exchange.Options{ClientSecret: clientSecret},
			want: []string{"https://zone.example", user, "client secret"},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			opts := tc.opts
			opts.ZoneURL, opts.ClientID, opts.ImpersonateUser = "https://zone.example", clientID, user
			source, err := exchange.New(opts)
			require.NoError(t, err, "New")

			describe := source.Describe()
			for _, want := range tc.want {
				assert.Contains(t, describe, want, "Describe names %s", want)
			}
			assert.NotContains(t, describe, clientSecret, "Describe NEVER includes the client secret")
			assert.NotContains(t, describe, projectedToken(t, serviceAccount),
				"Describe NEVER includes the workload token")
		})
	}
}

// TestTheTokenTypeDecidesWhoPlacesTheCredential checks which token types go to
// the endpoint placement and which keep the token response. Only Bearer goes
// to the placement. An unknown token_type keeps the response, and
// Issued.Writer refuses it.
func TestTheTokenTypeDecidesWhoPlacesTheCredential(t *testing.T) {
	t.Parallel()
	const apiKeyMethod = `{"in":"header","name":"X-Api-Key"}` //nolint:gosec // G101: a method, not a credential
	tests := []struct {
		name string
		// members are the token response members other than access_token.
		members   string
		wantToken *oauth.TokenResponse
		// wantReason is the reason Issued.Writer refuses the token with, or
		// empty when it accepts the token.
		wantReason oauth.CredentialPlacementReason
	}{
		{name: "no token_type is Bearer", members: ``},
		{name: "Bearer", members: `,"token_type":"Bearer"`},
		{name: "bearer in lower case", members: `,"token_type":"bearer"`},
		{
			name:    "Basic",
			members: `,"token_type":"Basic","user_id":"x-access-token"`,
			wantToken: &oauth.TokenResponse{
				AccessToken: granted, TokenType: oauth.TokenTypeBasic, UserID: "x-access-token",
			},
		},
		{
			name:      "BASIC in upper case",
			members:   `,"token_type":"BASIC","user_id":"x-access-token"`,
			wantToken: &oauth.TokenResponse{AccessToken: granted, TokenType: "BASIC", UserID: "x-access-token"},
		},
		{
			name:       "Basic without a user_id",
			members:    `,"token_type":"Basic"`,
			wantToken:  &oauth.TokenResponse{AccessToken: granted, TokenType: oauth.TokenTypeBasic},
			wantReason: oauth.PlacementInvalidCredential,
		},
		{
			// U+017F folds to s under Unicode rules but not under ASCII rules.
			name:       "Basic spelled with a long s",
			members:    `,"token_type":"Ba\u017fic"`,
			wantToken:  &oauth.TokenResponse{AccessToken: granted, TokenType: "Ba\u017fic"},
			wantReason: oauth.PlacementUnsupportedTokenType,
		},
		{
			name:    "Keycard-API-Key",
			members: `,"token_type":"Keycard-API-Key","method":` + apiKeyMethod,
			wantToken: &oauth.TokenResponse{
				AccessToken: granted, TokenType: oauth.TokenTypeKeycardAPIKey,
				Method: json.RawMessage(apiKeyMethod),
			},
		},
		{
			name: "Keycard-Password",
			members: `,"token_type":"Keycard-Password","username":"svc-user",` +
				`"method":{"username":{"in":"header","name":"X-User"},"password":{"in":"header","name":"X-Pass"}}`,
			wantToken: &oauth.TokenResponse{
				AccessToken: granted, TokenType: oauth.TokenTypeKeycardPassword, Username: "svc-user",
				Method: json.RawMessage(
					`{"username":{"in":"header","name":"X-User"},"password":{"in":"header","name":"X-Pass"}}`,
				),
			},
		},
		{
			name:       "an unknown token_type",
			members:    `,"token_type":"DPoP"`,
			wantToken:  &oauth.TokenResponse{AccessToken: granted, TokenType: "DPoP"},
			wantReason: oauth.PlacementUnsupportedTokenType,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			zone := newZone(t, func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				fmt.Fprintf(w, `{"access_token":%q%s}`, granted, tc.members)
			})
			issued, err := zone.source(t).Credential(t.Context(), resource)
			require.NoError(t, err, "Credential")
			assert.Equal(t, credential.Issued{Value: granted, Token: tc.wantToken}, issued, "Credential")

			placement := credential.Placement{
				Kind: credential.KindHeader, Name: "Authorization", Template: "Bearer " + credential.Token,
			}
			_, err = issued.Writer(placement)
			if tc.wantReason == "" {
				require.NoError(t, err, "Writer")
				return
			}
			var placementErr *oauth.CredentialPlacementError
			require.ErrorAs(t, err, &placementErr, "Writer")
			assert.Equal(t, tc.wantReason, placementErr.Reason, "reason")
		})
	}
}
