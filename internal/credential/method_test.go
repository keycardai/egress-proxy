package credential_test

import (
	"encoding/json"
	"net/http"
	"net/url"
	"testing"

	"github.com/keycardai/go-sdk/oauth"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keycardai/egress-proxy/internal/credential"
)

//nolint:gosec // G101: test fixtures, not credentials
const (
	apiKey       = "kc-api-key"
	password     = "kc-password"
	username     = "svc-user"
	workloadSent = "placeholder"
)

// bearerPlacement is the endpoint placement every case names. The proxy must
// not write a token with a method there.
var bearerPlacement = credential.Placement{ //nolint:gochecknoglobals // a fixture the tests share
	Kind: credential.KindHeader, Name: "Authorization", Template: "Bearer " + credential.Token,
}

// token builds a token response the way the SDK parses one.
func token(tokenType, method string) *oauth.TokenResponse {
	response := &oauth.TokenResponse{AccessToken: apiKey, TokenType: tokenType}
	if method != "" {
		response.Method = json.RawMessage(method)
	}
	return response
}

// passwordToken builds a Keycard-Password token response.
func passwordToken(method string) *oauth.TokenResponse {
	return &oauth.TokenResponse{
		AccessToken: password, TokenType: oauth.TokenTypeKeycardPassword, Username: username,
		Method: json.RawMessage(method),
	}
}

// workloadTarget is the URL the workload asks for: a placeholder in the
// query parameter some methods name.
const workloadTarget = "https://api.example/v1?q=here&api_key=" + workloadSent

// workloadHeader is what the workload sends: a placeholder at the endpoint
// placement and at every header and cookie a method in these cases names.
func workloadHeader() http.Header {
	return http.Header{
		"Authorization": {"Bearer " + workloadSent},
		"X-Api-Key":     {workloadSent},
		"Cookie":        {"session=abc; sid=" + workloadSent},
	}
}

// workloadRequest is the request the workload sends to workloadTarget.
func workloadRequest(t *testing.T) *http.Request {
	t.Helper()
	return request(t, workloadTarget, workloadHeader())
}

// TestAMethodWinsOverThePlacement pins the outbound request for a token whose
// method says where the credential goes. The method replaces what the
// workload sent there. Authorization never reaches the upstream unless the
// method writes it.
func TestAMethodWinsOverThePlacement(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name  string
		token *oauth.TokenResponse
		// target and sent replace workloadTarget and workloadHeader when set.
		target     string
		sent       http.Header
		wantQuery  string
		wantHeader http.Header
	}{
		{
			name:      "an API key in a header",
			token:     token(oauth.TokenTypeKeycardAPIKey, `{"in":"header","name":"X-Api-Key"}`),
			wantQuery: "q=here&api_key=" + workloadSent,
			wantHeader: http.Header{
				"X-Api-Key": {apiKey}, "Cookie": {"session=abc; sid=" + workloadSent},
			},
		},
		{
			name:      "an API key in Authorization, in place of the workload's",
			token:     token(oauth.TokenTypeKeycardAPIKey, `{"in":"header","name":"Authorization"}`),
			wantQuery: "q=here&api_key=" + workloadSent,
			wantHeader: http.Header{
				"Authorization": {apiKey}, "X-Api-Key": {workloadSent},
				"Cookie": {"session=abc; sid=" + workloadSent},
			},
		},
		{
			name:      "an API key in the query, appended after the workload parameters",
			token:     token(oauth.TokenTypeKeycardAPIKey, `{"in":"query","name":"api_key"}`),
			wantQuery: "q=here&api_key=" + apiKey,
			wantHeader: http.Header{
				"X-Api-Key": {workloadSent}, "Cookie": {"session=abc; sid=" + workloadSent},
			},
		},
		{
			name:      "an API key in the query, in place of every value the workload sent",
			token:     token(oauth.TokenTypeKeycardAPIKey, `{"in":"query","name":"api_key"}`),
			target:    "https://api.example/v1?api_key=one&q=here&api%5Fkey=two",
			wantQuery: "q=here&api_key=" + apiKey,
			wantHeader: http.Header{
				"X-Api-Key": {workloadSent}, "Cookie": {"session=abc; sid=" + workloadSent},
			},
		},
		{
			name:      "an API key in the query, beside empty parameters the workload sent",
			token:     token(oauth.TokenTypeKeycardAPIKey, `{"in":"query","name":"api_key"}`),
			target:    "https://api.example/v1?q=here&&x=%7e&api_key=" + workloadSent,
			wantQuery: "q=here&&x=%7e&api_key=" + apiKey,
			wantHeader: http.Header{
				"X-Api-Key": {workloadSent}, "Cookie": {"session=abc; sid=" + workloadSent},
			},
		},
		{
			name:      "an API key in a cookie, beside the workload cookies",
			token:     token(oauth.TokenTypeKeycardAPIKey, `{"in":"cookie","name":"sid"}`),
			wantQuery: "q=here&api_key=" + workloadSent,
			wantHeader: http.Header{
				"X-Api-Key": {workloadSent}, "Cookie": {"session=abc; sid=" + apiKey},
			},
		},
		{
			name:       "an API key in a cookie, when the workload sent none",
			token:      token(oauth.TokenTypeKeycardAPIKey, `{"in":"cookie","name":"sid"}`),
			sent:       http.Header{"Authorization": {"Bearer " + workloadSent}},
			wantQuery:  "q=here&api_key=" + workloadSent,
			wantHeader: http.Header{"Cookie": {"sid=" + apiKey}},
		},
		{
			name:      "an API key as an Authorization scheme",
			token:     token(oauth.TokenTypeKeycardAPIKey, `{"in":"scheme","name":"Token"}`),
			wantQuery: "q=here&api_key=" + workloadSent,
			wantHeader: http.Header{
				"Authorization": {"Token " + apiKey}, "X-Api-Key": {workloadSent},
				"Cookie": {"session=abc; sid=" + workloadSent},
			},
		},
		{
			name: "an API key as an Authorization scheme with a parameter",
			token: token(oauth.TokenTypeKeycardAPIKey,
				`{"in":"scheme","name":"Token","scheme_parameter":"token"}`),
			wantQuery: "q=here&api_key=" + workloadSent,
			wantHeader: http.Header{
				"Authorization": {"Token token=" + apiKey}, "X-Api-Key": {workloadSent},
				"Cookie": {"session=abc; sid=" + workloadSent},
			},
		},
		{
			name:      "a token_type in another case",
			token:     token("keycard-api-key", `{"in":"header","name":"X-Api-Key"}`),
			wantQuery: "q=here&api_key=" + workloadSent,
			wantHeader: http.Header{
				"X-Api-Key": {apiKey}, "Cookie": {"session=abc; sid=" + workloadSent},
			},
		},
		{
			name: "a password and username in headers",
			token: passwordToken(`{"username":{"in":"header","name":"X-User"},` +
				`"password":{"in":"header","name":"X-Pass"}}`),
			wantQuery: "q=here&api_key=" + workloadSent,
			wantHeader: http.Header{
				"X-Api-Key": {workloadSent}, "Cookie": {"session=abc; sid=" + workloadSent},
				"X-User": {username}, "X-Pass": {password},
			},
		},
		{
			name: "a password and username in the query, in name order",
			token: passwordToken(`{"username":{"in":"query","name":"user"},` +
				`"password":{"in":"query","name":"api_key"}}`),
			wantQuery: "q=here&api_key=" + password + "&user=" + username,
			wantHeader: http.Header{
				"X-Api-Key": {workloadSent}, "Cookie": {"session=abc; sid=" + workloadSent},
			},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			issued := credential.Issued{Value: tc.token.AccessToken, Token: tc.token}
			writer, err := issued.Writer(bearerPlacement)
			require.NoError(t, err, "Writer")
			target, sent := workloadTarget, workloadHeader()
			if tc.target != "" {
				target = tc.target
			}
			if tc.sent != nil {
				sent = tc.sent
			}
			out := request(t, target, sent)
			require.NoError(t, writer.Write(out, issued.Value), "Write")
			assert.Equal(t, tc.wantQuery, out.URL.RawQuery, "outbound query")
			assert.Equal(t, tc.wantHeader, out.Header, "outbound headers")
		})
	}
}

// TestAMethodClearsTheEndpointPlacement pins what reaches the upstream at the
// endpoint placement when a method puts the credential somewhere else. The
// workload's value there and its Authorization are removed. Only a basic
// placement clears the userinfo at the writer. The rewrite clears it for
// every request.
func TestAMethodClearsTheEndpointPlacement(t *testing.T) {
	t.Parallel()
	cookieKey := token(oauth.TokenTypeKeycardAPIKey, `{"in":"cookie","name":"sid"}`)
	workloadUser := url.UserPassword("workload", workloadSent)
	tests := []struct {
		name       string
		placement  credential.Placement
		wantQuery  string
		wantHeader http.Header
		wantUser   *url.Userinfo
	}{
		{
			name: "a header placement",
			placement: credential.Placement{
				Kind: credential.KindHeader, Name: "x-api-key", Template: "Key " + credential.Token,
			},
			wantQuery:  "q=here&api_key=" + workloadSent,
			wantHeader: http.Header{"Cookie": {"session=abc; sid=" + apiKey}},
			wantUser:   workloadUser,
		},
		{
			name:      "a query placement",
			placement: credential.Placement{Kind: credential.KindQuery, Name: "api_key"},
			wantQuery: "q=here",
			wantHeader: http.Header{
				"X-Api-Key": {workloadSent}, "Cookie": {"session=abc; sid=" + apiKey},
			},
			wantUser: workloadUser,
		},
		{
			name:      "a basic placement",
			placement: credential.Placement{Kind: credential.KindBasic, User: "x-access-token"},
			wantQuery: "q=here&api_key=" + workloadSent,
			wantHeader: http.Header{
				"X-Api-Key": {workloadSent}, "Cookie": {"session=abc; sid=" + apiKey},
			},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			issued := credential.Issued{Value: apiKey, Token: cookieKey}
			writer, err := issued.Writer(tc.placement)
			require.NoError(t, err, "Writer")
			out := request(t, "https://workload:"+workloadSent+"@api.example/v1?q=here&api_key="+workloadSent,
				http.Header{
					"Authorization": {"Basic d29ya2xvYWQ6cGxhY2Vob2xkZXI="},
					"X-Api-Key":     {workloadSent},
					"Cookie":        {"session=abc; sid=" + workloadSent},
				})
			require.NoError(t, writer.Write(out, issued.Value), "Write")
			assert.Equal(t, tc.wantQuery, out.URL.RawQuery, "outbound query")
			assert.Equal(t, tc.wantHeader, out.Header, "outbound headers")
			assert.Equal(t, tc.wantUser, out.URL.User, "outbound userinfo")
		})
	}
}

// TestABasicTokenGoesUnderTheZoneUser pins the outbound request for a Basic
// token. The token's user_id is the user and its access_token the password,
// whatever user a basic placement names.
func TestABasicTokenGoesUnderTheZoneUser(t *testing.T) {
	t.Parallel()
	const zoneUser = "zone-user"
	tests := []struct {
		name       string
		placement  credential.Placement
		wantQuery  string
		wantHeader http.Header
	}{
		{
			name:      "a header placement in Authorization",
			placement: bearerPlacement,
			wantQuery: "q=here&api_key=" + workloadSent,
			wantHeader: http.Header{
				"Authorization": {basicHeader(zoneUser, apiKey)}, "X-Api-Key": {workloadSent},
				"Cookie": {"session=abc; sid=" + workloadSent},
			},
		},
		{
			name:      "a basic placement naming another user",
			placement: credential.Placement{Kind: credential.KindBasic, User: basicUser},
			wantQuery: "q=here&api_key=" + workloadSent,
			wantHeader: http.Header{
				"Authorization": {basicHeader(zoneUser, apiKey)}, "X-Api-Key": {workloadSent},
				"Cookie": {"session=abc; sid=" + workloadSent},
			},
		},
		{
			name:      "a query placement",
			placement: credential.Placement{Kind: credential.KindQuery, Name: "api_key"},
			wantQuery: "q=here",
			wantHeader: http.Header{
				"Authorization": {basicHeader(zoneUser, apiKey)}, "X-Api-Key": {workloadSent},
				"Cookie": {"session=abc; sid=" + workloadSent},
			},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			issued := credential.Issued{Value: apiKey, Token: &oauth.TokenResponse{
				AccessToken: apiKey, TokenType: oauth.TokenTypeBasic, UserID: zoneUser,
			}}
			writer, err := issued.Writer(tc.placement)
			require.NoError(t, err, "Writer")
			out := workloadRequest(t)
			require.NoError(t, writer.Write(out, issued.Value), "Write")
			assert.Equal(t, tc.wantQuery, out.URL.RawQuery, "outbound query")
			assert.Equal(t, tc.wantHeader, out.Header, "outbound headers")
		})
	}
}

// TestAMethodNeedsAPlacementTheProxyCanWrite checks that a token with a
// method does not excuse an endpoint placement NewWriter refuses.
func TestAMethodNeedsAPlacementTheProxyCanWrite(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name      string
		placement credential.Placement
		wantErr   string
	}{
		{
			name:      "a header placement naming Host",
			placement: credential.Placement{Kind: credential.KindHeader, Name: "Host", Template: credential.Token},
			wantErr:   `placement: a header placement cannot name "Host"`,
		},
		{
			name:      "a query placement without a name",
			placement: credential.Placement{Kind: credential.KindQuery},
			wantErr:   "placement: the query placement names no parameter",
		},
		{
			name:    "no placement",
			wantErr: `placement: "" is not a placement kind`,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			issued := credential.Issued{
				Value: apiKey, Token: token(oauth.TokenTypeKeycardAPIKey, `{"in":"header","name":"X-Api-Key"}`),
			}
			writer, err := issued.Writer(tc.placement)
			assert.Nil(t, writer, "a refused placement has no writer")
			require.EqualError(t, err, tc.wantErr, "Writer")
		})
	}
}

// TestAMethodTheProxyCannotWriteIsRefused pins each refusal and its SDK
// reason. A refusal denies the request with credential_unavailable.
func TestAMethodTheProxyCannotWriteIsRefused(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name       string
		token      *oauth.TokenResponse
		wantReason oauth.CredentialPlacementReason
		wantErr    string
	}{
		{
			name:       "an unknown token_type",
			token:      token("DPoP", ""),
			wantReason: oauth.PlacementUnsupportedTokenType, wantErr: `for token_type "DPoP"`,
		},
		{
			name:       "a Basic token without a user_id",
			token:      token(oauth.TokenTypeBasic, ""),
			wantReason: oauth.PlacementInvalidCredential, wantErr: "user_id is missing",
		},
		{
			name: "a Basic token whose user_id holds a colon",
			token: &oauth.TokenResponse{
				AccessToken: apiKey, TokenType: oauth.TokenTypeBasic, UserID: "zone:user",
			},
			wantReason: oauth.PlacementInvalidCredential, wantErr: "user_id has a colon",
		},
		{
			name:       "an API key without a method",
			token:      token(oauth.TokenTypeKeycardAPIKey, ""),
			wantReason: oauth.PlacementInvalidMethod, wantErr: "method is missing",
		},
		{
			name:       "an API key in an unknown place",
			token:      token(oauth.TokenTypeKeycardAPIKey, `{"in":"body","name":"key"}`),
			wantReason: oauth.PlacementInvalidMethod, wantErr: `method.in "body"`,
		},
		{
			name:       "a method with an unknown member",
			token:      token(oauth.TokenTypeKeycardAPIKey, `{"in":"header","name":"X-Api-Key","prefix":"k"}`),
			wantReason: oauth.PlacementInvalidMethod, wantErr: `unknown member "prefix"`,
		},
		{
			name:       "an API key in Proxy-Authorization",
			token:      token(oauth.TokenTypeKeycardAPIKey, `{"in":"header","name":"Proxy-Authorization"}`),
			wantReason: oauth.PlacementInvalidMethod, wantErr: `"Proxy-Authorization" in method.name is not allowed`,
		},
		{
			name:       "an API key in an x-forwarded- header",
			token:      token(oauth.TokenTypeKeycardAPIKey, `{"in":"header","name":"X-Forwarded-User"}`),
			wantReason: oauth.PlacementInvalidMethod, wantErr: `"X-Forwarded-User" in method.name is not allowed`,
		},
		{
			name:       "an API key in a Cookie header",
			token:      token(oauth.TokenTypeKeycardAPIKey, `{"in":"header","name":"Cookie"}`),
			wantReason: oauth.PlacementInvalidMethod, wantErr: `"Cookie" in method.name is not allowed`,
		},
		{
			name:       "an API key in Content-Type",
			token:      token(oauth.TokenTypeKeycardAPIKey, `{"in":"header","name":"Content-Type"}`),
			wantReason: oauth.PlacementInvalidMethod, wantErr: `"Content-Type" in method.name is not allowed`,
		},
		{
			name: "an API key with a newline in a header",
			//nolint:gosec // G101: a test fixture, not a credential
			token: &oauth.TokenResponse{
				AccessToken: "key\r\nX-Injected: 1", TokenType: oauth.TokenTypeKeycardAPIKey,
				Method: json.RawMessage(`{"in":"header","name":"X-Api-Key"}`),
			},
			wantReason: oauth.PlacementInvalidCredential, wantErr: "cannot go in a header",
		},
		{
			name:       "a password method without a username entry",
			token:      passwordToken(`{"password":{"in":"header","name":"X-Pass"}}`),
			wantReason: oauth.PlacementInvalidMethod, wantErr: "does not have both username and password",
		},
		{
			name: "a password method naming one header twice, in two cases",
			token: passwordToken(`{"username":{"in":"header","name":"X-Cred"},` +
				`"password":{"in":"header","name":"x-cred"}}`),
			wantReason: oauth.PlacementInvalidMethod, wantErr: "both name header",
		},
		{
			name: "a password in a cookie",
			token: passwordToken(`{"username":{"in":"header","name":"X-User"},` +
				`"password":{"in":"cookie","name":"pass"}}`),
			wantReason: oauth.PlacementInvalidMethod, wantErr: `method.password.in "cookie"`,
		},
		{
			name: "a password token without a username",
			token: &oauth.TokenResponse{
				AccessToken: password, TokenType: oauth.TokenTypeKeycardPassword,
				Method: json.RawMessage(`{"username":{"in":"header","name":"X-User"},` +
					`"password":{"in":"header","name":"X-Pass"}}`),
			},
			wantReason: oauth.PlacementInvalidCredential, wantErr: "username is missing",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			issued := credential.Issued{Value: tc.token.AccessToken, Token: tc.token}
			writer, err := issued.Writer(bearerPlacement)
			assert.Nil(t, writer, "a refused token has no writer")
			require.ErrorContains(t, err, tc.wantErr, "message")
			var placementErr *oauth.CredentialPlacementError
			require.ErrorAs(t, err, &placementErr, "Writer")
			assert.Equal(t, tc.wantReason, placementErr.Reason, "reason")
			assert.NotContains(t, err.Error(), tc.token.AccessToken, "the message never holds the credential")
		})
	}
}

// TestAnIssuedCredentialWithoutAMethodUsesThePlacement checks that a
// credential without a token response goes where the endpoint placement
// says, and that Validate still refuses one the placement cannot write.
func TestAnIssuedCredentialWithoutAMethodUsesThePlacement(t *testing.T) {
	t.Parallel()
	writer, err := credential.Issued{Value: secret}.Writer(bearerPlacement)
	require.NoError(t, err, "Writer")
	out := workloadRequest(t)
	require.NoError(t, writer.Write(out, secret), "Write")
	assert.Equal(t, "Bearer "+secret, out.Header.Get("Authorization"), "the placement header")

	_, err = credential.Issued{Value: "a\nb"}.Writer(bearerPlacement)
	require.ErrorContains(t, err, "invalid credential: contains an invalid character", "Validate")
}

// TestIssuedWireFormsCoverTheBasicHeader checks that Redact covers the
// credential and the base64 a Basic token writes under the zone's user_id.
func TestIssuedWireFormsCoverTheBasicHeader(t *testing.T) {
	t.Parallel()
	issued := credential.Issued{Value: apiKey, Token: &oauth.TokenResponse{
		AccessToken: apiKey, TokenType: oauth.TokenTypeBasic, UserID: "zone-user",
	}}
	forms := issued.WireForms(bearerPlacement)
	assert.Equal(t, []string{apiKey, "em9uZS11c2VyOmtjLWFwaS1rZXk="}, forms, "WireForms")
	assert.Equal(t, "header Basic [redacted] key [redacted]",
		credential.Redact("header "+basicHeader("zone-user", apiKey)+" key "+apiKey, forms), "Redact")
}

// TestIssuedWireFormsCoverTheUsername checks that Redact covers both values
// a Keycard-Password token writes, in the raw form a header holds and the
// escaped form a query holds.
func TestIssuedWireFormsCoverTheUsername(t *testing.T) {
	t.Parallel()
	issued := credential.Issued{Value: "p w", Token: &oauth.TokenResponse{
		AccessToken: "p w", TokenType: oauth.TokenTypeKeycardPassword, Username: "u@x",
	}}
	forms := issued.WireForms(bearerPlacement)
	assert.Equal(t, []string{"p w", "u@x"}, forms, "WireForms")
	assert.Equal(t, "header [redacted] query ?user=[redacted]&pass=[redacted]",
		credential.Redact("header u@x query ?user=u%40x&pass=p+w", forms), "Redact")
}

// TestRedactReplacesTheLongerSecretFirst checks that a secret inside another
// secret does not leave part of the longer one in the text, in raw or escaped
// form.
func TestRedactReplacesTheLongerSecretFirst(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		secrets []string
		text    string
		want    string
	}{
		{
			name: "a password inside the username", secrets: []string{"ab", "xaby"},
			text: "user=xaby pass=ab", want: "user=[redacted] pass=[redacted]",
		},
		{
			name: "a password inside the escaped username", secrets: []string{"zq", "u@zq"},
			text: "?user=u%40zq&pass=zq", want: "?user=[redacted]&pass=[redacted]",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tc.want, credential.Redact(tc.text, tc.secrets), "Redact")
		})
	}
}
