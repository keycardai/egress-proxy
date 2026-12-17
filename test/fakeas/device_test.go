package fakeas_test

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keycardai/egress-proxy/test/fakeas"
)

const (
	// zoneURL is the issuer that the server derives from a recorder request.
	zoneURL     = "http://example.com"
	otherClient = "other-app"
	otherScope  = "openid offline_access"
	deviceGrant = "urn:ietf:params:oauth:grant-type:device_code"
)

// secrets returns the client secret of each client the device tests know.
func secrets() map[string]string {
	return map[string]string{client: "secret", otherClient: "other-secret"}
}

// clock is a time source that a test moves by hand, so a case reaches the
// poll interval and the device code expiry without waiting.
type clock struct{ now time.Time }

func (c *clock) Now() time.Time          { return c.now }
func (c *clock) advance(d time.Duration) { c.now = c.now.Add(d) }

// deviceZone builds a server that knows both clients and reads time from the
// returned clock.
func deviceZone(opts fakeas.Options) (*fakeas.Server, *clock) {
	clk := &clock{now: time.Unix(1800000000, 0)}
	opts.ClientSecrets = secrets()
	opts.Now = clk.Now
	return fakeas.New(opts), clk
}

// send posts form to path as sender and decodes the answer. An empty sender
// omits client authentication. A response with no body decodes to nil.
func send(t *testing.T, zone http.Handler, path string, form url.Values, sender string) (answer, map[string]any) {
	t.Helper()
	req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, path, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if sender != "" {
		req.SetBasicAuth(sender, secrets()[sender])
	}
	recorder := httptest.NewRecorder()
	zone.ServeHTTP(recorder, req)
	var body map[string]any
	if recorder.Body.Len() > 0 {
		require.NoError(t, json.Unmarshal(recorder.Body.Bytes(), &body), "decode %s", recorder.Body)
	}
	got := answer{status: recorder.Code}
	got.code, _ = body["error"].(string)
	got.description, _ = body["error_description"].(string)
	return got, body
}

// authorize starts a device authorization for the client app and returns
// its device code and user code.
func authorize(t *testing.T, zone *fakeas.Server) (string, string) {
	t.Helper()
	got, body := send(t, zone, fakeas.DevicePath, url.Values{"scope": {otherScope}}, client)
	require.Equal(t, answer{status: http.StatusOK}, got, "the device authorization")
	deviceCode, _ := body["device_code"].(string)
	userCode, _ := body["user_code"].(string)
	require.NotEmpty(t, deviceCode, "device_code")
	require.NotEmpty(t, userCode, "user_code")
	return deviceCode, userCode
}

// poll redeems deviceCode as sender.
func poll(t *testing.T, zone *fakeas.Server, deviceCode, sender string) (answer, map[string]any) {
	t.Helper()
	return send(t, zone, fakeas.TokenPath, url.Values{"grant_type": {deviceGrant}, "device_code": {deviceCode}}, sender)
}

// approved runs a device authorization to its token response and returns the
// refresh token and the user code.
func approved(t *testing.T, zone *fakeas.Server) (string, string) {
	t.Helper()
	deviceCode, userCode := authorize(t, zone)
	require.NoError(t, zone.Approve(userCode), "approve")
	got, body := poll(t, zone, deviceCode, client)
	require.Equal(t, answer{status: http.StatusOK}, got, "the device_code grant")
	refreshToken, _ := body["refresh_token"].(string)
	require.NotEmpty(t, refreshToken, "refresh_token")
	return refreshToken, userCode
}

// refresh presents refreshToken as the client app for the test resource.
func refresh(t *testing.T, zone *fakeas.Server, refreshToken string) (answer, map[string]any) {
	t.Helper()
	form := url.Values{"grant_type": {"refresh_token"}, "refresh_token": {refreshToken}, "resource": {resource}}
	return send(t, zone, fakeas.TokenPath, form, client)
}

// claims decodes the payload of the access token in a token response.
func claims(t *testing.T, body map[string]any) map[string]any {
	t.Helper()
	token, _ := body["access_token"].(string)
	parts := strings.Split(token, ".")
	require.Len(t, parts, 3, "the access token is a JWT: %q", token)
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	require.NoError(t, err, "decode the access token payload")
	var decoded map[string]any
	require.NoError(t, json.Unmarshal(payload, &decoded), "decode %s", payload)
	return decoded
}

// last returns the newest request the server recorded.
func last(t *testing.T, zone *fakeas.Server) fakeas.Request {
	t.Helper()
	requests := zone.Requests()
	require.NotEmpty(t, requests, "the server records the request")
	return requests[len(requests)-1]
}

// TestMetadata pins the endpoints and grant types that discovery advertises.
func TestMetadata(t *testing.T) {
	t.Parallel()
	recorder := httptest.NewRecorder()
	fakeas.New(fakeas.Options{}).ServeHTTP(recorder,
		httptest.NewRequestWithContext(t.Context(), http.MethodGet, fakeas.MetadataPath, nil))
	require.Equal(t, http.StatusOK, recorder.Code, "status")

	var body map[string]any
	require.NoError(t, json.Unmarshal(recorder.Body.Bytes(), &body), "decode %s", recorder.Body)
	assert.Equal(t, map[string]any{
		"issuer":                        zoneURL,
		"token_endpoint":                zoneURL + "/oauth2/token",
		"device_authorization_endpoint": zoneURL + "/oauth2/device_authorization",
		"revocation_endpoint":           zoneURL + "/oauth2/revoke",
		"grant_types_supported": []any{
			"urn:ietf:params:oauth:grant-type:token-exchange",
			"urn:ietf:params:oauth:grant-type:device_code",
			"refresh_token",
		},
		"token_endpoint_auth_methods_supported": []any{"client_secret_basic", "private_key_jwt"},
	}, body, "the metadata")
}

// TestDeviceAuthorization pins the device authorization response and each
// refusal of the endpoint.
func TestDeviceAuthorization(t *testing.T) {
	t.Parallel()
	trusted, err := fakeas.NewSigner(issuer, audience)
	require.NoError(t, err, "build the trusted signer")
	assertion, err := trusted.Token(actor)
	require.NoError(t, err, "mint the assertion")

	tests := []struct {
		name   string
		method string
		form   url.Values
		sender string
		want   answer
		// wantActor is the assertion subject the server recorded.
		wantActor string
		// unrecorded is true for a request the server does not retain.
		unrecorded bool
	}{
		{
			name:   "a client secret starts an authorization",
			form:   url.Values{"scope": {"openid offline_access"}},
			sender: client,
			want:   answer{status: http.StatusOK},
		},
		{
			name: "a client assertion starts an authorization",
			form: url.Values{
				"scope":                 {"offline_access"},
				"client_id":             {client},
				"client_assertion_type": {"urn:ietf:params:oauth:client-assertion-type:jwt-bearer"},
				"client_assertion":      {assertion},
			},
			want:      answer{status: http.StatusOK},
			wantActor: actor,
		},
		{
			name: "a request without client authentication is refused",
			form: url.Values{"scope": {"openid offline_access"}, "client_id": {client}},
			want: answer{
				status: http.StatusUnauthorized, code: "invalid_client",
				description: "the request authenticates with neither a client secret nor a client assertion",
			},
		},
		{
			name:   "a scope without offline_access is refused",
			form:   url.Values{"scope": {"openid offline_access_not"}},
			sender: client,
			want: answer{
				status: http.StatusBadRequest, code: "invalid_scope",
				description: "a device authorization must ask for offline_access",
			},
		},
		{
			name:   "a request without a scope is refused",
			form:   url.Values{},
			sender: client,
			want: answer{
				status: http.StatusBadRequest, code: "invalid_scope",
				description: "a device authorization must ask for offline_access",
			},
		},
		{
			name:   "a GET is refused",
			method: http.MethodGet,
			sender: client,
			want: answer{
				status: http.StatusMethodNotAllowed, code: "invalid_request",
				description: "the endpoint takes a POST",
			},
			unrecorded: true,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			zone, _ := deviceZone(fakeas.Options{
				AssertionClients: []string{client},
				Assertions:       trusted.Verifier(),
			})
			var got answer
			var body map[string]any
			if tc.method == http.MethodGet {
				recorder := httptest.NewRecorder()
				zone.ServeHTTP(recorder, httptest.NewRequestWithContext(t.Context(), tc.method, fakeas.DevicePath, nil))
				require.NoError(t, json.Unmarshal(recorder.Body.Bytes(), &body), "decode %s", recorder.Body)
				got = answer{status: recorder.Code}
				got.code, _ = body["error"].(string)
				got.description, _ = body["error_description"].(string)
			} else {
				got, body = send(t, zone, fakeas.DevicePath, tc.form, tc.sender)
			}

			assert.Equal(t, tc.want, got, "the answer")
			if tc.unrecorded {
				assert.Empty(t, zone.Requests(), "the server does not retain the request")
				return
			}
			record := last(t, zone)
			assert.Equal(t, fakeas.DevicePath, record.Path, "the recorded path")
			assert.Equal(t, client, record.ClientID, "the recorded client")
			assert.Equal(t, tc.wantActor, record.Actor, "the recorded actor")
			assert.Equal(t, tc.want.code, record.Error, "the recorded error")
			if tc.want.code != "" {
				assert.NotContains(t, body, "device_code", "a refusal issues no device code")
				assert.Empty(t, record.UserCode, "a refusal records no user code")
				return
			}
			userCode, _ := body["user_code"].(string)
			assert.Regexp(t, `^[A-Z2-7]{4}-[A-Z2-7]{4}$`, userCode, "user_code")
			assert.Equal(t, userCode, record.UserCode, "the recorded user code")
			deviceCode, _ := body["device_code"].(string)
			assert.Regexp(t, `^dc-[A-Z2-7]{26}$`, deviceCode, "device_code")
			delete(body, "device_code")
			assert.Equal(t, map[string]any{
				"user_code":                 userCode,
				"verification_uri":          zoneURL + "/device",
				"verification_uri_complete": zoneURL + "/device?user_code=" + userCode,
				"expires_in":                float64(600),
				"interval":                  float64(5),
			}, body, "the device authorization response")
		})
	}
}

// step is one move in a device_code grant case.
type step struct {
	// wait moves the clock before the step acts.
	wait time.Duration
	// decide is "approve" or "deny" for the owner's decision, and empty for a
	// poll.
	decide string
	// sender polls. The default is the client that started the flow.
	sender string
	// want is the answer to the poll.
	want answer
}

// TestDeviceCodeGrant pins every answer to a poll. Each case starts one
// device authorization and walks it through its steps on a clock the case
// moves.
func TestDeviceCodeGrant(t *testing.T) {
	t.Parallel()
	const (
		approve = "approve"
		deny    = "deny"
	)
	ok := answer{status: http.StatusOK}
	pending := answer{
		status: http.StatusBadRequest, code: "authorization_pending", description: "the owner has not decided",
	}
	slowDown := answer{
		status: http.StatusBadRequest, code: "slow_down",
		description: "the poll came sooner than the interval allows",
	}
	denied := answer{
		status: http.StatusBadRequest, code: "access_denied",
		description: "the owner refused the device authorization",
	}
	expired := answer{status: http.StatusBadRequest, code: "expired_token", description: "the device code expired"}
	notRedeemable := answer{
		status: http.StatusBadRequest, code: "invalid_grant",
		description: "the device code is not one this client can redeem",
	}

	tests := []struct {
		name  string
		steps []step
	}{
		{name: "a poll before the decision is pending", steps: []step{{want: pending}}},
		{
			name: "a poll sooner than the interval is told to slow down",
			steps: []step{
				{want: pending},
				{wait: 5*time.Second - time.Nanosecond, want: slowDown},
				{wait: 5 * time.Second, want: pending},
			},
		},
		{name: "a poll after a denial is denied", steps: []step{{decide: deny}, {want: denied}}},
		{
			name:  "a poll at the end of the lifetime is expired",
			steps: []step{{wait: 10 * time.Minute, want: expired}},
		},
		{
			name:  "a poll just inside the lifetime is pending",
			steps: []step{{wait: 10*time.Minute - time.Nanosecond, want: pending}},
		},
		{
			name:  "an approval that nobody redeemed in time is expired",
			steps: []step{{decide: approve}, {wait: 10 * time.Minute, want: expired}},
		},
		{name: "a poll after the approval gets the tokens", steps: []step{{decide: approve}, {want: ok}}},
		{
			name: "an early poll after the approval is told to slow down",
			steps: []step{
				{want: pending},
				{decide: approve},
				{wait: time.Second, want: slowDown},
				{wait: 5 * time.Second, want: ok},
			},
		},
		{
			name:  "a device code is good for one token response",
			steps: []step{{decide: approve}, {want: ok}, {wait: 5 * time.Second, want: notRedeemable}},
		},
		{
			name: "another client cannot redeem the device code",
			steps: []step{
				{decide: approve},
				{sender: otherClient, want: notRedeemable},
				{want: ok},
			},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			zone, clk := deviceZone(fakeas.Options{})
			deviceCode, userCode := authorize(t, zone)

			for i, move := range tc.steps {
				clk.advance(move.wait)
				switch move.decide {
				case approve:
					require.NoError(t, zone.Approve(userCode), "step %d: approve", i)
					continue
				case deny:
					require.NoError(t, zone.Deny(userCode), "step %d: deny", i)
					continue
				}
				sender := move.sender
				if sender == "" {
					sender = client
				}
				got, body := poll(t, zone, deviceCode, sender)

				assert.Equal(t, move.want, got, "step %d: the answer", i)
				record := last(t, zone)
				assert.Equal(t, fakeas.TokenPath, record.Path, "step %d: the recorded path", i)
				assert.Equal(t, deviceGrant, record.Grant, "step %d: the recorded grant", i)
				assert.Equal(t, sender, record.ClientID, "step %d: the recorded client", i)
				assert.Equal(t, move.want.code, record.Error, "step %d: the recorded error", i)
				if sender == client {
					assert.Equal(t, userCode, record.UserCode, "step %d: the recorded user code", i)
				} else {
					assert.Empty(t, record.UserCode, "step %d: another client's poll names no user code", i)
				}
				if move.want.code != "" {
					assert.NotContains(t, body, "access_token", "step %d: a refusal issues no access token", i)
					assert.NotContains(t, body, "refresh_token", "step %d: a refusal issues no refresh token", i)
					continue
				}
				assert.Equal(t, map[string]any{
					"iss": zoneURL, "sub": "owner", "client_id": client,
					"iat": float64(clk.now.Unix()), "exp": float64(clk.now.Unix() + 300),
					"jti": claims(t, body)["jti"],
				}, claims(t, body), "step %d: the access token claims", i)
				assert.Regexp(t, `^rt-[A-Z2-7]{26}$`, body["refresh_token"], "step %d: refresh_token", i)
				delete(body, "access_token")
				delete(body, "refresh_token")
				assert.Equal(t, map[string]any{
					"token_type": "Bearer", "expires_in": float64(300), "scope": otherScope,
				}, body, "step %d: the token response", i)
			}
		})
	}
}

// TestDeviceCodeGrantRefusals pins the answers to a device_code request that
// does not match a device authorization of the client.
func TestDeviceCodeGrantRefusals(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name   string
		form   url.Values
		sender string
		want   answer
	}{
		{
			name:   "an unknown device code is refused",
			form:   url.Values{"device_code": {"dc-unknown"}},
			sender: client,
			want: answer{
				status: http.StatusBadRequest, code: "invalid_grant",
				description: "the device code is not one this client can redeem",
			},
		},
		{
			name:   "a request without a device code is refused",
			form:   url.Values{},
			sender: client,
			want: answer{
				status: http.StatusBadRequest, code: "invalid_request",
				description: "the device_code grant sends no device_code",
			},
		},
		{
			name: "a request without client authentication is refused",
			// device is replaced with the device code of an approved flow.
			form: url.Values{"device_code": {"device"}, "client_id": {client}},
			want: answer{
				status: http.StatusUnauthorized, code: "invalid_client",
				description: "the request authenticates with neither a client secret nor a client assertion",
			},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			zone, _ := deviceZone(fakeas.Options{})
			deviceCode, userCode := authorize(t, zone)
			require.NoError(t, zone.Approve(userCode), "approve")
			tc.form.Set("grant_type", deviceGrant)
			if tc.form.Get("device_code") == "device" {
				tc.form.Set("device_code", deviceCode)
			}

			got, body := send(t, zone, fakeas.TokenPath, tc.form, tc.sender)

			assert.Equal(t, tc.want, got, "the answer")
			assert.NotContains(t, body, "access_token", "a refusal issues no access token")
			assert.NotContains(t, body, "refresh_token", "a refusal issues no refresh token")
			record := last(t, zone)
			assert.Equal(t, tc.want.code, record.Error, "the recorded error")
			assert.Empty(t, record.UserCode, "the recorded user code")
		})
	}
}

// TestDecision pins what Approve, Deny and the control routes answer for each
// state of a device authorization, and that a control request is not
// recorded.
func TestDecision(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		// before prepares the flow and returns the user code to decide.
		before func(t *testing.T, zone *fakeas.Server, clk *clock, userCode string) string
		// wantErr is the error of Approve and Deny.
		wantErr error
		// want is the answer of the control routes.
		want answer
		// wantPoll is the poll answer after a refused decision. Zero uses the
		// decision's own expected poll answer.
		wantPoll answer
	}{
		{
			name: "a pending authorization takes a decision",
			want: answer{status: http.StatusNoContent},
		},
		{
			name:    "an unknown user code is refused",
			before:  func(*testing.T, *fakeas.Server, *clock, string) string { return "NONE-NONE" },
			wantErr: fakeas.ErrUnknownUserCode,
			want:    answer{status: http.StatusNotFound, code: "unknown_user_code"},
			wantPoll: answer{
				status: http.StatusBadRequest, code: "authorization_pending",
				description: "the owner has not decided",
			},
		},
		{
			name: "a decided authorization takes no second decision",
			before: func(t *testing.T, zone *fakeas.Server, _ *clock, userCode string) string {
				t.Helper()
				require.NoError(t, zone.Deny(userCode), "the first decision")
				return userCode
			},
			wantErr: fakeas.ErrNotPending,
			want:    answer{status: http.StatusConflict, code: "not_pending"},
			wantPoll: answer{
				status: http.StatusBadRequest, code: "access_denied",
				description: "the owner refused the device authorization",
			},
		},
		{
			name: "an expired authorization takes no decision",
			before: func(_ *testing.T, _ *fakeas.Server, clk *clock, userCode string) string {
				clk.advance(10 * time.Minute)
				return userCode
			},
			wantErr: fakeas.ErrNotPending,
			want:    answer{status: http.StatusConflict, code: "not_pending"},
			wantPoll: answer{
				status: http.StatusBadRequest, code: "expired_token",
				description: "the device code expired",
			},
		},
	}
	decisions := []struct {
		name string
		path string
		call func(*fakeas.Server, string) error
		// want is the answer to a poll after the decision took effect.
		want answer
	}{
		{
			name: "approve", path: fakeas.ApprovePath, call: (*fakeas.Server).Approve,
			want: answer{status: http.StatusOK},
		},
		{
			name: "deny", path: fakeas.DenyPath, call: (*fakeas.Server).Deny,
			want: answer{
				status: http.StatusBadRequest, code: "access_denied",
				description: "the owner refused the device authorization",
			},
		},
	}
	for _, tc := range tests {
		for _, decision := range decisions {
			prepare := func(t *testing.T) (*fakeas.Server, string, string) {
				t.Helper()
				zone, clk := deviceZone(fakeas.Options{})
				deviceCode, userCode := authorize(t, zone)
				if tc.before != nil {
					userCode = tc.before(t, zone, clk, userCode)
				}
				return zone, deviceCode, userCode
			}
			check := func(t *testing.T, zone *fakeas.Server, deviceCode string) {
				t.Helper()
				wantPoll := decision.want
				if tc.wantErr != nil {
					wantPoll = tc.wantPoll
				}
				got, _ := poll(t, zone, deviceCode, client)
				assert.Equal(t, wantPoll, got, "the poll after the decision")
			}
			t.Run(tc.name+"/"+decision.name+"/method", func(t *testing.T) {
				t.Parallel()
				zone, deviceCode, userCode := prepare(t)
				require.ErrorIs(t, decision.call(zone, userCode), tc.wantErr, "the decision")
				check(t, zone, deviceCode)
			})
			t.Run(tc.name+"/"+decision.name+"/route", func(t *testing.T) {
				t.Parallel()
				zone, deviceCode, userCode := prepare(t)
				recorded := len(zone.Requests())
				got, _ := send(t, zone, decision.path, url.Values{"user_code": {userCode}}, "")
				assert.Equal(t, tc.want, got, "the control route answer")
				assert.Len(t, zone.Requests(), recorded, "the server does not retain a control request")
				check(t, zone, deviceCode)
			})
		}
	}
}

// TestRefreshGrant pins the refresh_token grant. Every case presents a
// refresh token to a server that issued one to the client app, then checks
// whether that issued token still refreshes.
func TestRefreshGrant(t *testing.T) {
	t.Parallel()
	const refused = "https://not-a-dependency.example/"
	notUsable := answer{
		status: http.StatusBadRequest, code: "invalid_grant",
		description: "the refresh token is not one this client can use",
	}
	tests := []struct {
		name string
		opts fakeas.Options
		// token is the refresh token to present. The default is the issued one.
		token    func(t *testing.T, zone *fakeas.Server, issued string) string
		omit     bool
		resource string
		sender   string
		want     answer
		// wantRotated is true when the answer holds a new refresh token and the
		// presented one stops working.
		wantRotated bool
	}{
		{
			name:     "a refresh names the resource as the audience",
			resource: resource, sender: client, want: answer{status: http.StatusOK},
		},
		{name: "a refresh without a resource has no audience", sender: client, want: answer{status: http.StatusOK}},
		{
			name:     "a refresh without client authentication is refused",
			resource: resource,
			want: answer{
				status: http.StatusUnauthorized, code: "invalid_client",
				description: "the request authenticates with neither a client secret nor a client assertion",
			},
		},
		{
			name:     "a refresh token presented by another client is refused",
			resource: resource, sender: otherClient, want: notUsable,
		},
		{
			name:     "an unknown refresh token is refused",
			token:    func(*testing.T, *fakeas.Server, string) string { return "rt-unknown" },
			resource: resource, sender: client, want: notUsable,
		},
		{
			name: "a revoked refresh token is refused",
			token: func(t *testing.T, zone *fakeas.Server, _ string) string {
				t.Helper()
				revoked, _ := approved(t, zone)
				got, _ := send(t, zone, fakeas.RevokePath, url.Values{"token": {revoked}}, client)
				require.Equal(t, answer{status: http.StatusOK}, got, "revoke")
				return revoked
			},
			resource: resource, sender: client, want: notUsable,
		},
		{
			name: "a refresh without a refresh token is refused",
			omit: true, resource: resource, sender: client,
			want: answer{
				status: http.StatusBadRequest, code: "invalid_request",
				description: "the refresh_token grant sends no refresh_token",
			},
		},
		{
			name:     "a refused resource gets the configured code",
			opts:     fakeas.Options{RefusedResources: map[string]fakeas.Refusal{refused: {Code: "access_denied"}}},
			resource: refused, sender: client,
			want: answer{
				status: http.StatusBadRequest, code: "access_denied",
				description: "this server refuses a refresh for " + refused,
			},
		},
		{
			name: "a refused resource gets the configured status",
			opts: fakeas.Options{RefusedResources: map[string]fakeas.Refusal{
				refused: {Code: "invalid_target", Status: http.StatusForbidden},
			}},
			resource: refused, sender: client,
			want: answer{
				status: http.StatusForbidden, code: "invalid_target",
				description: "this server refuses a refresh for " + refused,
			},
		},
		{
			name:     "a refused resource leaves the other resources alone",
			opts:     fakeas.Options{RefusedResources: map[string]fakeas.Refusal{refused: {Code: "access_denied"}}},
			resource: resource, sender: client, want: answer{status: http.StatusOK},
		},
		{
			name:     "a rotating server replaces the refresh token",
			opts:     fakeas.Options{RotateRefreshTokens: true},
			resource: resource, sender: client, want: answer{status: http.StatusOK}, wantRotated: true,
		},
		{
			name: "a rotating server keeps the token of a refused refresh",
			opts: fakeas.Options{
				RotateRefreshTokens: true,
				RefusedResources:    map[string]fakeas.Refusal{refused: {Code: "access_denied"}},
			},
			resource: refused, sender: client,
			want: answer{
				status: http.StatusBadRequest, code: "access_denied",
				description: "this server refuses a refresh for " + refused,
			},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			zone, clk := deviceZone(tc.opts)
			issued, userCode := approved(t, zone)
			presented := issued
			if tc.token != nil {
				presented = tc.token(t, zone, issued)
			}
			form := url.Values{"grant_type": {"refresh_token"}, "refresh_token": {presented}}
			if tc.omit {
				form.Del("refresh_token")
			}
			if tc.resource != "" {
				form.Set("resource", tc.resource)
			}

			got, body := send(t, zone, fakeas.TokenPath, form, tc.sender)

			assert.Equal(t, tc.want, got, "the answer")
			record := last(t, zone)
			assert.Equal(t, "refresh_token", record.Grant, "the recorded grant")
			assert.Equal(t, tc.resource, record.Resource, "the recorded resource")
			assert.Equal(t, tc.want.code, record.Error, "the recorded error")
			if tc.sender == client && presented == issued && !tc.omit {
				assert.Equal(t, userCode, record.UserCode, "the recorded user code")
			} else {
				assert.Empty(t, record.UserCode, "the recorded user code")
			}

			next := issued
			if tc.want.code != "" {
				assert.NotContains(t, body, "access_token", "a refusal issues no access token")
				assert.NotContains(t, body, "refresh_token", "a refusal issues no refresh token")
			} else {
				want := map[string]any{
					"iss": zoneURL, "sub": "owner", "client_id": client,
					"iat": float64(clk.now.Unix()), "exp": float64(clk.now.Unix() + 300),
					"jti": claims(t, body)["jti"],
				}
				if tc.resource != "" {
					want["aud"] = tc.resource
				}
				assert.Equal(t, want, claims(t, body), "the access token claims")
				delete(body, "access_token")
				wantBody := map[string]any{"token_type": "Bearer", "expires_in": float64(300)}
				if tc.wantRotated {
					rotated, _ := body["refresh_token"].(string)
					assert.Regexp(t, `^rt-[A-Z2-7]{26}$`, rotated, "the rotated refresh token")
					assert.NotEqual(t, issued, rotated, "the rotated refresh token is new")
					wantBody["refresh_token"] = rotated
					next = rotated

					stale, _ := refresh(t, zone, issued)
					assert.Equal(t, notUsable, stale, "the replaced refresh token")
				}
				assert.Equal(t, wantBody, body, "the token response")
			}
			again, _ := refresh(t, zone, next)
			assert.Equal(t, answer{status: http.StatusOK}, again, "the live refresh token still refreshes")
		})
	}
}

// TestAccessTokensDiffer checks that two refreshes for one resource return
// different access tokens, so a test can tell a cached token from a new one.
func TestAccessTokensDiffer(t *testing.T) {
	t.Parallel()
	zone, _ := deviceZone(fakeas.Options{})
	issued, _ := approved(t, zone)
	_, first := refresh(t, zone, issued)
	_, second := refresh(t, zone, issued)
	require.NotEmpty(t, first["access_token"], "the first access token")
	assert.NotEqual(t, first["access_token"], second["access_token"], "the second access token")
}

// TestRevocation pins the revocation endpoint. Every case sends one
// revocation to a server that issued a refresh token to the client app, then
// checks whether that token still refreshes.
func TestRevocation(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		// token is the token to revoke. The default is the issued one.
		token       string
		omit        bool
		sender      string
		want        answer
		wantRevoked bool
	}{
		{
			name:   "the client revokes its refresh token",
			sender: client, want: answer{status: http.StatusOK}, wantRevoked: true,
		},
		{name: "an unknown token gets 200", token: "rt-unknown", sender: client, want: answer{status: http.StatusOK}},
		{
			name: "a revocation without client authentication is refused",
			want: answer{
				status: http.StatusUnauthorized, code: "invalid_client",
				description: "the request authenticates with neither a client secret nor a client assertion",
			},
		},
		{
			name:   "another client cannot revoke the token",
			sender: otherClient,
			want: answer{
				status: http.StatusBadRequest, code: "invalid_grant",
				description: "the token belongs to another client",
			},
		},
		{
			name: "a revocation without a token is refused",
			omit: true, sender: client,
			want: answer{
				status: http.StatusBadRequest, code: "invalid_request",
				description: "the revocation sends no token",
			},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			zone, _ := deviceZone(fakeas.Options{})
			issued, userCode := approved(t, zone)
			form := url.Values{"token": {issued}, "token_type_hint": {"refresh_token"}}
			if tc.token != "" {
				form.Set("token", tc.token)
			}
			if tc.omit {
				form.Del("token")
			}

			got, body := send(t, zone, fakeas.RevokePath, form, tc.sender)

			assert.Equal(t, tc.want, got, "the answer")
			if tc.want.code == "" {
				assert.Nil(t, body, "a revocation answers with no body")
			}
			record := last(t, zone)
			assert.Equal(t, fakeas.RevokePath, record.Path, "the recorded path")
			assert.Equal(t, tc.want.code, record.Error, "the recorded error")
			if tc.wantRevoked {
				assert.Equal(t, userCode, record.UserCode, "the recorded user code")
			} else {
				assert.Empty(t, record.UserCode, "the recorded user code")
			}

			after, _ := refresh(t, zone, issued)
			if tc.wantRevoked {
				assert.Equal(t, answer{
					status: http.StatusBadRequest, code: "invalid_grant",
					description: "the refresh token is not one this client can use",
				}, after, "a refresh with the revoked token")
			} else {
				assert.Equal(t, answer{status: http.StatusOK}, after, "the token still refreshes")
			}
		})
	}
}

// TestLogExchangesDeviceLines pins the line that LogExchanges writes for each
// device mode request, and that no line holds a device code or a token.
func TestLogExchangesDeviceLines(t *testing.T) {
	t.Parallel()
	zone, clk := deviceZone(fakeas.Options{})
	var log bytes.Buffer
	logged := fakeas.LogExchanges(zone, &log)

	_, body := send(t, logged, fakeas.DevicePath, url.Values{"scope": {otherScope}}, client)
	deviceCode, _ := body["device_code"].(string)
	userCode, _ := body["user_code"].(string)
	require.NotEmpty(t, deviceCode, "device_code")
	form := url.Values{"grant_type": {deviceGrant}, "device_code": {deviceCode}}
	send(t, logged, fakeas.TokenPath, form, client)
	send(t, logged, fakeas.ApprovePath, url.Values{"user_code": {userCode}}, "")
	clk.advance(5 * time.Second)
	_, body = send(t, logged, fakeas.TokenPath, form, client)
	refreshToken, _ := body["refresh_token"].(string)
	require.NotEmpty(t, refreshToken, "refresh_token")
	form = url.Values{"grant_type": {"refresh_token"}, "refresh_token": {refreshToken}, "resource": {resource}}
	_, body = send(t, logged, fakeas.TokenPath, form, client)
	accessToken, _ := body["access_token"].(string)
	require.NotEmpty(t, accessToken, "access_token")
	send(t, logged, fakeas.RevokePath, url.Values{"token": {refreshToken}}, client)

	prefix := "device path=/oauth2/"
	suffix := " client=" + client
	assert.Equal(t, []string{
		prefix + "device_authorization grant=" + suffix + ` resource= user_code=` + userCode + ` error=""`,
		prefix + "token grant=" + deviceGrant + suffix + ` resource= user_code=` + userCode +
			` error="authorization_pending"`,
		prefix + "token grant=" + deviceGrant + suffix + ` resource= user_code=` + userCode + ` error=""`,
		prefix + "token grant=refresh_token" + suffix + ` resource=` + resource + ` user_code=` + userCode + ` error=""`,
		prefix + "revoke grant=" + suffix + ` resource= user_code=` + userCode + ` error=""`,
	}, strings.Split(strings.TrimSuffix(log.String(), "\n"), "\n"), "the log")
	for name, secret := range map[string]string{
		"device code": deviceCode, "refresh token": refreshToken, "access token": accessToken,
	} {
		assert.NotContains(t, log.String(), secret, "the log holds the %s", name)
	}
}

// TestRefreshRejectsMultipleResources checks that a refresh naming more than
// one resource parameter returns invalid_target.
func TestRefreshRejectsMultipleResources(t *testing.T) {
	t.Parallel()
	zone, _ := deviceZone(fakeas.Options{})
	refreshToken, _ := approved(t, zone)
	form := url.Values{
		"grant_type":    {"refresh_token"},
		"refresh_token": {refreshToken},
		"resource":      {resource, "https://other.example/"},
	}
	got, _ := send(t, zone, fakeas.TokenPath, form, client)
	assert.Equal(t, answer{
		status: http.StatusBadRequest, code: "invalid_target",
		description: "this server accepts at most one resource per refresh",
	}, got, "multiple resources")
}

// TestDeviceDurationsRoundUpToWholeSeconds checks that sub-second and
// fractional Interval and DeviceLifetime values round up to whole seconds in
// both the advertised response and the enforced timing.
func TestDeviceDurationsRoundUpToWholeSeconds(t *testing.T) {
	t.Parallel()
	zone, clk := deviceZone(fakeas.Options{
		Interval:       1500 * time.Millisecond,
		DeviceLifetime: 500 * time.Millisecond,
	})
	got, body := send(t, zone, fakeas.DevicePath, url.Values{"scope": {otherScope}}, client)
	require.Equal(t, answer{status: http.StatusOK}, got, "device authorization")
	assert.Equal(t, map[string]any{"interval": float64(2), "expires_in": float64(1)},
		map[string]any{"interval": body["interval"], "expires_in": body["expires_in"]},
		"fractional durations round up to whole seconds")

	// A poll after 1s on a 2s interval must still get slow_down when not expired.
	zone2, clk2 := deviceZone(fakeas.Options{
		Interval:       1500 * time.Millisecond,
		DeviceLifetime: 10 * time.Second,
	})
	deviceCode, _ := authorize(t, zone2)
	got, _ = poll(t, zone2, deviceCode, client)
	require.Equal(t, "authorization_pending", got.code, "first poll")
	clk2.advance(1500 * time.Millisecond)
	got, _ = poll(t, zone2, deviceCode, client)
	assert.Equal(t, "slow_down", got.code, "1.5s is shorter than the rounded 2s interval")
	clk2.advance(2 * time.Second)
	got, _ = poll(t, zone2, deviceCode, client)
	assert.Equal(t, "authorization_pending", got.code, "2s meets the rounded interval")
	_ = clk
}

// TestRefreshIgnoresExchangeTokens checks that Options.Tokens only affects
// token exchange and does not leak token_type or method fields into refresh
// responses.
func TestRefreshIgnoresExchangeTokens(t *testing.T) {
	t.Parallel()
	zone, _ := deviceZone(fakeas.Options{
		Tokens: map[string]fakeas.Token{
			resource: {Type: "Keycard-API-Key", UserID: "u-1", Method: json.RawMessage(`{"header":"X-Api-Key"}`)},
		},
	})
	refreshToken, _ := approved(t, zone)
	form := url.Values{
		"grant_type":    {"refresh_token"},
		"refresh_token": {refreshToken},
		"resource":      {resource},
	}
	got, body := send(t, zone, fakeas.TokenPath, form, client)
	require.Equal(t, answer{status: http.StatusOK}, got, "refresh")
	assert.Equal(t, "Bearer", body["token_type"], "token_type")
	assert.NotContains(t, body, "user_id", "user_id")
	assert.NotContains(t, body, "method", "method")
}

// TestRequestGrantEmptyOutsideTokenPath checks that a grant_type parameter
// posted to non-token endpoints is not recorded in Request.Grant.
func TestRequestGrantEmptyOutsideTokenPath(t *testing.T) {
	t.Parallel()
	zone, _ := deviceZone(fakeas.Options{})
	got, _ := send(t, zone, fakeas.DevicePath, url.Values{
		"scope":      {otherScope},
		"grant_type": {"refresh_token"},
	}, client)
	require.Equal(t, answer{status: http.StatusOK}, got, "device authorization")
	requests := zone.Requests()
	require.Len(t, requests, 1, "recorded requests")
	assert.Empty(t, requests[0].Grant, "Grant outside TokenPath")
}
