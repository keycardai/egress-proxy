package fakeas

import (
	"cmp"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strings"
	"time"
)

// DevicePath and RevokePath are the paths that the metadata advertises for
// RFC 8628 device authorization and RFC 7009 revocation. VerificationPath is
// the page the device authorization response names.
const (
	DevicePath       = "/oauth2/device_authorization"
	RevokePath       = "/oauth2/revoke"
	VerificationPath = "/device"
)

// ApprovePath and DenyPath are the control routes that decide a device
// authorization. Each takes a form POST with user_code. No zone serves them.
const (
	ApprovePath = "/_fakeas/device/approve"
	DenyPath    = "/_fakeas/device/deny"
)

// Owner is the sub claim of every token a device authorization leads to.
const Owner = "owner"

// RFC 8628 section 3.5 error codes, RFC 6749 section 5.2 invalid_scope, and
// RFC 8707 section 2 invalid_target.
const (
	codeAuthorizationPending = "authorization_pending"
	codeSlowDown             = "slow_down"
	codeExpiredToken         = "expired_token"
	codeInvalidScope         = "invalid_scope"
	codeInvalidTarget        = "invalid_target"
)

// Error codes returned by the control routes.
const (
	codeUnknownUserCode = "unknown_user_code"
	codeNotPending      = "not_pending"
)

// scopeOffline is the scope that a device authorization must ask for.
const scopeOffline = "offline_access"

const (
	defaultInterval       = 5 * time.Second
	defaultDeviceLifetime = 10 * time.Minute
)

// userCodeHalf is the number of characters on each side of the dash in a
// user code.
const userCodeHalf = 4

// ErrUnknownUserCode is returned by Approve and Deny for a user code that
// the server did not issue.
var ErrUnknownUserCode = errors.New("fakeas: unknown user code")

// ErrNotPending is returned by Approve and Deny for a device authorization
// that is decided or expired.
var ErrNotPending = errors.New("fakeas: the device authorization is not pending")

// Refusal is the error a refresh for a refused resource gets.
type Refusal struct {
	// Code is the OAuth error code.
	Code string
	// Status is the HTTP status. The default is 400.
	Status int
}

// flowState is where a device authorization stands.
type flowState int

const (
	flowPending flowState = iota
	flowApproved
	flowDenied
	flowRedeemed
)

// deviceFlow is one device authorization.
type deviceFlow struct {
	userCode string
	client   string
	scope    string
	expires  time.Time
	state    flowState
	// polled is true once the token endpoint saw the device code, and lastPoll
	// records the timestamp of the most recent poll.
	polled   bool
	lastPoll time.Time
}

// refreshGrant is what a live refresh token stands for.
type refreshGrant struct {
	client   string
	userCode string
}

// Approve records that the owner approved the device authorization with this
// user code. The next poll that is not too early gets the tokens.
func (s *Server) Approve(userCode string) error {
	return s.decide(userCode, flowApproved)
}

// Deny records that the owner refused the device authorization with this
// user code.
func (s *Server) Deny(userCode string) error {
	return s.decide(userCode, flowDenied)
}

func (s *Server) decide(userCode string, state flowState) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	flow, ok := s.userCodes[userCode]
	if !ok {
		return ErrUnknownUserCode
	}
	if flow.state != flowPending || !s.opts.Now().Before(flow.expires) {
		return ErrNotPending
	}
	flow.state = state
	return nil
}

// control answers ApprovePath and DenyPath. It answers 204 for a decision it
// recorded, 404 with unknown_user_code for a user code the server did not
// issue, and 409 with not_pending for an authorization that is decided or
// expired. The server does not retain these requests.
func (s *Server) control(w http.ResponseWriter, r *http.Request, state flowState) {
	if refusal := requestShape(r); refusal != nil {
		writeDenial(w, *refusal)
		return
	}
	err := s.decide(r.PostForm.Get("user_code"), state)
	switch {
	case errors.Is(err, ErrUnknownUserCode):
		writeDenial(w, denial{status: http.StatusNotFound, Code: codeUnknownUserCode})
	case err != nil:
		writeDenial(w, denial{status: http.StatusConflict, Code: codeNotPending})
	default:
		w.WriteHeader(http.StatusNoContent)
	}
}

// deviceAuthorization answers RFC 8628 section 3.1 using the same client
// authentication rules as the token endpoint.
func (s *Server) deviceAuthorization(w http.ResponseWriter, r *http.Request) {
	record, secret, refusal := readRequest(r)
	if refusal != nil {
		writeDenial(w, *refusal)
		return
	}
	response, refusal := s.startFlow(r, &record, secret)
	s.finish(w, record, response, refusal)
}

func (s *Server) startFlow(r *http.Request, record *Request, secret string) (map[string]any, *denial) {
	actor, refusal := s.authenticate(r.Context(), *record, secret)
	record.Actor = actor
	if refusal != nil {
		return nil, refusal
	}
	scope := record.Form.Get("scope")
	if !slices.Contains(strings.Fields(scope), scopeOffline) {
		return nil, badRequest(codeInvalidScope, "a device authorization must ask for "+scopeOffline)
	}
	text := rand.Text()
	userCode := text[:userCodeHalf] + "-" + text[userCodeHalf:2*userCodeHalf]
	deviceCode := "dc-" + rand.Text()

	s.mu.Lock()
	defer s.mu.Unlock()
	flow := &deviceFlow{
		userCode: userCode,
		client:   record.ClientID,
		scope:    scope,
		expires:  s.opts.Now().Add(s.opts.DeviceLifetime),
	}
	s.deviceCodes[deviceCode] = flow
	s.userCodes[userCode] = flow
	record.UserCode = userCode

	page := issuerOf(r) + VerificationPath
	return map[string]any{
		"device_code":               deviceCode,
		"user_code":                 userCode,
		"verification_uri":          page,
		"verification_uri_complete": page + "?user_code=" + userCode,
		fieldExpiresIn:              int(s.opts.DeviceLifetime / time.Second),
		"interval":                  int(s.opts.Interval / time.Second),
	}, nil
}

// deviceGrant answers RFC 8628 section 3.4 for an authenticated client. A
// device code is good for one token response.
func (s *Server) deviceGrant(issuer string, record *Request) (map[string]any, *denial) {
	s.mu.Lock()
	defer s.mu.Unlock()
	code := record.Form.Get("device_code")
	if code == "" {
		return nil, badRequest(codeInvalidRequest, "the device_code grant sends no device_code")
	}
	flow, ok := s.deviceCodes[code]
	if !ok || flow.client != record.ClientID {
		return nil, badRequest(codeInvalidGrant, "the device code is not one this client can redeem")
	}
	record.UserCode = flow.userCode
	if flow.state == flowRedeemed {
		return nil, badRequest(codeInvalidGrant, "the device code is not one this client can redeem")
	}
	if refusal := s.poll(flow); refusal != nil {
		return nil, refusal
	}
	flow.state = flowRedeemed
	response := grantResponse(accessToken(issuer, flow.client, "", s.opts.Now()))
	response["refresh_token"] = s.newRefreshToken(refreshGrant{client: flow.client, userCode: flow.userCode})
	response["scope"] = flow.scope
	return response, nil
}

// poll returns the RFC 8628 section 3.5 denial for a poll that does not return
// tokens. A poll sooner than Options.Interval after the previous one gets
// slow_down.
func (s *Server) poll(flow *deviceFlow) *denial {
	now := s.opts.Now()
	early := flow.polled && now.Sub(flow.lastPoll) < s.opts.Interval
	flow.polled, flow.lastPoll = true, now
	switch {
	case flow.state == flowDenied:
		return badRequest(codeAccessDenied, "the owner refused the device authorization")
	case !now.Before(flow.expires):
		return badRequest(codeExpiredToken, "the device code expired")
	case early:
		return badRequest(codeSlowDown, "the poll came sooner than the interval allows")
	case flow.state == flowPending:
		return badRequest(codeAuthorizationPending, "the owner has not decided")
	default:
		return nil
	}
}

// refreshGrant answers the RFC 6749 section 6 refresh for an authenticated
// client. The resource parameter is the aud claim of the access token.
func (s *Server) refreshGrant(issuer string, record *Request) (map[string]any, *denial) {
	s.mu.Lock()
	defer s.mu.Unlock()
	token := record.Form.Get("refresh_token")
	if token == "" {
		return nil, badRequest(codeInvalidRequest, "the refresh_token grant sends no refresh_token")
	}
	grant, ok := s.refreshTokens[token]
	if !ok || grant.client != record.ClientID {
		return nil, badRequest(codeInvalidGrant, "the refresh token is not one this client can use")
	}
	record.UserCode = grant.userCode
	if len(record.Form["resource"]) > 1 {
		return nil, badRequest(codeInvalidTarget, "this server accepts at most one resource per refresh")
	}
	resource := record.Form.Get("resource")
	if refused, ok := s.opts.RefusedResources[resource]; ok {
		return nil, &denial{
			status:      cmp.Or(refused.Status, http.StatusBadRequest),
			Code:        refused.Code,
			Description: "this server refuses a refresh for " + resource,
		}
	}
	response := grantResponse(accessToken(issuer, grant.client, resource, s.opts.Now()))
	if s.opts.RotateRefreshTokens {
		delete(s.refreshTokens, token)
		response["refresh_token"] = s.newRefreshToken(grant)
	}
	return response, nil
}

// revoke answers RFC 7009. It answers 200 with no body for a token it revoked
// and for a token it does not know. It refuses another client's token with
// invalid_grant and leaves that token valid.
func (s *Server) revoke(w http.ResponseWriter, r *http.Request) {
	record, secret, refusal := readRequest(r)
	if refusal != nil {
		writeDenial(w, *refusal)
		return
	}
	actor, refusal := s.authenticate(r.Context(), record, secret)
	record.Actor = actor
	if refusal == nil {
		refusal = s.revokeToken(&record)
	}
	s.finish(w, record, nil, refusal)
}

func (s *Server) revokeToken(record *Request) *denial {
	s.mu.Lock()
	defer s.mu.Unlock()
	token := record.Form.Get("token")
	if token == "" {
		return badRequest(codeInvalidRequest, "the revocation sends no token")
	}
	grant, ok := s.refreshTokens[token]
	if !ok {
		return nil
	}
	if grant.client != record.ClientID {
		return badRequest(codeInvalidGrant, "the token belongs to another client")
	}
	record.UserCode = grant.userCode
	delete(s.refreshTokens, token)
	return nil
}

// newRefreshToken stores a refresh token for grant. The caller holds s.mu.
func (s *Server) newRefreshToken(grant refreshGrant) string {
	token := "rt-" + rand.Text()
	s.refreshTokens[token] = grant
	return token
}

// grantResponse is the token response of the device_code and refresh_token
// grants.
func grantResponse(value string) map[string]any {
	return map[string]any{
		"access_token": value,
		"token_type":   "Bearer",
		fieldExpiresIn: expiresIn,
	}
}

// wholeSeconds rounds positive durations up to whole seconds so the integer
// seconds advertised in RFC 8628 responses match the enforced duration. A
// duration of zero or less becomes fallback.
func wholeSeconds(duration, fallback time.Duration) time.Duration {
	if duration <= 0 {
		return fallback
	}
	if rem := duration % time.Second; rem != 0 {
		return duration - rem + time.Second
	}
	return duration
}

// accessToken builds an unsigned JWT for the owner. Each call returns a
// different token. An empty resource leaves the aud claim out.
func accessToken(issuer, client, resource string, now time.Time) string {
	payload, err := json.Marshal(accessClaims{
		Issuer:   issuer,
		Subject:  Owner,
		Audience: resource,
		ClientID: client,
		IssuedAt: now.Unix(),
		Expiry:   now.Unix() + expiresIn,
		ID:       rand.Text(),
	})
	if err != nil {
		panic("fakeas: encode the access token claims: " + err.Error())
	}
	encode := base64.RawURLEncoding.EncodeToString
	return encode([]byte(`{"alg":"none","typ":"at+jwt"}`)) + "." + encode(payload) + "."
}

// accessClaims is the claim set of an access token.
type accessClaims struct {
	Issuer   string `json:"iss"`
	Subject  string `json:"sub"`
	Audience string `json:"aud,omitempty"`
	ClientID string `json:"client_id"`
	IssuedAt int64  `json:"iat"`
	Expiry   int64  `json:"exp"`
	ID       string `json:"jti"`
}

func badRequest(code, description string) *denial {
	return &denial{status: http.StatusBadRequest, Code: code, Description: description}
}
