// Package fakeas is an authorization server fixture for the unit, acceptance
// and e2e tests. It answers RFC 8414 discovery and the RFC 8693 token exchange
// that the proxy posts, applies the impersonation rule from the zone policy,
// and keeps every request for tests to read.
//
// It also stands in for a zone in device mode. It answers RFC 8628 device
// authorization, the device_code and refresh_token grants, and RFC 7009
// revocation. A test decides a device authorization with Approve and Deny, or
// with a POST to ApprovePath and DenyPath.
//
// It authenticates clients with client_secret_basic or a client assertion, and
// refuses a request that sends both. It verifies each client assertion with
// Options.Assertions. It never verifies the substitute-user token, which is
// unsigned.
package fakeas

import (
	"cmp"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
)

// MetadataPath is the RFC 8414 discovery path. TokenPath is the path that the
// metadata advertises.
const (
	MetadataPath = "/.well-known/oauth-authorization-server"
	TokenPath    = "/oauth2/token" //nolint:gosec // G101: a path, not a credential
)

// These are the wire values that the exchange sends.
//
//nolint:gosec // G101: protocol URNs, not credentials
const (
	grantTokenExchange     = "urn:ietf:params:oauth:grant-type:token-exchange"
	grantDeviceCode        = "urn:ietf:params:oauth:grant-type:device_code"
	grantRefreshToken      = "refresh_token"
	subjectTypeSubstitute  = "urn:keycard:params:oauth:token-type:substitute-user"
	assertionTypeJWTBearer = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
	issuedTypeAccessToken  = "urn:ietf:params:oauth:token-type:access_token"
)

// These are the RFC 6749 section 5.2 error codes that the server returns.
const (
	codeInvalidRequest   = "invalid_request"
	codeInvalidClient    = "invalid_client"
	codeInvalidGrant     = "invalid_grant"
	codeUnsupportedGrant = "unsupported_grant_type"
	codeAccessDenied     = "access_denied"
)

// expiresIn is the token lifetime in seconds.
const expiresIn = 300

// jwtSegments is the number of dot-separated JWT segments. The third segment
// is empty for an unsigned token.
const jwtSegments = 3

// defaultNamespace is the ServiceAccount namespace that the impersonation
// rule uses when Options does not set one.
const defaultNamespace = "agents"

// Options configures a Server.
type Options struct {
	// Credentials maps each resource to the access token that the server issues.
	// The server returns access_denied for an unmapped resource.
	Credentials map[string]string
	// Tokens maps a resource to the token_type, user_id, username and method
	// the server returns with its access token. A resource it omits gets a
	// Bearer token.
	Tokens map[string]Token
	// Namespace is the ServiceAccount namespace that the impersonation rule uses.
	// The default is "agents".
	Namespace string
	// ClientSecrets maps each client ID to its client_secret_basic secret. An
	// empty map accepts no client secret.
	ClientSecrets map[string]string
	// AssertionClients lists the client IDs that may authenticate with a client
	// assertion. An empty slice accepts no assertion.
	AssertionClients []string
	// Assertions checks the signature, issuer, audience and expiry of each
	// client assertion. When it is nil, the server refuses every assertion.
	Assertions *oidc.IDTokenVerifier
	// Interval is the least time between two polls of one device code. A poll
	// that comes sooner gets slow_down. Sub-second and fractional values round
	// up to whole seconds. The default is 5 seconds.
	Interval time.Duration
	// DeviceLifetime is how long a device code stays valid. Sub-second and
	// fractional values round up to whole seconds. The default is 10 minutes.
	DeviceLifetime time.Duration
	// RefusedResources maps a resource to the error that a refresh for it
	// gets. It models a resource that is not a dependency of the client.
	RefusedResources map[string]Refusal
	// RotateRefreshTokens makes every refresh return a new refresh token and
	// revoke the one it was given.
	RotateRefreshTokens bool
	// Now is the clock for device code expiry, poll spacing and token claims.
	// The default is time.Now.
	Now func() time.Time
}

// Token is the token_type, user_id, username and method of a token response.
// The zero Token is a Bearer token.
type Token struct {
	Type     string          `json:"token_type"`
	UserID   string          `json:"user_id,omitempty"`
	Username string          `json:"username,omitempty"`
	Method   json.RawMessage `json:"method,omitempty"`
}

// Request contains one request to the token, device authorization or
// revocation endpoint as the server read it.
type Request struct {
	// Path is the endpoint that read the request.
	Path string
	// Grant is the grant_type parameter. It is empty outside the token
	// endpoint.
	Grant string
	// Resource is the resource parameter.
	Resource string
	// UserCode is the user code of the device authorization that the request
	// started, polled, refreshed or revoked. It is empty when the request does
	// not match a known device authorization.
	UserCode string
	// Form contains the posted parameters. The client secret uses the
	// Authorization header, so it is not in this field.
	Form url.Values
	// ClientID is the authenticated client ID from basic credentials or the
	// client_id parameter.
	ClientID string
	// Actor is the verified subject of the client assertion. It is empty when
	// the request uses a client secret or the server refused the assertion.
	Actor string
	// HasBasic reports whether the request sent an Authorization header with
	// basic credentials.
	HasBasic bool
	// Subject is the user named by the substitute-user token.
	Subject string
	// Error is the OAuth error code that the server returned. It is empty for a
	// successful token response.
	Error string
}

// Server answers discovery and token requests.
type Server struct {
	opts Options

	mu       sync.Mutex
	requests []Request
	// deviceCodes and userCodes index the same device authorizations.
	deviceCodes   map[string]*deviceFlow
	userCodes     map[string]*deviceFlow
	refreshTokens map[string]refreshGrant
}

// New builds a server. Mount it on any listener. The server reads its issuer
// from each request, so it needs no address in advance.
func New(opts Options) *Server {
	if opts.Namespace == "" {
		opts.Namespace = defaultNamespace
	}
	opts.Interval = wholeSeconds(opts.Interval, defaultInterval)
	opts.DeviceLifetime = wholeSeconds(opts.DeviceLifetime, defaultDeviceLifetime)
	if opts.Now == nil {
		opts.Now = time.Now
	}
	return &Server{
		opts:          opts,
		deviceCodes:   map[string]*deviceFlow{},
		userCodes:     map[string]*deviceFlow{},
		refreshTokens: map[string]refreshGrant{},
	}
}

// Requests returns the requests in the order that the server read them.
func (s *Server) Requests() []Request {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]Request(nil), s.requests...)
}

// LogExchanges wraps a server and writes one line per request it read, in the
// order the server read them. A test counts the exchanges an allowed request
// made and reads back which user and resource the zone was asked for. A
// device authorization, a device_code or refresh_token grant and a revocation
// each write a line that starts with "device" and names the user code.
//
// The line NEVER holds an issued credential, a device code, a refresh token
// or the client secret.
func LogExchanges(zone *Server, log io.Writer) http.Handler {
	var mu sync.Mutex
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		seen := len(zone.Requests())
		zone.ServeHTTP(w, r)
		for _, request := range zone.Requests()[seen:] {
			if request.device() {
				fmt.Fprintf(log, "device path=%s grant=%s client=%s resource=%s user_code=%s error=%q\n",
					request.Path, request.Grant, request.ClientID, request.Resource, request.UserCode, request.Error)
				continue
			}
			fmt.Fprintf(log, "exchange client=%s actor=%q subject=%s resource=%s error=%q\n",
				request.ClientID, request.Actor, request.Subject, request.Form.Get("resource"), request.Error)
		}
	})
}

// device reports whether the request belongs to device mode.
func (r Request) device() bool {
	return r.Path != TokenPath || r.Grant == grantDeviceCode || r.Grant == grantRefreshToken
}

// ServeHTTP routes discovery, the three OAuth endpoints and the control
// routes. It returns 404 for every other path.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case MetadataPath:
		s.metadata(w, r)
	case TokenPath:
		s.token(w, r)
	case DevicePath:
		s.deviceAuthorization(w, r)
	case RevokePath:
		s.revoke(w, r)
	case ApprovePath:
		s.control(w, r, flowApproved)
	case DenyPath:
		s.control(w, r, flowDenied)
	default:
		http.NotFound(w, r)
	}
}

// metadata answers RFC 8414 discovery. It builds the issuer from the request
// so the issuer matches the URL that the client requested.
func (s *Server) metadata(w http.ResponseWriter, r *http.Request) {
	issuer := issuerOf(r)
	writeJSON(w, http.StatusOK, map[string]any{
		"issuer":                                issuer,
		"token_endpoint":                        issuer + TokenPath,
		"device_authorization_endpoint":         issuer + DevicePath,
		"revocation_endpoint":                   issuer + RevokePath,
		"grant_types_supported":                 []string{grantTokenExchange, grantDeviceCode, grantRefreshToken},
		"token_endpoint_auth_methods_supported": []string{"client_secret_basic", "private_key_jwt"},
	})
}

// token answers a grant and records every request. A test can confirm that a
// denied proxy request reached no exchange.
func (s *Server) token(w http.ResponseWriter, r *http.Request) {
	record, secret, refusal := readRequest(r)
	if refusal != nil {
		writeDenial(w, *refusal)
		return
	}
	response, refusal := s.grant(r, &record, secret)
	s.finish(w, record, response, refusal)
}

// readRequest reads a form POST to an OAuth endpoint and the client secret
// that came with it.
func readRequest(r *http.Request) (Request, string, *denial) {
	if refusal := requestShape(r); refusal != nil {
		return Request{}, "", refusal
	}
	basicID, basicSecret, hasBasic := r.BasicAuth()
	record := Request{
		Path:     r.URL.Path,
		Resource: r.PostForm.Get("resource"),
		Form:     r.PostForm,
		ClientID: r.PostForm.Get("client_id"),
		HasBasic: hasBasic,
		Subject:  claimSub(r.PostForm.Get("subject_token")),
	}
	if r.URL.Path == TokenPath {
		record.Grant = r.PostForm.Get("grant_type")
	}
	if hasBasic {
		record.ClientID = basicID
	}
	return record, basicSecret, nil
}

// finish records the request and writes the answer. A nil response with no
// refusal is a 200 with no body.
func (s *Server) finish(w http.ResponseWriter, record Request, response map[string]any, refusal *denial) {
	if refusal != nil {
		record.Error = refusal.Code
	}
	s.mu.Lock()
	s.requests = append(s.requests, record)
	s.mu.Unlock()

	switch {
	case refusal != nil:
		writeDenial(w, *refusal)
	case response == nil:
		w.WriteHeader(http.StatusOK)
	default:
		writeJSON(w, http.StatusOK, response)
	}
}

// grant authenticates the client and answers the grant that the request
// names. It sets record.Actor to the subject of a verified assertion.
func (s *Server) grant(r *http.Request, record *Request, secret string) (map[string]any, *denial) {
	actor, refusal := s.authenticate(r.Context(), *record, secret)
	record.Actor = actor
	if refusal != nil {
		return nil, refusal
	}
	switch record.Grant {
	case grantDeviceCode:
		return s.deviceGrant(issuerOf(r), record)
	case grantRefreshToken:
		return s.refreshGrant(issuerOf(r), record)
	default:
		value, refusal := s.issue(record)
		if refusal != nil {
			return nil, refusal
		}
		return s.tokenResponse(record.Resource, value), nil
	}
}

// fieldExpiresIn is the OAuth response field for token and device code
// lifetimes in seconds.
const fieldExpiresIn = "expires_in"

// tokenResponse is the token response for a granted resource.
func (s *Server) tokenResponse(resource, value string) map[string]any {
	token := s.opts.Tokens[resource]
	response := map[string]any{
		"access_token":      value,
		"token_type":        cmp.Or(token.Type, "Bearer"),
		fieldExpiresIn:      expiresIn,
		"issued_token_type": issuedTypeAccessToken,
	}
	if token.UserID != "" {
		response["user_id"] = token.UserID
	}
	if token.Username != "" {
		response["username"] = token.Username
	}
	if token.Method != nil {
		response["method"] = token.Method
	}
	return response
}

// requestShape rejects anything other than a form POST before the server
// records it. The server does not retain those requests.
func requestShape(r *http.Request) *denial {
	if r.Method != http.MethodPost {
		return &denial{
			status:      http.StatusMethodNotAllowed,
			Code:        codeInvalidRequest,
			Description: "the endpoint takes a POST",
		}
	}
	if err := r.ParseForm(); err != nil {
		return &denial{
			status:      http.StatusBadRequest,
			Code:        codeInvalidRequest,
			Description: "the form does not parse",
		}
	}
	return nil
}

// issue checks the grant shape, the impersonation rule and the resource grant
// of a token exchange before it returns the credential.
func (s *Server) issue(record *Request) (string, *denial) {
	if refusal := grantShape(record.Form); refusal != nil {
		return "", refusal
	}
	if record.Subject == "" {
		return "", &denial{
			status:      http.StatusBadRequest,
			Code:        codeInvalidGrant,
			Description: "the substitute-user token has no sub claim",
		}
	}
	if refusal := s.impersonation(*record); refusal != nil {
		return "", refusal
	}
	resource := record.Form.Get("resource")
	value, granted := s.opts.Credentials[resource]
	if !granted {
		return "", &denial{
			status:      http.StatusForbidden,
			Code:        codeAccessDenied,
			Description: "no policy grants " + resource,
		}
	}
	return value, nil
}

// impersonation applies the zone policy for user impersonation. A ServiceAccount
// can act only for the user in its name. A request with a client secret names
// no ServiceAccount, so this rule has nothing to check.
func (s *Server) impersonation(record Request) *denial {
	if record.Actor == "" {
		return nil
	}
	want := "system:serviceaccount:" + s.opts.Namespace + ":" + record.Subject
	if record.Actor != want {
		return &denial{
			status:      http.StatusForbidden,
			Code:        codeAccessDenied,
			Description: record.Actor + " cannot act for " + record.Subject,
		}
	}
	return nil
}

// authenticate accepts exactly one client authentication method and returns
// the subject of a verified assertion. RFC 6749 section 2.3 says a client
// must not use more than one in a request.
func (s *Server) authenticate(ctx context.Context, record Request, secret string) (string, *denial) {
	assertion := record.Form.Get("client_assertion")
	switch {
	case assertion != "" && record.HasBasic:
		return "", unknownClient("the request sends both a client assertion and basic credentials")
	case assertion != "":
		return s.assertionClient(ctx, record, assertion)
	case record.HasBasic:
		if known, ok := s.opts.ClientSecrets[record.ClientID]; ok && known == secret {
			return "", nil
		}
		return "", unknownClient("the client secret is not the one this server holds")
	default:
		return "", unknownClient("the request authenticates with neither a client secret nor a client assertion")
	}
}

// assertionClient checks that the client may authenticate with an assertion,
// verifies the assertion, and returns its subject. An assertion names its
// client in client_id, because the token-federation credential identifies the
// client by that parameter and not by the assertion.
func (s *Server) assertionClient(ctx context.Context, record Request, assertion string) (string, *denial) {
	switch {
	case record.Form.Get("client_assertion_type") != assertionTypeJWTBearer:
		return "", unknownClient("the client assertion type is not " + assertionTypeJWTBearer)
	case record.ClientID == "":
		return "", unknownClient("the client assertion sends no client_id")
	case !slices.Contains(s.opts.AssertionClients, record.ClientID):
		return "", unknownClient(record.ClientID + " may not authenticate with a client assertion")
	case s.opts.Assertions == nil:
		return "", unknownClient("this server has no assertion verifier, so it accepts no assertion")
	}
	token, err := s.opts.Assertions.Verify(ctx, assertion)
	if err != nil {
		return "", unknownClient("the client assertion does not verify: " + err.Error())
	}
	if token.Subject == "" {
		return "", unknownClient("the client assertion has no sub claim")
	}
	return token.Subject, nil
}

// unknownClient is the RFC 6749 section 5.2 answer to a client that did not
// authenticate.
func unknownClient(description string) *denial {
	return &denial{
		status:      http.StatusUnauthorized,
		Code:        codeInvalidClient,
		Description: description,
	}
}

// grantShape rejects a request that is not an impersonating exchange.
func grantShape(form url.Values) *denial {
	if form.Get("grant_type") != grantTokenExchange {
		return &denial{
			status:      http.StatusBadRequest,
			Code:        codeUnsupportedGrant,
			Description: "this server serves the token-exchange, device_code and refresh_token grants",
		}
	}
	if form.Get("subject_token_type") != subjectTypeSubstitute {
		return &denial{
			status:      http.StatusBadRequest,
			Code:        codeInvalidRequest,
			Description: "this server serves the substitute-user subject token type",
		}
	}
	if form.Get("actor_token") != "" {
		return &denial{
			status:      http.StatusBadRequest,
			Code:        codeInvalidRequest,
			Description: "a substitute-user exchange sends no actor_token",
		}
	}
	return nil
}

// denial is an RFC 6749 section 5.2 error response and its HTTP status.
type denial struct {
	status      int
	Code        string `json:"error"`
	Description string `json:"error_description,omitempty"`
}

// claimSub reads the sub claim from a JWT without verifying the signature. It
// returns an empty string when it cannot read the claim.
func claimSub(token string) string {
	parts := strings.Split(token, ".")
	if len(parts) != jwtSegments {
		return ""
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return ""
	}
	var claims struct {
		Sub string `json:"sub"`
	}
	if err := json.Unmarshal(payload, &claims); err != nil {
		return ""
	}
	return claims.Sub
}

// issuerOf reconstructs the URL that the client requested for discovery.
func issuerOf(r *http.Request) string {
	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	}
	return scheme + "://" + r.Host
}

func writeDenial(w http.ResponseWriter, refusal denial) {
	writeJSON(w, refusal.status, refusal)
}

func writeJSON(w http.ResponseWriter, status int, body any) {
	encoded, err := json.Marshal(body)
	if err != nil {
		http.Error(w, "encode the response", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(encoded)
}
