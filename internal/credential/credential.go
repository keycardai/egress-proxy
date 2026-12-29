// Package credential writes a credential into an outbound request and
// supplies the credential to write.
//
// A credential goes where the endpoint placement says. A Basic,
// Keycard-API-Key or Keycard-Password token from the exchange goes where the
// token says. For such a token, the proxy first removes what the workload
// sent at the placement and in Authorization. Where the proxy writes, it
// replaces any value the workload sent. It writes the credential whether or
// not the workload sent a value.
//
// A credential never reaches a log line or an audit record. The proxy
// records a method, a path without its query, and a host, and it passes
// every other text through Redact before it writes it.
package credential

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/keycardai/go-sdk/oauth"
	"golang.org/x/net/http/httpguts"
)

// Token is what a header template holds where the credential goes.
const Token = "{credential}" //nolint:gosec // G101: a template token, not a credential

// Marker replaces a credential in text that reaches a log line or an audit
// record.
const Marker = "[redacted]"

// Kind is where in a request a credential goes.
type Kind string

// Placement kinds.
const (
	KindHeader Kind = "header"
	KindQuery  Kind = "query"
	KindBasic  Kind = "basic"
)

var (
	errPlacement = errors.New("placement")
	errQuery     = errors.New("query placement")
	errInvalid   = errors.New("invalid credential")
)

// These are the failures that a Source reports. Each one maps to a denial
// reason in internal/proxy, so callers do not need to read an error message.
var (
	// ErrUnavailable means that the source has no credential for the resource.
	ErrUnavailable = errors.New("no credential for this resource")
	// ErrExchangeDenied means that the authorization server refused the
	// exchange because its policy does not permit it. The refusal is
	// permanent, so a retry returns the same answer.
	ErrExchangeDenied = errors.New("the authorization server denied the exchange")
	// ErrExchangeFailed means that the exchange did not complete. The source
	// does not know whether the credential would have been granted.
	ErrExchangeFailed = errors.New("the token exchange failed")
	// ErrDelegationPending means that the owner has not approved the device
	// authorization yet. A retry succeeds once the owner approves.
	ErrDelegationPending = errors.New("the owner has not approved the delegation")
	// ErrDelegationMissing means that the owner refused the device
	// authorization, or the grant was revoked. A retry returns the same
	// answer.
	ErrDelegationMissing = errors.New("the delegation was refused or revoked")
)

// Placement is where the proxy writes a credential into a request. It is
// the `placement` object of an endpoint's credential.
type Placement struct {
	Kind Kind `json:"kind"`
	// Name is the header name of a header placement and the parameter name
	// of a query placement.
	Name string `json:"name"`
	// Template is the header value of a header placement, with Token where
	// the credential goes.
	Template string `json:"template"`
	// User is the user name of a basic placement. The credential is the
	// password.
	User string `json:"user"`
}

// Issued is a credential a Source returns.
type Issued struct {
	// Value is the credential. It is the password of a Basic or
	// Keycard-Password token.
	Value string
	// Token is the token exchange response when the token says where the
	// credential goes. A Basic token names the user in user_id. A
	// Keycard-API-Key or Keycard-Password token has a method. Token is nil
	// when the credential goes to the endpoint placement.
	Token *oauth.TokenResponse
}

// IssuedFromToken is the credential of a token response. For a Bearer token
// it holds only the access token, which goes where the endpoint placement
// says. For any other token_type it also holds a copy of the response, which
// says where the credential goes. The copy drops refresh_token. An Issued
// can be cached, and it goes to the request path. Only the source that
// requested the token keeps the refresh token.
func IssuedFromToken(response *oauth.TokenResponse) Issued {
	if placedByEndpoint(response.TokenType) {
		return Issued{Value: response.AccessToken}
	}
	copied := *response
	copied.RefreshToken = ""
	return Issued{Value: response.AccessToken, Token: &copied}
}

// placedByEndpoint reports whether a token_type goes where the endpoint
// placement says. Only Bearer does. The SDK reports a response without
// token_type as Bearer. RFC 6749 section 5.1 compares token_type without
// regard to case. The comparison folds ASCII letters only, as the SDK does,
// so a token_type the SDK refuses never goes to the endpoint placement.
func placedByEndpoint(tokenType string) bool {
	return equalFoldASCII(tokenType, oauth.TokenTypeBearer)
}

// equalFoldASCII reports whether a and b are equal when ASCII letters are
// compared without regard to case. Every other byte must match exactly.
func equalFoldASCII(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range len(a) {
		if lowerASCII(a[i]) != lowerASCII(b[i]) {
			return false
		}
	}
	return true
}

func lowerASCII(c byte) byte {
	if 'A' <= c && c <= 'Z' {
		return c + 'a' - 'A'
	}
	return c
}

// Writer returns a writer that follows the token when Token is set, and
// placement otherwise. It refuses a placement CheckPlacement refuses in both
// cases. An error from it denies the request with credential_unavailable.
//
//nolint:ireturn // polymorphism intended
func (i Issued) Writer(placement Placement) (Writer, error) {
	if err := CheckPlacement(placement); err != nil {
		return nil, err
	}
	if i.Token != nil {
		return newMethodWriter(i.Token, placement)
	}
	return NewWriter(placement, i.Value)
}

// WireForms returns the secrets Redact covers for the credential. A
// Keycard-Password token writes the username as well as the credential. A
// Basic token writes the base64 of user_id, a colon and the credential.
func (i Issued) WireForms(placement Placement) []string {
	if i.Token == nil {
		return WireForms(placement, i.Value)
	}
	forms := []string{i.Value}
	if i.Token.Username != "" {
		forms = append(forms, i.Token.Username)
	}
	if i.Token.UserID != "" {
		forms = append(forms, base64.StdEncoding.EncodeToString([]byte(i.Token.UserID+":"+i.Value)))
	}
	return forms
}

// Source supplies the credential for a resource.
type Source interface {
	// Credential returns the credential for the resource identifier an
	// endpoint names. It returns an error when it has none, which denies
	// the request with credential_unavailable.
	//
	// Implementations must not leak the secret in the error contents.
	Credential(ctx context.Context, resource string) (Issued, error)
	// Describe names the source for the start-up announcement and the admin
	// socket. It never includes a credential.
	Describe() string
}

// Writer puts the credential it was built with into an outbound request. A
// writer that reports an error leaves the request as it found it, and the
// proxy denies the request with credential_unavailable. Never forward a
// request whose write failed.
//
// Implementations must not leak the secret in the error contents.
type Writer interface {
	Write(out *http.Request) error
}

// BannedHeaderName reports whether a header placement cannot use name. The
// comparison ignores case. It bans hop-by-hop headers, Content-Length, Host,
// Forwarded, and the x-forwarded- and sec- families. Authorization is allowed.
func BannedHeaderName(name string) bool {
	switch lower := strings.ToLower(name); lower {
	case "connection", "proxy-connection", "keep-alive", "te", "trailer", "transfer-encoding", "upgrade",
		"proxy-authenticate", "proxy-authorization", "content-length", "host", "forwarded":
		return true
	default:
		return strings.HasPrefix(lower, "x-forwarded-") || strings.HasPrefix(lower, "sec-")
	}
}

// ValidBasicUser reports whether user can be the user name of a basic
// placement. RFC 7617 section 2 reads the user name up to the first colon of
// the decoded pair, so a colon would split the user name. A header value
// cannot contain a control character.
func ValidBasicUser(user string) bool {
	return user != "" && !strings.ContainsRune(user, ':') && strings.IndexFunc(user, isControl) < 0
}

// CheckPlacement refuses a placement the proxy cannot write. A config
// document refuses every placement CheckPlacement refuses.
func CheckPlacement(placement Placement) error {
	switch placement.Kind {
	case KindHeader:
		return checkHeaderPlacement(placement)
	case KindQuery:
		if placement.Name == "" {
			return fmt.Errorf("%w: the query placement names no parameter", errPlacement)
		}
		return nil
	case KindBasic:
		return checkBasicPlacement(placement)
	default:
		return fmt.Errorf("%w: %q is not a placement kind", errPlacement, placement.Kind)
	}
}

func checkHeaderPlacement(placement Placement) error {
	if !httpguts.ValidHeaderFieldName(placement.Name) {
		return fmt.Errorf("%w: %q is not a header name", errPlacement, placement.Name)
	}
	if BannedHeaderName(placement.Name) {
		return fmt.Errorf("%w: a header placement cannot name %q", errPlacement, placement.Name)
	}
	if !strings.Contains(placement.Template, Token) {
		return fmt.Errorf("%w: the header template holds no %s", errPlacement, Token)
	}
	return nil
}

func checkBasicPlacement(placement Placement) error {
	if placement.User == "" {
		return fmt.Errorf("%w: the basic placement names no user", errPlacement)
	}
	if !ValidBasicUser(placement.User) {
		return fmt.Errorf("%w: a basic placement user must not contain a colon or a control character", errPlacement)
	}
	return nil
}

// NewWriter returns the writer that puts credential at placement. It refuses
// a placement CheckPlacement refuses and a credential Validate refuses. An
// error from it denies the request with credential_unavailable.
//
//nolint:ireturn // polymorphism intended
func NewWriter(placement Placement, credential string) (Writer, error) {
	if err := CheckPlacement(placement); err != nil {
		return nil, err
	}
	if err := Validate(credential); err != nil {
		return nil, err
	}
	switch placement.Kind {
	case KindHeader:
		return headerWriter{name: placement.Name, value: strings.ReplaceAll(placement.Template, Token, credential)}, nil
	case KindQuery:
		return queryWriter{name: placement.Name, value: credential}, nil
	case KindBasic:
		return basicWriter{user: placement.User, password: credential}, nil
	default:
		return nil, fmt.Errorf("%w: %q is not a placement kind", errPlacement, placement.Kind)
	}
}

// headerWriter sets one header to the template with the credential in it.
type headerWriter struct {
	name  string
	value string
}

// Write replaces every value the workload sent under the header name.
func (w headerWriter) Write(out *http.Request) error {
	out.Header.Set(w.name, w.value)
	return nil
}

// queryWriter sets one query parameter to the credential.
type queryWriter struct {
	name  string
	value string
}

// Write replaces every value the workload sent under the parameter name.
// The query is re-encoded, so the request leaves with its parameters sorted
// by name.
//
// A query that does not parse is left as the workload sent it. Re-encoding
// one would drop the pairs that did not parse, and the request would reach
// the upstream shorter than it was written.
func (w queryWriter) Write(out *http.Request) error {
	values, err := url.ParseQuery(out.URL.RawQuery)
	if err != nil {
		return fmt.Errorf("%w: the request query does not parse: %w", errQuery, err)
	}
	values.Set(w.name, w.value)
	out.URL.RawQuery = values.Encode()
	return nil
}

// methodWriter sets the fields a token names: Authorization for a Basic
// token, and the fields of the method for a Keycard-API-Key or
// Keycard-Password token.
type methodWriter struct {
	presentation oauth.TokenPresentation
	placement    Placement
}

// allowHeader refuses the headers oauth.DefaultAllowHeader refuses and the
// headers BannedHeaderName bans.
var allowHeader = oauth.WithPlacementAllowHeader(func(name string) bool { //nolint:gochecknoglobals // a fixed option
	return oauth.DefaultAllowHeader(name) && !BannedHeaderName(name)
})

// newMethodWriter refuses a token the proxy cannot write: an unknown
// token_type, a Basic token without a user_id or with a colon in it, a
// method that breaks a rule of the token type, a method that
// names a header allowHeader refuses, or a value that cannot go where the
// method puts it.
//
//nolint:ireturn // polymorphism intended
func newMethodWriter(token *oauth.TokenResponse, placement Placement) (Writer, error) {
	presentation, err := oauth.NewTokenPresentation(token, allowHeader)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", errPlacement, err)
	}
	return methodWriter{presentation: presentation, placement: placement}, nil
}

// Write removes Authorization and what the workload sent at the endpoint
// placement, then sets each field the token names. It replaces every
// value the workload sent under a header, parameter or cookie name the method
// names. Fields of one kind go in name order. Query parameters and
// cookies the method does not name keep their order and bytes.
func (w methodWriter) Write(out *http.Request) error {
	out.Header.Del("Authorization")
	switch w.placement.Kind {
	case KindHeader:
		out.Header.Del(w.placement.Name)
	case KindQuery:
		out.URL.RawQuery = dropQueryParam(out.URL.RawQuery, w.placement.Name)
	case KindBasic:
		out.URL.User = nil
	}
	for _, name := range slices.Sorted(maps.Keys(w.presentation.Headers)) {
		out.Header.Set(name, w.presentation.Headers[name])
	}
	for _, name := range slices.Sorted(maps.Keys(w.presentation.Query)) {
		out.URL.RawQuery = appendQueryParam(dropQueryParam(out.URL.RawQuery, name), name, w.presentation.Query[name])
	}
	for _, name := range slices.Sorted(maps.Keys(w.presentation.Cookies)) {
		setCookie(out.Header, name, w.presentation.Cookies[name])
	}
	return nil
}

// dropQueryParam removes every parameter of rawQuery whose form-decoded name
// is name. The other parameters, empty ones included, keep their order and
// bytes.
func dropQueryParam(rawQuery, name string) string {
	if rawQuery == "" {
		return ""
	}
	kept := []string{}
	for param := range strings.SplitSeq(rawQuery, "&") {
		key, _, _ := strings.Cut(param, "=")
		if decoded, err := url.QueryUnescape(key); err == nil && decoded == name {
			continue
		}
		kept = append(kept, param)
	}
	return strings.Join(kept, "&")
}

// appendQueryParam adds name=value, form-encoded, at the end of rawQuery.
func appendQueryParam(rawQuery, name, value string) string {
	param := url.QueryEscape(name) + "=" + url.QueryEscape(value)
	if rawQuery == "" {
		return param
	}
	return rawQuery + "&" + param
}

// setCookie removes every cookie named name from the Cookie headers and
// leaves one Cookie header with name=value at the end. Cookie names are
// case-sensitive.
func setCookie(header http.Header, name, value string) {
	kept := []string{}
	for _, line := range header.Values("Cookie") {
		for cookie := range strings.SplitSeq(line, ";") {
			cookie = strings.TrimSpace(cookie)
			key, _, _ := strings.Cut(cookie, "=")
			if cookie == "" || strings.TrimSpace(key) == name {
				continue
			}
			kept = append(kept, cookie)
		}
	}
	header.Set("Cookie", strings.Join(append(kept, name+"="+value), "; "))
}

// basicWriter sets Authorization to the RFC 7617 credentials of the
// placement user and the credential.
type basicWriter struct {
	user     string
	password string
}

// Write replaces every Authorization value the workload sent and removes the
// userinfo from the request line.
//
// The placement names the user and the credential is the password.
// Userinfo in the request line has no effect on what the proxy sends.
func (w basicWriter) Write(out *http.Request) error {
	out.URL.User = nil
	out.SetBasicAuth(w.user, w.password)
	return nil
}

// Validate refuses a credential the proxy cannot put into a request. A
// control character in a header value splits the head, and an empty
// credential authenticates nothing.
func Validate(credential string) error {
	if credential == "" {
		return fmt.Errorf("%w: empty value", errInvalid)
	}
	if i := strings.IndexFunc(credential, isControl); i >= 0 {
		return fmt.Errorf("%w: contains an invalid character", errInvalid)
	}
	return nil
}

func isControl(r rune) bool {
	return r < 0x20 || r == 0x7f
}

// WireForms returns the secrets Redact covers for a placement: the
// credential, and for a basic placement the base64 of the user, a colon and
// the credential. The raw credential does not appear in that base64. Redact
// adds the percent-encoded form of each, which a query placement sends. Pass
// the result to Redact for any text that goes to a log line or an audit
// record.
func WireForms(placement Placement, secret string) []string {
	switch placement.Kind {
	case KindBasic:
		return []string{secret, base64.StdEncoding.EncodeToString([]byte(placement.User + ":" + secret))}
	case KindHeader, KindQuery:
		return []string{secret}
	default:
		return []string{secret}
	}
}

// Redact replaces every occurrence of each secret in text with Marker. A
// query placement percent-encodes the credential into the URL, so the
// escaped form is replaced as well as the raw one. Longer forms go first, so
// a secret inside another secret does not leave part of the longer one in the
// text. An empty secret leaves the text alone.
//
// Pass the result of WireForms as secrets, or nil when there is no
// credential.
func Redact(text string, secrets []string) string {
	forms := []string{}
	for _, secret := range secrets {
		if secret != "" {
			forms = append(forms, secret, url.QueryEscape(secret))
		}
	}
	slices.SortStableFunc(forms, func(a, b string) int { return len(b) - len(a) })
	for _, form := range forms {
		text = strings.ReplaceAll(text, form, Marker)
	}
	return text
}
