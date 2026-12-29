// Package exchange mints an upstream credential for one resource with an RFC
// 8693 token exchange against a Keycard zone.
//
// The exchange impersonates the user named by identity.impersonate.user. Its
// subject_token is an unsigned substitute-user JWT, so the proxy sends no
// signature. The zone's policy must refuse an unauthorized user.
//
// Workload identity sends the projected ServiceAccount token as an RFC 7523
// client assertion. The zone policy ties that ServiceAccount to one user. A
// client secret uses client_secret_basic without any binding to the
// ServiceAccount, so a zone that accepts it permits impersonation based on the
// secret alone. Use workload identity in a Kubernetes cluster deployment.
package exchange

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"time"

	"github.com/keycardai/go-sdk/oauth"

	"github.com/keycardai/egress-proxy/internal/credential"
	"github.com/keycardai/egress-proxy/internal/zone"
)

// substituteUserHeader is the JOSE header for the unsigned substitute-user
// token. The type is the vendor media type that the zone reads.
const substituteUserHeader = `{"typ":"vnd.kc.su+jwt","alg":"none"}`

// These are the OAuth error codes that mean the zone refused on policy. The
// zone returns access_denied when its policy does not grant the resource,
// unauthorized_client when this client may not impersonate, and invalid_grant
// when the user is unknown or not impersonatable. Each refusal is permanent.
const (
	codeAccessDenied       = "access_denied"
	codeUnauthorizedClient = "unauthorized_client"
	codeInvalidGrant       = "invalid_grant"
)

// DefaultTimeout is the budget for one exchange when Options sets no value.
// It covers discovery and the token request.
const DefaultTimeout = zone.DefaultTimeout

var errConfigure = errors.New("configure the token exchange")

// Options configures a Source. Exactly one of WorkloadTokenFile and
// ClientSecret authenticates the client.
type Options struct {
	// ZoneURL is the issuer URL for RFC 8414 discovery. It must be https.
	ZoneURL string
	// ClientID is the application credential that the proxy uses.
	ClientID string
	// ImpersonateUser is the IAM user public ID for each exchange.
	ImpersonateUser string
	// WorkloadTokenFile is the projected ServiceAccount token. It must name a
	// path that credential.CheckTokenFile accepts. The kubelet rewrites the
	// token once it passes 80% of its lifetime, which defaults to one hour,
	// and the pod keeps running across the rewrite. The proxy therefore reads
	// the file for every exchange. The kubelet swaps the file atomically, so a
	// read never sees a partial write.
	WorkloadTokenFile string
	// ClientSecret is the application credential secret. The proxy reads it
	// once, so a rotated secret takes effect after restart.
	ClientSecret string
	// Timeout is the budget for one exchange. Zero selects DefaultTimeout.
	Timeout time.Duration
	// Roots verifies the zone. Nil selects the system roots.
	Roots *x509.CertPool
	// DenyAddr reports whether an address is on the platform deny list. The
	// exchange refuses to connect to a covered address. Nil skips the check.
	DenyAddr func(netip.Addr) bool
}

// Source mints a credential for each resource. It satisfies credential.Source.
type Source struct {
	client      *oauth.TokenExchangeClient
	application oauth.ApplicationCredential
	// subject is the substitute-user token. The process does not change the
	// impersonated user, so it builds the token once.
	subject  string
	timeout  time.Duration
	describe string
}

// New builds the source without reading from the network. If the zone is
// unreachable at start-up, requests fail instead of stopping the process.
func New(opts Options) (*Source, error) {
	client, err := zone.New(zone.Options{
		ZoneURL: opts.ZoneURL, ClientID: opts.ClientID,
		WorkloadTokenFile: opts.WorkloadTokenFile, ClientSecret: opts.ClientSecret,
		Timeout: opts.Timeout, Roots: opts.Roots, DenyAddr: opts.DenyAddr,
	})
	if err != nil {
		//nolint:wrapcheck // zone.New names the setting it refuses
		return nil, err
	}
	subject, err := substituteUserToken(opts.ImpersonateUser)
	if err != nil {
		return nil, err
	}
	application := client.Application
	clientOpts := []oauth.TokenExchangeClientOption{oauth.WithTokenExchangeHTTPClient(client.HTTP)}
	// A client secret authenticates with its basic-auth pair.
	if auth := application.Auth(opts.ZoneURL); auth != nil {
		clientOpts = append(clientOpts, oauth.WithClientCredentials(auth.ClientID, auth.ClientSecret))
	}
	return &Source{
		client:      oauth.NewTokenExchangeClient(opts.ZoneURL, clientOpts...),
		application: application,
		subject:     subject,
		timeout:     client.Timeout,
		describe: fmt.Sprintf("a Keycard token exchange at %s impersonating %s, %s",
			opts.ZoneURL, opts.ImpersonateUser, client.Mechanism),
	}, nil
}

// Credential exchanges for the resource's access token. It returns
// credential.ErrExchangeDenied or credential.ErrExchangeFailed for a failure.
// The proxy maps each error to the denial reason with the same name.
//
// For a Bearer token, Credential returns only the access token, which goes
// where the endpoint placement says. For any other token_type, Credential
// also returns the token response, which says where the credential goes. A
// Basic token goes in Authorization under the zone's user_id. Issued.Writer
// refuses a token_type it does not know.
func (s *Source) Credential(ctx context.Context, resource string) (credential.Issued, error) {
	ctx, cancel := context.WithTimeout(ctx, s.timeout)
	defer cancel()

	// Both mechanisms ignore the prepare options, so they are nil.
	request, err := s.application.PrepareTokenExchangeRequest(ctx, s.subject, resource, nil)
	if err != nil {
		return credential.Issued{}, fmt.Errorf("%w: %w", credential.ErrExchangeFailed, err)
	}
	// PrepareTokenExchangeRequest types the subject as an access token. This
	// exchange sends the substitute-user type.
	request.SubjectTokenType = oauth.SubstituteUserTokenType

	response, err := s.client.ExchangeToken(ctx, *request)
	if err != nil {
		return credential.Issued{}, classify(err)
	}
	return credential.IssuedFromToken(response), nil
}

// Describe names the zone, the user, and the mechanism. It never includes the
// client secret or the workload token.
func (s *Source) Describe() string {
	return s.describe
}

// classify maps an exchange failure to the Source error vocabulary. A zone
// policy refusal is exchange_denied, which denies with 403, because a retry
// gets the same answer. Every other failure is exchange_failed, which denies
// with 502. The proxy does not know the zone's answer for those.
func classify(err error) error {
	var oauthErr *oauth.OAuthError
	if errors.As(err, &oauthErr) && refusedOnPolicy(oauthErr.ErrorCode) {
		return fmt.Errorf("%w: %s", credential.ErrExchangeDenied, oauthErr.Message)
	}
	return fmt.Errorf("%w: %w", credential.ErrExchangeFailed, err)
}

// refusedOnPolicy reports whether an OAuth error code means the zone read its
// policy and said no.
func refusedOnPolicy(code string) bool {
	switch code {
	case codeAccessDenied, codeUnauthorizedClient, codeInvalidGrant:
		return true
	default:
		return false
	}
}

// substituteUserToken builds the unsigned JWT that names the impersonated
// user. The trailing dot marks the absent signature segment.
func substituteUserToken(user string) (string, error) {
	if user == "" {
		return "", fmt.Errorf("%w: it names no user to impersonate", errConfigure)
	}
	payload, err := json.Marshal(struct {
		Sub string `json:"sub"`
	}{Sub: user})
	if err != nil {
		return "", fmt.Errorf("%w: encode the substitute-user token: %w", errConfigure, err)
	}
	return oauth.Base64URLEncode([]byte(substituteUserHeader)) + "." + oauth.Base64URLEncode(payload) + ".", nil
}
