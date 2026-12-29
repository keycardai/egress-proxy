// Package zone builds the client side that every request to a Keycard zone
// shares: the client authentication and an HTTP client that connects only to
// the zone.
package zone

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"syscall"
	"time"

	"github.com/keycardai/go-sdk/oauth"

	"github.com/keycardai/egress-proxy/internal/credential"
)

// schemeHTTPS is the only scheme a zone request uses. Client authentication
// goes to the zone, so cleartext would put it on the wire.
const schemeHTTPS = "https"

// maxResponseSize limits a response from the zone. A token response holds the
// access token, a refresh token, and any authorization details the zone
// returns, so the limit sits well above the size of one token.
const maxResponseSize = 1 << 20

// DefaultTimeout is the budget for one zone operation when Options sets no
// value. It covers discovery and the request.
const DefaultTimeout = 10 * time.Second

// dialTimeout and tlsHandshakeTimeout limit the zone connection. A zone that
// accepts a socket and then goes quiet cannot hold a request past the budget.
const (
	dialTimeout         = 5 * time.Second
	tlsHandshakeTimeout = 5 * time.Second
)

var (
	errConfigure = errors.New("configure the zone client")
	// ErrDenied reports that a resolved zone address is on the platform deny list.
	ErrDenied = errors.New("the address is on the platform deny list")
	// ErrCleartext reports that a zone URL or discovered endpoint is not https.
	ErrCleartext = errors.New("the zone must be https")
	// ErrRedirect reports that the zone answered with an HTTP redirect.
	ErrRedirect = errors.New("the zone redirected the request")
	// ErrTooLarge reports that a zone response exceeded the 1 MiB limit.
	ErrTooLarge = errors.New("the zone answered with more than 1 MiB")
	// ErrTransport reports that a request did not reach the zone or that its
	// answer did not arrive whole. The same request can succeed on a retry.
	// ErrTooLarge does not wrap it.
	ErrTransport = errors.New("reach the zone")
)

// Options configures a Client. Exactly one of WorkloadTokenFile and
// ClientSecret authenticates the client.
type Options struct {
	// ZoneURL is the issuer URL for RFC 8414 discovery. It must be https.
	ZoneURL string
	// ClientID is the application credential that the proxy uses.
	ClientID string
	// WorkloadTokenFile is the projected ServiceAccount token. It must name a
	// path that credential.CheckTokenFile accepts. The kubelet rewrites the
	// token once it passes 80% of its lifetime, which defaults to one hour,
	// and the pod keeps running across the rewrite. The proxy therefore reads
	// the file for every request. The kubelet swaps the file atomically, so a
	// read never sees a partial write.
	WorkloadTokenFile string
	// ClientSecret is the application credential secret. The proxy reads it
	// once, so a rotated secret takes effect after restart.
	ClientSecret string
	// Timeout is the budget for one zone operation. Zero selects
	// DefaultTimeout.
	Timeout time.Duration
	// Roots verifies the zone. Nil selects the system roots.
	Roots *x509.CertPool
	// DenyAddr reports whether an address is on the platform deny list. The
	// client refuses to connect to a covered address. Nil skips the check.
	DenyAddr func(netip.Addr) bool
}

// Client is what a credential source sends zone requests with.
type Client struct {
	// HTTP refuses cleartext, redirects and a response over 1 MiB.
	HTTP *http.Client
	// Application is the client authentication.
	Application oauth.ApplicationCredential
	// Mechanism names the client authentication for a description. It never
	// includes a secret.
	Mechanism string
	// Timeout is the budget for one zone operation.
	Timeout time.Duration
}

// New builds the client without reading from the network.
func New(opts Options) (*Client, error) {
	if err := opts.checkZoneURL(); err != nil {
		return nil, err
	}
	application, mechanism, err := opts.application()
	if err != nil {
		return nil, err
	}
	timeout := opts.Timeout
	if timeout == 0 {
		timeout = DefaultTimeout
	}
	return &Client{
		HTTP: &http.Client{
			Transport: guard{base: opts.transport()},
			Timeout:   timeout,
			// Discovery names the endpoints. A redirect away from one would
			// move client authentication to another host.
			CheckRedirect: func(req *http.Request, _ []*http.Request) error {
				return fmt.Errorf("%w to %s", ErrRedirect, req.URL.Redacted())
			},
		},
		Application: application,
		Mechanism:   mechanism,
		Timeout:     timeout,
	}, nil
}

// checkZoneURL refuses a zone that the client must not authenticate to.
// internal/config applies the same rule, and this check covers a Client that
// another caller builds.
func (o Options) checkZoneURL() error {
	parsed, err := url.Parse(o.ZoneURL)
	if err != nil {
		return fmt.Errorf("%w: identity.zone_url does not parse: %w", errConfigure, err)
	}
	if parsed.Scheme != schemeHTTPS {
		return fmt.Errorf("%w: %w, not %q", errConfigure, ErrCleartext, o.ZoneURL)
	}
	return nil
}

// application builds the client credential and the description text. It
// refuses a configuration that names neither mechanism, and one that names
// both.
//
//nolint:ireturn // the SDK uses one interface for both mechanisms
func (o Options) application() (oauth.ApplicationCredential, string, error) {
	switch {
	case o.WorkloadTokenFile != "" && o.ClientSecret != "":
		return nil, "", fmt.Errorf(
			"%w: it names a workload token file and a client secret; configure one", errConfigure,
		)
	case o.WorkloadTokenFile != "":
		return o.workloadIdentity()
	case o.ClientSecret != "":
		application, err := oauth.NewClientSecret(o.ClientID, o.ClientSecret)
		if err != nil {
			return nil, "", fmt.Errorf("%w: %w", errConfigure, err)
		}
		return application, "authenticated by a client secret", nil
	default:
		return nil, "", fmt.Errorf("%w: it names no workload token file and no client secret", errConfigure)
	}
}

// workloadIdentity authenticates with the projected ServiceAccount token. The
// client ID goes on the form beside the assertion, because the token-federation
// credential identifies the client by that parameter.
//
//nolint:ireturn // the SDK uses one interface for both mechanisms
func (o Options) workloadIdentity() (oauth.ApplicationCredential, string, error) {
	if err := credential.CheckTokenFile(errConfigure, o.WorkloadTokenFile); err != nil {
		//nolint:wrapcheck // CheckTokenFile wraps errConfigure, which callers match on
		return nil, "", err
	}
	tokens, err := oauth.NewFileTokenSource(oauth.WithFileTokenPath(o.WorkloadTokenFile))
	if err != nil {
		return nil, "", fmt.Errorf("%w: %w", errConfigure, err)
	}
	application, err := oauth.NewWorkloadIdentity(tokens, oauth.WithWorkloadClientID(o.ClientID))
	if err != nil {
		return nil, "", fmt.Errorf("%w: %w", errConfigure, err)
	}
	return application, "authenticated by the workload token at " + o.WorkloadTokenFile, nil
}

// transport connects to the zone with TLS 1.2 or later, the configured roots,
// no proxy, and the deny list on every resolved address.
func (o Options) transport() *http.Transport {
	denyAddr := o.DenyAddr
	dialer := &net.Dialer{
		Timeout: dialTimeout,
		ControlContext: func(_ context.Context, _, address string, _ syscall.RawConn) error {
			if denyAddr == nil {
				return nil
			}
			addrPort, err := netip.ParseAddrPort(address)
			if err != nil || denyAddr(addrPort.Addr()) {
				return fmt.Errorf("%w: %s", ErrDenied, address)
			}
			return nil
		},
	}
	return &http.Transport{
		Proxy:               nil,
		DialContext:         dialer.DialContext,
		TLSClientConfig:     &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: o.Roots},
		TLSHandshakeTimeout: tlsHandshakeTimeout,
	}
}

// guard refuses a cleartext request and limits the size of every response.
// Discovery and every later request go through it, so metadata naming an http
// endpoint never reaches a socket.
type guard struct {
	base http.RoundTripper
}

func (g guard) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.URL.Scheme != schemeHTTPS {
		return nil, fmt.Errorf("%w: %s", ErrCleartext, req.URL.Redacted())
	}
	response, err := g.base.RoundTrip(req)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrTransport, err)
	}
	response.Body = &limitedBody{body: response.Body, left: maxResponseSize}
	return response, nil
}

// limitedBody reads at most maxResponseSize bytes and fails past that. It
// reads one byte beyond the limit to tell a body at the limit from a longer
// one.
type limitedBody struct {
	body io.ReadCloser
	left int64
}

func (b *limitedBody) Read(buf []byte) (int, error) {
	if b.left < 0 {
		return 0, ErrTooLarge
	}
	if int64(len(buf)) > b.left+1 {
		buf = buf[:b.left+1]
	}
	read, err := b.body.Read(buf)
	b.left -= int64(read)
	if b.left < 0 {
		return 0, ErrTooLarge
	}
	switch {
	case err == nil:
		return read, nil
	case errors.Is(err, io.EOF):
		//nolint:wrapcheck // io.EOF must stay unwrapped so a reader stops
		return read, err
	default:
		return read, fmt.Errorf("%w: read the answer: %w", ErrTransport, err)
	}
}

func (b *limitedBody) Close() error {
	if err := b.body.Close(); err != nil {
		return fmt.Errorf("close the zone response: %w", err)
	}
	return nil
}
