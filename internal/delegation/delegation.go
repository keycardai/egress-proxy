// Package delegation supplies upstream credentials from a grant that the
// owner approves through an RFC 8628 device authorization.
//
// The Source holds the refresh token and the access tokens in process memory.
// NEVER write the device code, the refresh token or an access token to disk,
// a log line, an error or a Status.
package delegation

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/keycardai/go-sdk/oauth"
	"golang.org/x/sync/semaphore"

	"github.com/keycardai/egress-proxy/internal/credential"
	"github.com/keycardai/egress-proxy/internal/zone"
)

// State is where the delegation stands.
type State string

const (
	// StateUnauthorized means the proxy does not hold a grant and is not
	// waiting for a device authorization. The next request that needs a
	// credential starts one.
	StateUnauthorized State = "unauthorized"
	// StatePending means a device authorization waits for the owner.
	StatePending State = "pending"
	// StateAuthorized means the proxy holds a refresh token.
	StateAuthorized State = "authorized"
	// StateDenied means the owner refused. Only Authorize starts another
	// device authorization.
	StateDenied State = "denied"
	// StateRevoked means Revoke ran. The state is terminal for the process.
	StateRevoked State = "revoked"
)

// These are the OAuth error codes the state machine reads.
const (
	codeInvalidGrant              = "invalid_grant"
	codeExpiredToken              = "expired_token"
	codeAccessDenied              = "access_denied"
	codeUnauthorizedClient        = "unauthorized_client"
	codeInvalidTarget             = "invalid_target"
	codeInsufficientAuthorization = "insufficient_authorization"
	codeAuthorizationPending      = "authorization_pending"
	codeSlowDown                  = "slow_down"
)

// knownOAuthCode returns code when it is a standard OAuth error code, or
// "unknown" otherwise so zone-controlled strings never reach errors or status.
func knownOAuthCode(code string) string {
	switch code {
	case codeInvalidGrant, codeExpiredToken, codeAccessDenied, codeUnauthorizedClient,
		codeInvalidTarget, codeInsufficientAuthorization,
		"invalid_client", "invalid_request", "invalid_scope",
		"unsupported_grant_type", "unsupported_token_type",
		codeAuthorizationPending, codeSlowDown,
		"server_error", "temporarily_unavailable":
		return code
	default:
		return "unknown"
	}
}

// zoneErrorText describes a zone failure using only our own wording, known
// OAuth error codes, and HTTP status codes. It omits zone-controlled
// error_description text, unknown codes, and URLs so echoed secrets cannot
// reach Status.Error or returned errors. A zone guard comes first because the
// SDK can wrap it in an OAuthError with code invalid_response.
func zoneErrorText(err error) string {
	for _, guard := range []error{zone.ErrCleartext, zone.ErrRedirect, zone.ErrTooLarge, zone.ErrDenied} {
		if errors.Is(err, guard) {
			return guard.Error()
		}
	}
	if zoneErr, ok := errors.AsType[*oauth.OAuthError](err); ok {
		code := knownOAuthCode(zoneErr.ErrorCode)
		if zoneErr.Status > 0 {
			return fmt.Sprintf("oauth error %s (HTTP %d)", code, zoneErr.Status)
		}
		return "oauth error " + code
	}
	if httpErr, ok := errors.AsType[*oauth.HTTPError](err); ok && httpErr.Status > 0 {
		return fmt.Sprintf("zone returned HTTP %d", httpErr.Status)
	}
	for _, failure := range zoneFailures() {
		if failure.match(err) {
			return failure.text
		}
	}
	return "zone request failed"
}

// zoneFailure is a fixed phrase for the zone failures that match.
type zoneFailure struct {
	match func(error) bool
	text  string
}

// zoneFailures names the other zone failures in order of precedence. The SDK
// messages of these errors can quote a URL from the zone metadata, so the text
// is a fixed phrase of our own. NEVER return the message of an SDK error.
func zoneFailures() []zoneFailure {
	return []zoneFailure{
		{func(err error) bool { return errors.Is(err, context.DeadlineExceeded) }, "zone request timed out"},
		{func(err error) bool { return errors.Is(err, context.Canceled) }, "zone request cancelled"},
		{isType[*oauth.IssuerMismatchError], "the zone metadata names another issuer"},
		{isType[*oauth.InvalidMetadataError], "the zone metadata does not decode"},
		// The SDK returns a ConfigurationError at request time when the metadata
		// omits an endpoint or names one it does not accept.
		{isType[*oauth.ConfigurationError], "the zone metadata does not name a usable endpoint"},
		{isType[*oauth.WorkloadIdentityRuntimeError], "the workload token is not usable"},
		{isType[*oauth.DeviceAuthorizationDiscoveryError], "zone discovery failed"},
		{isType[*oauth.TokenEndpointDiscoveryError], "zone discovery failed"},
	}
}

// isType reports whether err or an error it wraps is a T.
func isType[T error](err error) bool {
	_, ok := errors.AsType[T](err)
	return ok
}

// defaultPollInterval is the RFC 8628 section 3.2 default when a device
// authorization response omits interval.
const defaultPollInterval = 5 * time.Second

// slowDownIncrement is what RFC 8628 section 3.5 adds to the interval on each
// slow_down.
const slowDownIncrement = 5 * time.Second

// expirySkew is how long before its expiry a cached access token stops being
// used. It covers the time the request takes to reach the upstream.
const expirySkew = 30 * time.Second

// ErrConflict is returned by Authorize when the current state cannot start a
// device authorization.
var ErrConflict = errors.New("the delegation state does not allow a new device authorization")

var (
	errNoRefreshToken = errors.New("the zone approved the device authorization without a refresh token")
	errRefused        = errors.New("the owner refused the device authorization")
	errStopped        = errors.New("the delegation source stopped")
)

// These name the step of a zone failure. Every error and Status.Error that
// reports a zone failure starts with one.
var (
	errRequestDeviceAuth = errors.New("request a device authorization")
	errPoll              = errors.New("poll for the owner's decision")
	errRefresh           = errors.New("refresh the grant")
	errRevokeFailed      = errors.New("revoke the grant at the zone")
)

// failed is the error for a zone failure in step. Its text is the step and
// zoneErrorText.
func failed(step, err error) error {
	return fmt.Errorf("%w: %s", step, zoneErrorText(err))
}

// scopes is the scope of every device authorization. Without offline_access
// the zone does not issue a refresh token.
func scopes() []string { return []string{"openid", "offline_access"} }

// Options configures a Source. Exactly one of WorkloadTokenFile and
// ClientSecret authenticates the client.
type Options struct {
	// ZoneURL is the issuer URL for RFC 8414 discovery. It must be https.
	ZoneURL string
	// ClientID is the application credential that the proxy uses.
	ClientID string
	// WorkloadTokenFile is the projected ServiceAccount token. The proxy
	// reads it for every zone request.
	WorkloadTokenFile string
	// ClientSecret is the application credential secret.
	ClientSecret string
	// ApprovalURL is the page Pending names. Empty selects the zone's
	// verification_uri.
	ApprovalURL string
	// Timeout is the budget for one zone request. Zero selects
	// zone.DefaultTimeout.
	Timeout time.Duration
	// Roots verifies the zone. Nil selects the system roots.
	Roots *x509.CertPool
	// DenyAddr reports whether an address is on the platform deny list. Nil
	// skips the check.
	DenyAddr func(netip.Addr) bool
	// Clock supplies the time and the waits between polls. Nil selects the
	// system clock.
	Clock oauth.DeviceClock
	// OnChange, when set, receives each state the source enters, in order.
	// The call runs on the goroutine that changed the state, which can be
	// Run's poll or a refresh, or on one that is delivering an earlier change.
	// The source does not hold its lock during the call, so the callback can
	// call Status and Pending. NEVER call Authorize, Revoke or Credential from
	// it. Each can wait for Run or for a refresh. The goroutine that delivers
	// the change can be either one, and it stays blocked until the callback
	// returns.
	OnChange func(State)
}

// Status is the delegation as the admin socket reports it. It never holds
// the device code or a token.
type Status struct {
	State State `json:"state"`
	// UserCode, VerificationURI, VerificationURIComplete and ExpiresAt
	// describe the device authorization that waits. They are zero outside
	// StatePending and while the zone has not answered the request.
	UserCode                string    `json:"user_code,omitempty"`
	VerificationURI         string    `json:"verification_uri,omitempty"`
	VerificationURIComplete string    `json:"verification_uri_complete,omitempty"`
	ExpiresAt               time.Time `json:"expires_at,omitzero"`
	// Error is the last failure of a device authorization or of the grant.
	Error string `json:"error,omitempty"`
}

// Pending is what an answer to the workload says about a device authorization
// that waits. It never holds the user code.
type Pending struct {
	// VerificationURI is Options.ApprovalURL when set, and the zone's
	// verification_uri otherwise.
	VerificationURI string
	// ExpiresAt is when the device authorization expires.
	ExpiresAt time.Time
	// Interval is the wait between two polls that the zone asked for.
	Interval time.Duration
}

// token is a cached access token.
type token struct {
	issued  credential.Issued
	expires time.Time
}

// flow is one device authorization. Run requests it from the zone and polls
// for the owner's decision. Source.mu guards its fields. A caller reads err
// without the lock once ready is closed.
type flow struct {
	// generation is Source.generation when the flow entered StatePending. A
	// result for a flow whose generation is stale is dropped.
	generation uint64
	// ready closes when the zone answers the request or the flow ends before
	// that. Close it only through Source.answer.
	ready chan struct{}
	// err is the outcome for the callers that wait on ready.
	err error
	// auth is the zone's answer. It is nil until the zone answers.
	auth *oauth.DeviceAuthorization
	// cancel stops the device authorization request and the waits between
	// polls, but never a poll request. Run sets it when it serves the flow.
	cancel context.CancelFunc
	// done closes when Run is finished with the flow.
	done chan struct{}
}

// Source supplies credentials from the device grant. It satisfies
// credential.Source.
type Source struct {
	zoneURL     string
	approvalURL string
	describe    string
	client      *zone.Client
	device      *oauth.DeviceAuthorizationClient
	clock       oauth.DeviceClock
	onChange    func(State)
	// start hands Run each flow that begin makes. It holds at most one: begin
	// makes a flow only when Source.flow is nil or answered, and a queued
	// flow stays Source.flow and unanswered until Run serves it or Revoke
	// ends the delegation for good.
	start chan *flow
	// onWait, when set, runs before a caller blocks on a flow's ready.
	onWait func()

	// refreshing serializes refreshes and Revoke, so a rotated refresh token
	// replaces the previous one before the next refresh reads it.
	refreshing *semaphore.Weighted

	// mu guards every field below. NEVER hold it across a zone request or a
	// call to onChange.
	mu    sync.Mutex
	state State
	// generation changes on every state change. A result from an earlier
	// generation is dropped.
	generation uint64
	// flow is the device authorization of StatePending. It is nil in every
	// other state.
	flow *flow
	// running is the flow Run is serving, which can outlive StatePending.
	running *flow
	// stopped is true once Run has returned. begin does not start a flow
	// after that, because nothing serves it.
	stopped bool
	// refreshToken is the grant. Only refresh uses it, and only in
	// StateAuthorized. In StateRevoked it is the token Revoke has yet to
	// revoke at the zone.
	refreshToken string
	cache        map[string]token
	lastErr      string
	// changes holds the states entered and not yet delivered to onChange.
	changes []State
	// delivering is true while a goroutine calls onChange.
	delivering bool
}

// New builds the source in StateUnauthorized without reading from the
// network. The source contacts the zone when a request needs a credential or
// Authorize is called. Run must be running for a device authorization to
// start.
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
	clock := opts.Clock
	if clock == nil {
		clock = systemClock{}
	}
	device, err := oauth.NewDeviceAuthorizationClient(opts.ZoneURL,
		oauth.WithDeviceCredential(client.Application),
		oauth.WithDeviceHTTPClient(client.HTTP),
		oauth.WithDeviceRequestTimeout(client.Timeout),
		oauth.WithDeviceClock(clock),
	)
	if err != nil {
		return nil, fmt.Errorf("configure the device delegation: %w", err)
	}
	return &Source{
		zoneURL:     opts.ZoneURL,
		approvalURL: opts.ApprovalURL,
		describe:    fmt.Sprintf("a Keycard device delegation at %s, %s", opts.ZoneURL, client.Mechanism),
		client:      client,
		device:      device,
		clock:       clock,
		onChange:    opts.OnChange,
		start:       make(chan *flow, 1),
		refreshing:  semaphore.NewWeighted(1),
		state:       StateUnauthorized,
		cache:       map[string]token{},
	}, nil
}

type systemClock struct{}

func (systemClock) Now() time.Time                         { return time.Now() }
func (systemClock) After(d time.Duration) <-chan time.Time { return time.After(d) }

// Describe names the zone and the mechanism. It never includes a secret.
func (s *Source) Describe() string { return s.describe }

// String implements fmt.Stringer. It names the source and the state only.
func (s *Source) String() string { return s.describe + ", " + string(s.Status().State) }

// GoString implements fmt.GoStringer with the same text as String.
func (s *Source) GoString() string { return s.String() }

// LogValue implements slog.LogValuer with the same text as String.
func (s *Source) LogValue() slog.Value { return slog.StringValue(s.String()) }

// Status reports the state, the device authorization that waits and the last
// failure.
func (s *Source) Status() Status {
	s.mu.Lock()
	defer s.mu.Unlock()
	status := Status{State: s.state, Error: s.lastErr}
	if s.flow != nil && s.flow.auth != nil {
		status.UserCode = s.flow.auth.UserCode
		status.VerificationURI = s.flow.auth.VerificationURI
		status.VerificationURIComplete = s.flow.auth.VerificationURIComplete
		status.ExpiresAt = s.flow.auth.ExpiresAt
	}
	return status
}

// Pending reports the device authorization that waits. It returns false
// outside StatePending and while the zone has not answered the request.
func (s *Source) Pending() (Pending, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.flow == nil || s.flow.auth == nil {
		return Pending{}, false
	}
	page := s.approvalURL
	if page == "" {
		page = s.flow.auth.VerificationURI
	}
	return Pending{
		VerificationURI: page,
		ExpiresAt:       s.flow.auth.ExpiresAt,
		Interval:        pollIntervalOf(s.flow.auth.Interval),
	}, true
}

// Run requests and polls each device authorization the source starts. It
// returns nil when ctx ends. From then on, a request that finds no grant gets
// delegation_pending at once.
func (s *Source) Run(ctx context.Context) error {
	for ctx.Err() == nil {
		select {
		case <-ctx.Done():
		case next := <-s.start:
			s.serve(ctx, next)
		}
	}
	s.stop()
	return nil
}

// Authorize starts a device authorization from StateUnauthorized or
// StateDenied and waits for the zone to answer the request. A caller that
// arrives while the request is in flight shares its outcome. It returns
// ErrConflict in any other state.
func (s *Source) Authorize(ctx context.Context) error {
	next, state := s.begin(StateUnauthorized, StateDenied)
	if next == nil {
		return fmt.Errorf("%w: it is %s", ErrConflict, state)
	}
	return s.wait(ctx, next)
}

// Revoke ends the grant. It moves to StateRevoked and drops the cached access
// tokens before it waits for the poll or an in-flight refresh, so no request
// uses the grant after Revoke begins. A poll request in flight runs to its
// answer. A refresh token it returns is the one Revoke revokes at the zone.
// If the zone call fails, the token stays and the next Revoke retries it.
func (s *Source) Revoke(ctx context.Context) error {
	s.mu.Lock()
	var running chan struct{}
	if s.running != nil {
		running = s.running.done
	}
	if s.state != StateRevoked {
		s.enter(StateRevoked, "")
	}
	s.unlock()

	if running != nil {
		select {
		case <-running:
		case <-ctx.Done():
			return fmt.Errorf("wait for poll to stop: %w", ctx.Err())
		}
	}
	if err := s.refreshing.Acquire(ctx, 1); err != nil {
		return fmt.Errorf("wait to revoke the grant: %w", err)
	}
	defer s.refreshing.Release(1)

	s.mu.Lock()
	refreshToken := s.refreshToken
	s.mu.Unlock()
	if refreshToken == "" {
		return nil
	}

	revokeCtx, cancel := context.WithTimeout(ctx, s.client.Timeout)
	defer cancel()
	err := oauth.RevokeToken(revokeCtx, s.zoneURL,
		oauth.RevokeTokenRequest{Token: refreshToken, Credential: s.client.Application},
		oauth.WithRevocationHTTPClient(s.client.HTTP),
		oauth.WithRevocationRequestTimeout(s.client.Timeout),
	)
	s.mu.Lock()
	defer s.mu.Unlock()
	if err != nil {
		failure := failed(errRevokeFailed, err)
		s.lastErr = failure.Error()
		return failure
	}
	if s.refreshToken == refreshToken {
		s.refreshToken = ""
		s.lastErr = ""
	}
	return nil
}

// Credential returns the access token for resource.
//
// It returns credential.ErrDelegationPending while the owner has not
// approved, and starts a device authorization when none waits. It returns
// credential.ErrDelegationMissing after a refusal or Revoke. With a grant it
// returns a cached token that expires more than 30 s from now, and refreshes
// for the resource otherwise. A refresh failure is
// credential.ErrExchangeDenied or credential.ErrExchangeFailed.
func (s *Source) Credential(ctx context.Context, resource string) (credential.Issued, error) {
	s.mu.Lock()
	state := s.state
	issued, ok := s.cached(resource)
	s.mu.Unlock()
	switch {
	case ok:
		return issued, nil
	case state == StateAuthorized:
		return s.refresh(ctx, resource)
	default:
		return credential.Issued{}, s.ask(ctx)
	}
}

// cached returns the cached token for resource in StateAuthorized when it
// expires later than the skew from now. The caller holds s.mu.
func (s *Source) cached(resource string) (credential.Issued, bool) {
	entry, ok := s.cache[resource]
	if s.state != StateAuthorized || !ok || entry.expires.Sub(s.clock.Now()) <= expirySkew {
		return credential.Issued{}, false
	}
	return entry.issued, true
}

// ask is the answer to a request that finds no grant. In StateUnauthorized it
// starts a device authorization and waits for the zone to answer the request.
func (s *Source) ask(ctx context.Context) error {
	next, state := s.begin(StateUnauthorized)
	if next == nil {
		if state == StateDenied || state == StateRevoked {
			return credential.ErrDelegationMissing
		}
		return credential.ErrDelegationPending
	}
	err := s.wait(ctx, next)
	switch {
	case err == nil, errors.Is(err, errStopped):
		return credential.ErrDelegationPending
	case errors.Is(err, ErrConflict):
		// Revoke ended the flow before the zone answered.
		return credential.ErrDelegationMissing
	default:
		return fmt.Errorf("%w: %w", credential.ErrExchangeFailed, err)
	}
}

// stop marks the source stopped. If Run never served the flow of
// StatePending, stop answers its waiters with errStopped and returns to
// StateUnauthorized.
func (s *Source) stop() {
	s.mu.Lock()
	defer s.unlock()
	s.stopped = true
	if s.flow == nil || answered(s.flow) {
		return
	}
	s.answer(s.flow, errStopped)
	s.enter(StateUnauthorized, s.lastErr)
}

// begin returns the flow a caller waits on. It is the flow whose request is in
// flight, or a new flow when the state is one of from and Run has not
// stopped. Otherwise it returns nil and the state.
func (s *Source) begin(from ...State) (*flow, State) {
	s.mu.Lock()
	defer s.unlock()
	if s.flow != nil && !answered(s.flow) {
		return s.flow, s.state
	}
	if s.stopped || !slices.Contains(from, s.state) {
		return nil, s.state
	}
	// The last error stays visible while a device authorization that follows
	// an expiry or a failed request waits. Authorize after a refusal clears it.
	lastErr := ""
	if s.state == StateUnauthorized {
		lastErr = s.lastErr
	}
	s.enter(StatePending, lastErr)
	s.flow = &flow{generation: s.generation, ready: make(chan struct{}), done: make(chan struct{})}
	select {
	case s.start <- s.flow:
	default:
	}
	return s.flow, s.state
}

// wait blocks until the zone answers the request of next or ctx ends.
func (s *Source) wait(ctx context.Context, next *flow) error {
	if !answered(next) && s.onWait != nil {
		s.onWait()
	}
	select {
	case <-next.ready:
		return next.err
	case <-ctx.Done():
		return fmt.Errorf("wait for device authorization: %w", ctx.Err())
	}
}

func answered(next *flow) bool {
	select {
	case <-next.ready:
		return true
	default:
		return false
	}
}

// serve requests the device authorization of next and polls until the owner
// decides, the authorization expires, the flow ends or ctx ends.
func (s *Source) serve(ctx context.Context, next *flow) {
	s.mu.Lock()
	if s.flow != next {
		s.mu.Unlock()
		return
	}
	flowCtx, cancel := context.WithCancel(ctx)
	next.cancel = cancel
	s.running = next
	s.mu.Unlock()
	defer func() {
		cancel()
		s.mu.Lock()
		s.running = nil
		s.mu.Unlock()
		close(next.done)
	}()

	// The request omits resource. The owner consents to the resources the zone
	// holds for this client.
	reqCtx, cancelReq := context.WithTimeout(flowCtx, s.client.Timeout)
	auth, err := s.device.RequestDeviceAuthorization(reqCtx, oauth.DeviceAuthorizationRequest{Scopes: scopes()})
	cancelReq()
	if s.started(next, auth, err) {
		s.poll(flowCtx, *auth, next)
	}
}

// started records the zone's answer to the request of next. A failed request
// returns the source to StateUnauthorized. It reports whether to poll.
func (s *Source) started(next *flow, auth *oauth.DeviceAuthorization, err error) bool {
	s.mu.Lock()
	defer s.unlock()
	if s.generation != next.generation {
		return false
	}
	if err != nil {
		failure := failed(errRequestDeviceAuth, err)
		s.answer(next, failure)
		s.leave(StateUnauthorized, failure.Error())
		return false
	}
	next.auth = auth
	s.answer(next, nil)
	return true
}

// answer settles the outcome of the request of next for its waiters. The
// caller holds s.mu.
func (s *Source) answer(next *flow, err error) {
	if answered(next) {
		return
	}
	next.err = err
	close(next.ready)
}

// poll asks the zone for the owner's decision on next until the zone gives
// it, the authorization expires or ctx ends. It waits the interval before
// each poll request, as RFC 8628 section 3.5 asks. ctx ends the waits only.
// NEVER let it cancel a poll request: the zone can issue tokens in answer, and
// Revoke must see them to revoke them. The request timeout bounds each one.
func (s *Source) poll(ctx context.Context, auth oauth.DeviceAuthorization, next *flow) {
	expired := &oauth.OAuthError{ErrorCode: codeExpiredToken}
	interval := pollIntervalOf(auth.Interval)
	for {
		// The next poll would start after the device code expires.
		if interval > auth.ExpiresAt.Sub(s.clock.Now()) {
			s.settle(next, nil, expired)
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-s.clock.After(interval):
		}
		if s.clock.Now().After(auth.ExpiresAt) {
			s.settle(next, nil, expired)
			return
		}
		response, err := s.device.PollToken(context.WithoutCancel(ctx), auth)
		wait, again := backoff(interval, err)
		if !again {
			s.settle(next, response, err)
			return
		}
		s.note(next, err)
		interval = wait
	}
}

// backoff returns the wait before the next poll after a poll that failed with
// err, and false when err is the zone's final answer. It follows RFC 8628
// section 3.5. authorization_pending keeps the interval, slow_down adds 5 s,
// and a network failure doubles it. A 5xx or a 429 keeps the interval.
func backoff(interval time.Duration, err error) (time.Duration, bool) {
	if err == nil {
		return 0, false
	}
	if status := statusOf(err); status >= http.StatusInternalServerError || status == http.StatusTooManyRequests {
		return interval, true
	}
	switch code := oauthCode(err); {
	case code == codeAuthorizationPending:
		return interval, true
	case code == codeSlowDown:
		return interval + slowDownIncrement, true
	case code == "" && isNetwork(err):
		return interval + interval, true
	default:
		return 0, false
	}
}

// statusOf is the HTTP status of the zone answer in err, or 0 when err does
// not hold one.
func statusOf(err error) int {
	if zoneErr, ok := errors.AsType[*oauth.OAuthError](err); ok {
		return zoneErr.Status
	}
	if httpErr, ok := errors.AsType[*oauth.HTTPError](err); ok {
		return httpErr.Status
	}
	return 0
}

// oauthCode is the OAuth error code in err, or "" when err does not hold one.
func oauthCode(err error) string {
	if zoneErr, ok := errors.AsType[*oauth.OAuthError](err); ok {
		return zoneErr.ErrorCode
	}
	return ""
}

// isNetwork reports whether err is a transport failure, including a request
// timeout, and not an answer from the zone. The zone client marks every
// failure to send a request or read its answer with zone.ErrTransport. A
// net.Error covers what http.Client reports itself: a redirect it refused,
// and a Client.Timeout while reading the body, whose error does not wrap the
// read error.
func isNetwork(err error) bool {
	if errors.Is(err, zone.ErrTransport) {
		return true
	}
	_, ok := errors.AsType[net.Error](err)
	return ok
}

// note records a poll failure that the loop retries in Status.Error. It
// records nothing for authorization_pending and slow_down, or when next has
// ended.
func (s *Source) note(next *flow, err error) {
	if code := oauthCode(err); code == codeAuthorizationPending || code == codeSlowDown {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.flow == next {
		s.lastErr = failed(errPoll, err).Error()
	}
}

// settle moves the state out of StatePending with the final result of the
// poll. It keeps the refresh token of an approval and discards the access
// token. After Revoke it keeps the refresh token for Revoke to revoke. Only an
// expiry lets a request start another device authorization.
func (s *Source) settle(next *flow, response *oauth.TokenResponse, err error) {
	s.mu.Lock()
	defer s.unlock()
	approved := err == nil && response.RefreshToken != ""
	switch code := oauthCode(err); {
	case s.state == StateRevoked:
		if approved {
			s.refreshToken = response.RefreshToken
		}
	case s.generation != next.generation:
	case approved:
		s.leave(StateAuthorized, "")
		s.refreshToken = response.RefreshToken
	case err == nil:
		s.leave(StateDenied, errNoRefreshToken.Error())
	case code == codeExpiredToken:
		s.leave(StateUnauthorized, failed(errPoll, err).Error())
	case code == codeAccessDenied:
		s.leave(StateDenied, errRefused.Error())
	default:
		s.leave(StateDenied, failed(errPoll, err).Error())
	}
}

// leave ends the current device authorization or grant and enters state. It
// drops the refresh token. The caller holds s.mu.
func (s *Source) leave(state State, lastErr string) {
	s.refreshToken = ""
	s.enter(state, lastErr)
}

// enter moves to state. It ends the device authorization of StatePending and
// drops every cached access token. The caller holds s.mu and calls s.unlock
// to deliver the change.
func (s *Source) enter(state State, lastErr string) {
	s.state = state
	s.generation++
	if s.flow != nil {
		s.answer(s.flow, fmt.Errorf("%w: it is %s", ErrConflict, state))
		if s.flow.cancel != nil {
			s.flow.cancel()
		}
		s.flow = nil
	}
	clear(s.cache)
	s.lastErr = lastErr
	if s.onChange != nil {
		s.changes = append(s.changes, state)
	}
}

// unlock releases s.mu and delivers the states entered meanwhile to
// onChange. Only one goroutine delivers at a time, so the calls keep the
// order of the changes.
func (s *Source) unlock() {
	if s.delivering || len(s.changes) == 0 {
		s.mu.Unlock()
		return
	}
	s.delivering = true
	for len(s.changes) > 0 {
		changes := s.changes
		s.changes = nil
		s.mu.Unlock()
		for _, state := range changes {
			s.onChange(state)
		}
		s.mu.Lock()
	}
	s.delivering = false
	s.mu.Unlock()
}

func pollIntervalOf(seconds int) time.Duration {
	if seconds <= 0 {
		return defaultPollInterval
	}
	return time.Duration(seconds) * time.Second
}

// refresh redeems the refresh token for resource. One refresh runs at a time,
// and the zone call runs with context.WithoutCancel so a cancelled caller does
// not drop a rotated refresh token.
func (s *Source) refresh(ctx context.Context, resource string) (credential.Issued, error) {
	if err := s.refreshing.Acquire(ctx, 1); err != nil {
		return credential.Issued{}, fmt.Errorf("%w: wait for the refresh in flight: %w", credential.ErrExchangeFailed, err)
	}
	defer s.refreshing.Release(1)

	// A refresh or Revoke that ran first can have filled the cache or ended the
	// grant.
	s.mu.Lock()
	if issued, ok := s.cached(resource); ok {
		s.mu.Unlock()
		return issued, nil
	}
	if s.state != StateAuthorized {
		s.mu.Unlock()
		return credential.Issued{}, s.ask(ctx)
	}
	refreshToken, generation := s.refreshToken, s.generation
	s.mu.Unlock()

	refreshCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), s.client.Timeout)
	defer cancel()
	response, err := oauth.RefreshAuthorization(refreshCtx, s.zoneURL,
		oauth.RefreshAuthorizationRequest{
			RefreshToken: refreshToken,
			Credential:   s.client.Application,
			Resources:    []string{resource},
		},
		oauth.WithRefreshHTTPClient(s.client.HTTP),
		oauth.WithRefreshRequestTimeout(s.client.Timeout),
	)
	if err != nil {
		return credential.Issued{}, s.refused(ctx, err, generation)
	}
	return s.storeRefresh(ctx, resource, generation, response)
}

// storeRefresh keeps a rotated refresh token and caches the access token. If
// the grant ended during the refresh, it keeps the rotated token only for
// Revoke and returns the answer of the current state.
func (s *Source) storeRefresh(
	ctx context.Context, resource string, generation uint64, response *oauth.TokenResponse,
) (credential.Issued, error) {
	s.mu.Lock()
	if s.generation != generation {
		if s.state == StateRevoked && response.RefreshToken != "" {
			s.refreshToken = response.RefreshToken
		}
		s.mu.Unlock()
		return credential.Issued{}, s.ask(ctx)
	}
	if response.RefreshToken != "" {
		s.refreshToken = response.RefreshToken
	}
	result := credential.IssuedFromToken(response)
	if response.ExpiresIn != nil {
		lifetime := time.Duration(*response.ExpiresIn) * time.Second
		s.cache[resource] = token{issued: result, expires: s.clock.Now().Add(lifetime)}
	}
	s.mu.Unlock()
	return result, nil
}

// refused maps a refresh failure to the error the request gets. On
// invalid_grant the grant is gone, so the source starts a new device
// authorization. Every other failure leaves the state alone.
func (s *Source) refused(ctx context.Context, err error, generation uint64) error {
	failure := failed(errRefresh, err)
	zoneErr, ok := errors.AsType[*oauth.OAuthError](err)
	if !ok {
		return fmt.Errorf("%w: %w", credential.ErrExchangeFailed, failure)
	}
	switch zoneErr.ErrorCode {
	case codeInvalidGrant:
		s.mu.Lock()
		if s.generation == generation {
			s.leave(StateUnauthorized, failure.Error())
		}
		s.unlock()
		return s.ask(ctx)
	case codeAccessDenied, codeUnauthorizedClient, codeInvalidTarget, codeInsufficientAuthorization:
		return fmt.Errorf("%w: %w", credential.ErrExchangeDenied, failure)
	default:
		return fmt.Errorf("%w: %w", credential.ErrExchangeFailed, failure)
	}
}
