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
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/keycardai/go-sdk/oauth"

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
)

// defaultPollInterval is the RFC 8628 section 3.2 default when a device
// authorization response omits interval.
const defaultPollInterval = 5 * time.Second

// expirySkew is how long before its expiry a cached access token stops being
// used. It covers the time the request takes to reach the upstream.
const expirySkew = 30 * time.Second

// redacted replaces a device code or a token in error text.
const redacted = "[redacted]"

// ErrConflict is returned by Authorize when the current state cannot start a
// device authorization.
var ErrConflict = errors.New("the delegation state does not allow a new device authorization")

var (
	errNoRefreshToken = errors.New("the zone approved the device authorization without a refresh token")
	errRefused        = errors.New("the owner refused the device authorization")
)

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
	// OnChange, when set, receives each state the source enters. The source
	// calls it with its lock held, so it must not call the source.
	OnChange func(State)
}

// Status is the delegation as the admin socket reports it. It never holds
// the device code or a token.
type Status struct {
	State State `json:"state"`
	// UserCode, VerificationURI, VerificationURIComplete and ExpiresAt
	// describe the device authorization that waits. They are zero outside
	// StatePending.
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
	// Interval is the wait between two polls of the zone.
	Interval time.Duration
}

// token is a cached access token.
type token struct {
	issued  credential.Issued
	expires time.Time
}

// flow is one device authorization handed to the poll loop.
type flow struct {
	auth oauth.DeviceAuthorization
	// generation is Source.generation when the authorization started. The
	// poll loop drops a flow whose generation is stale.
	generation uint64
}

// startCall coordinates concurrent device authorization requests so they share
// one zone call and its outcome.
type startCall struct {
	done chan struct{}
	err  error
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
	// flows sends each device authorization to Run. Only one waits at a time,
	// so a send never blocks.
	flows       chan flow
	onStartWait func()

	// refreshing is a one-slot semaphore that serializes refreshes and Revoke,
	// so a rotated refresh token replaces the previous one before the next
	// refresh reads it, and waiters can stop when their context ends.
	refreshing chan struct{}

	// mu guards every field below. NEVER hold it across a zone request.
	mu    sync.Mutex
	state State
	// generation changes whenever the state leaves StatePending or the grant
	// ends. A result from an earlier generation is dropped.
	generation uint64
	// auth is the device authorization that waits. It is nil outside
	// StatePending.
	auth *oauth.DeviceAuthorization
	// pollInterval is the wait between two polls of auth. It tracks the
	// interval the poll loop is using, including slow_down and backoff.
	pollInterval time.Duration
	// stopPoll stops the poll of auth. It is nil when Run has not picked the
	// device authorization up.
	stopPoll context.CancelFunc
	// pollDone closes when the running poll goroutine finishes settling.
	pollDone chan struct{}
	// starting is the in-flight device authorization request, if any.
	starting     *startCall
	refreshToken string
	// unrevokedToken holds a refresh token that Revoke still needs to revoke at
	// the zone. refresh never reads it.
	unrevokedToken string
	cache          map[string]token
	lastErr        string
}

// New builds the source in StateUnauthorized without reading from the
// network. The source contacts the zone when a request needs a credential or
// Authorize is called. Run must be running for an approval to take effect.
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
	deviceOpts := []oauth.DeviceAuthorizationOption{
		oauth.WithDeviceCredential(client.Application),
		oauth.WithDeviceHTTPClient(client.HTTP),
		oauth.WithDeviceRequestTimeout(client.Timeout),
	}
	if opts.Clock != nil {
		deviceOpts = append(deviceOpts, oauth.WithDeviceClock(opts.Clock))
	}
	device, err := oauth.NewDeviceAuthorizationClient(opts.ZoneURL, deviceOpts...)
	if err != nil {
		return nil, fmt.Errorf("configure the device delegation: %w", err)
	}
	clock := opts.Clock
	if clock == nil {
		clock = systemClock{}
	}
	return &Source{
		zoneURL:     opts.ZoneURL,
		approvalURL: opts.ApprovalURL,
		describe:    fmt.Sprintf("a Keycard device delegation at %s, %s", opts.ZoneURL, client.Mechanism),
		client:      client,
		device:      device,
		clock:       clock,
		onChange:    opts.OnChange,
		flows:       make(chan flow, 1),
		refreshing:  make(chan struct{}, 1),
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
	if s.auth != nil {
		status.UserCode = s.auth.UserCode
		status.VerificationURI = s.auth.VerificationURI
		status.VerificationURIComplete = s.auth.VerificationURIComplete
		status.ExpiresAt = s.auth.ExpiresAt
	}
	return status
}

// Pending reports the device authorization that waits. It returns false
// outside StatePending.
func (s *Source) Pending() (Pending, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.auth == nil {
		return Pending{}, false
	}
	page := s.approvalURL
	if page == "" {
		page = s.auth.VerificationURI
	}
	return Pending{
		VerificationURI: page,
		ExpiresAt:       s.auth.ExpiresAt,
		Interval:        s.pollInterval,
	}, true
}

// Run polls the zone for each device authorization the source starts. It
// returns nil when ctx ends.
func (s *Source) Run(ctx context.Context) error {
	for {
		select {
		case <-ctx.Done():
			return nil
		case next := <-s.flows:
			s.poll(ctx, next)
		}
	}
}

// Authorize starts a device authorization from StateUnauthorized or
// StateDenied. It returns ErrConflict in any other state.
func (s *Source) Authorize(ctx context.Context) error {
	return s.start(ctx, "", StateUnauthorized, StateDenied)
}

// acquire claims a one-slot semaphore or stops when ctx ends.
func acquire(ctx context.Context, sem chan struct{}) error {
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("acquire delegation lock: %w", err)
	}
	select {
	case sem <- struct{}{}:
		return nil
	case <-ctx.Done():
		return fmt.Errorf("acquire delegation lock: %w", ctx.Err())
	}
}

// Revoke ends the grant. It moves to StateRevoked and drops the refresh token
// and cached access tokens before waiting on any in-flight refresh, so no
// request uses the grant after Revoke begins. If the zone call fails, it keeps
// the token in a slot only Revoke reads and retries it on the next Revoke.
func (s *Source) Revoke(ctx context.Context) error {
	s.mu.Lock()
	pollDone := s.pollDone
	if s.state != StateRevoked {
		if s.refreshToken != "" {
			s.unrevokedToken = s.refreshToken
		}
		s.leave(StateRevoked, "")
	}
	s.mu.Unlock()

	if pollDone != nil {
		select {
		case <-pollDone:
		case <-ctx.Done():
			return fmt.Errorf("wait for poll to stop: %w", ctx.Err())
		}
	}

	if err := acquire(ctx, s.refreshing); err != nil {
		return fmt.Errorf("wait to revoke the grant: %w", err)
	}
	defer func() { <-s.refreshing }()

	s.mu.Lock()
	token := s.unrevokedToken
	s.mu.Unlock()
	if token == "" {
		return nil
	}

	revokeCtx, cancel := context.WithTimeout(ctx, s.client.Timeout)
	defer cancel()
	err := oauth.RevokeToken(revokeCtx, s.zoneURL,
		oauth.RevokeTokenRequest{Token: token, Credential: s.client.Application},
		oauth.WithRevocationHTTPClient(s.client.HTTP),
		oauth.WithRevocationRequestTimeout(s.client.Timeout),
	)
	if err == nil {
		s.mu.Lock()
		if s.unrevokedToken == token {
			s.unrevokedToken = ""
			s.lastErr = ""
		}
		s.mu.Unlock()
		return nil
	}
	text := strings.ReplaceAll(err.Error(), token, redacted)
	s.mu.Lock()
	s.lastErr = text
	s.mu.Unlock()
	//nolint:err113 // the text is scrubbed, so the chain is dropped
	return fmt.Errorf("revoke the grant at the zone: %s", text)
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
	issued, state := s.cached(resource)
	switch {
	case issued != nil:
		return *issued, nil
	case state == StateAuthorized:
		return s.refresh(ctx, resource)
	default:
		return credential.Issued{}, s.withoutGrant(ctx, state)
	}
}

// poll waits for the owner's decision on one device authorization. After a
// network failure, a 5xx or a 429 it resumes with the interval the failure
// names. The SDK ends the wait with expired_token once the next poll would
// start after ExpiresAt.
func (s *Source) poll(ctx context.Context, next flow) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	done := make(chan struct{})
	s.mu.Lock()
	stale := s.generation != next.generation
	if !stale {
		s.stopPoll = cancel
		s.pollDone = done
	}
	s.mu.Unlock()
	if stale {
		close(done)
		return
	}
	defer func() {
		s.mu.Lock()
		if s.pollDone == done {
			s.pollDone = nil
		}
		s.mu.Unlock()
		close(done)
	}()

	var resume []oauth.WaitForTokenOption
	for {
		response, err := s.device.WaitForToken(ctx, next.auth, resume...)
		var transient *oauth.DevicePollError
		if !errors.As(err, &transient) || ctx.Err() != nil {
			s.settle(ctx, next, response, err)
			return
		}
		s.mu.Lock()
		if s.generation == next.generation {
			s.lastErr = s.scrub(err.Error())
			if transient.Interval > 0 {
				s.pollInterval = transient.Interval
			}
		}
		s.mu.Unlock()
		resume = []oauth.WaitForTokenOption{oauth.WithStartInterval(transient.Interval)}
	}
}

// settle moves the state out of StatePending with the result of the poll. It
// keeps the refresh token of an approval and discards the access token. If
// Revoke already ran while an approval arrived, it saves the refresh token for
// the next Revoke call.
func (s *Source) settle(ctx context.Context, next flow, response *oauth.TokenResponse, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.state == StateRevoked {
		if err == nil && response != nil && response.RefreshToken != "" {
			s.unrevokedToken = response.RefreshToken
		}
		return
	}
	// A poll that Revoke or the shutdown stopped decides nothing.
	if s.generation != next.generation || ctx.Err() != nil {
		return
	}
	if err != nil {
		s.settleFailure(err)
		return
	}
	if response.RefreshToken == "" {
		s.leave(StateDenied, errNoRefreshToken.Error())
		return
	}
	s.auth = nil
	s.pollInterval = 0
	s.refreshToken = response.RefreshToken
	s.enter(StateAuthorized, "")
}

func (s *Source) settleFailure(err error) {
	if zoneErr, ok := errors.AsType[*oauth.OAuthError](err); ok {
		switch zoneErr.ErrorCode {
		case codeExpiredToken:
			s.leave(StateUnauthorized, s.scrub(err.Error()))
			return
		case codeAccessDenied:
			s.leave(StateDenied, errRefused.Error())
			return
		}
	}
	s.leave(StateDenied, s.scrub(err.Error()))
}

// leave ends the current device authorization or grant and enters state. It
// drops the device code and the refresh token. The caller holds s.mu.
func (s *Source) leave(state State, lastErr string) {
	s.auth = nil
	s.pollInterval = 0
	s.refreshToken = ""
	s.enter(state, lastErr)
}

// enter moves to state. It stops the poll of the earlier device
// authorization and drops every cached access token. The caller holds s.mu.
func (s *Source) enter(state State, lastErr string) {
	s.state = state
	s.generation++
	if s.stopPoll != nil {
		s.stopPoll()
		s.stopPoll = nil
	}
	clear(s.cache)
	s.lastErr = lastErr
	if s.onChange != nil {
		s.onChange(state)
	}
}

// scrub removes the device code from text the zone controls. The source does
// not hold a refresh token while a poll runs. The caller holds s.mu.
func (s *Source) scrub(text string) string {
	if s.auth != nil {
		text = strings.ReplaceAll(text, s.auth.DeviceCode, redacted)
	}
	return text
}

func pollIntervalOf(seconds int) time.Duration {
	if seconds <= 0 {
		return defaultPollInterval
	}
	return time.Duration(seconds) * time.Second
}

// start requests one device authorization when the state is one of from, and
// hands it to Run. Concurrent callers share the in-flight request and its
// outcome, and waiters stop when ctx ends. It returns ErrConflict in any other
// state.
func (s *Source) start(ctx context.Context, lastErr string, from ...State) error {
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("start device authorization: %w", err)
	}
	call, generation, err := s.beginStart(from)
	if err != nil {
		return err
	}
	if generation == 0 {
		if s.onStartWait != nil {
			s.onStartWait()
		}
		return waitStart(ctx, call)
	}

	// The request omits resource. The owner consents to the resources the zone
	// holds for this client.
	reqCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), s.client.Timeout)
	defer cancel()
	auth, reqErr := s.device.RequestDeviceAuthorization(reqCtx, oauth.DeviceAuthorizationRequest{Scopes: scopes()})
	return s.finishStart(call, generation, lastErr, auth, reqErr)
}

func (s *Source) beginStart(from []State) (*startCall, uint64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.starting != nil {
		return s.starting, 0, nil
	}
	allowed := false
	for _, candidate := range from {
		allowed = allowed || candidate == s.state
	}
	if !allowed {
		return nil, 0, fmt.Errorf("%w: it is %s", ErrConflict, s.state)
	}
	call := &startCall{done: make(chan struct{})}
	s.starting = call
	return call, s.generation + 1, nil
}

func waitStart(ctx context.Context, call *startCall) error {
	select {
	case <-call.done:
		return call.err
	case <-ctx.Done():
		return fmt.Errorf("wait for device authorization: %w", ctx.Err())
	}
}

func (s *Source) finishStart(
	call *startCall, token uint64, lastErr string, auth *oauth.DeviceAuthorization, reqErr error,
) error {
	s.mu.Lock()
	defer func() {
		s.starting = nil
		close(call.done)
		s.mu.Unlock()
	}()
	// Revoke ran while the request was in flight.
	if s.generation != token-1 {
		call.err = fmt.Errorf("%w: it is %s", ErrConflict, s.state)
		return call.err
	}
	if reqErr != nil {
		s.lastErr = reqErr.Error()
		call.err = fmt.Errorf("request a device authorization: %w", reqErr)
		return call.err
	}
	if lastErr == "" && s.state == StateUnauthorized {
		lastErr = s.lastErr
	}
	s.auth = auth
	s.pollInterval = pollIntervalOf(auth.Interval)
	s.enter(StatePending, lastErr)
	s.flows <- flow{auth: *auth, generation: s.generation}
	return nil
}

// withoutGrant is the error a request gets when the source does not hold a
// grant. In StateUnauthorized it starts a device authorization first.
func (s *Source) withoutGrant(ctx context.Context, state State) error {
	switch state {
	case StateUnauthorized:
		return s.ask(ctx)
	case StateDenied, StateRevoked:
		return credential.ErrDelegationMissing
	case StatePending, StateAuthorized:
		return credential.ErrDelegationPending
	}
	return credential.ErrDelegationPending
}

// cached returns the state, and in StateAuthorized the cached token for
// resource when it expires later than the skew from now.
func (s *Source) cached(resource string) (*credential.Issued, State) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.state != StateAuthorized {
		return nil, s.state
	}
	entry, ok := s.cache[resource]
	if !ok || entry.expires.Sub(s.clock.Now()) <= expirySkew {
		return nil, s.state
	}
	return &entry.issued, s.state
}

// ask starts a device authorization for a request and returns the error the
// request gets. A request starts one in StateUnauthorized only.
func (s *Source) ask(ctx context.Context) error {
	return s.askWithReason(ctx, "")
}

func (s *Source) askWithReason(ctx context.Context, lastErr string) error {
	err := s.start(ctx, lastErr, StateUnauthorized)
	if err == nil {
		return credential.ErrDelegationPending
	}
	if !errors.Is(err, ErrConflict) {
		return fmt.Errorf("%w: %w", credential.ErrExchangeFailed, err)
	}
	// Another caller changed the state first. Answer for the state it left.
	if state := s.Status().State; state != StateUnauthorized {
		return s.withoutGrant(ctx, state)
	}
	return credential.ErrDelegationPending
}

// refresh redeems the refresh token for resource. One refresh runs at a time,
// and the zone call runs with context.WithoutCancel so a cancelled caller does
// not drop a rotated refresh token.
func (s *Source) refresh(ctx context.Context, resource string) (credential.Issued, error) {
	if err := acquire(ctx, s.refreshing); err != nil {
		return credential.Issued{}, fmt.Errorf("%w: %w", credential.ErrExchangeFailed, err)
	}
	defer func() { <-s.refreshing }()

	// A refresh or Revoke that ran first can have filled the cache or ended the
	// grant.
	issued, state := s.cached(resource)
	if issued != nil {
		return *issued, nil
	}
	if state != StateAuthorized {
		return credential.Issued{}, s.withoutGrant(ctx, state)
	}
	s.mu.Lock()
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
		return credential.Issued{}, s.refused(ctx, err, refreshToken, generation)
	}
	return s.storeRefresh(ctx, resource, generation, response)
}

func (s *Source) storeRefresh(
	ctx context.Context, resource string, generation uint64, response *oauth.TokenResponse,
) (credential.Issued, error) {
	s.mu.Lock()
	if s.generation != generation {
		state := s.state
		if state == StateRevoked && response.RefreshToken != "" {
			s.unrevokedToken = response.RefreshToken
		}
		s.mu.Unlock()
		return credential.Issued{}, s.withoutGrant(ctx, state)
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
func (s *Source) refused(ctx context.Context, err error, refreshToken string, generation uint64) error {
	text := strings.ReplaceAll(err.Error(), refreshToken, redacted)
	var zoneErr *oauth.OAuthError
	if !errors.As(err, &zoneErr) {
		return fmt.Errorf("%w: %s", credential.ErrExchangeFailed, text)
	}
	switch zoneErr.ErrorCode {
	case codeInvalidGrant:
		s.mu.Lock()
		if s.generation != generation {
			state := s.state
			s.mu.Unlock()
			return s.withoutGrant(ctx, state)
		}
		s.leave(StateUnauthorized, text)
		s.mu.Unlock()
		return s.askWithReason(ctx, text)
	case codeAccessDenied, codeUnauthorizedClient, codeInvalidTarget, codeInsufficientAuthorization:
		message := strings.ReplaceAll(zoneErr.Message, refreshToken, redacted)
		return fmt.Errorf("%w: %s", credential.ErrExchangeDenied, message)
	default:
		return fmt.Errorf("%w: %s", credential.ErrExchangeFailed, text)
	}
}
