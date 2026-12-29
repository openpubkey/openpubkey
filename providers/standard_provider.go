// Copyright 2024 OpenPubkey
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
//
// SPDX-License-Identifier: Apache-2.0

package providers

import (
	"context"
	"crypto"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/google/uuid"
	"github.com/openpubkey/openpubkey/discover"
	simpleoidc "github.com/openpubkey/openpubkey/oidc"
	"github.com/openpubkey/openpubkey/pktoken/clientinstance"
	"github.com/openpubkey/openpubkey/providers/qrcode"
	"github.com/openpubkey/openpubkey/util"
	"github.com/zitadel/oidc/v3/pkg/client/rp"
	oidchttp "github.com/zitadel/oidc/v3/pkg/http"
	"github.com/zitadel/oidc/v3/pkg/oidc"
)

const defaultCallbackHTML = "You may now close this window"

func callbackHTMLOrDefault(value string) string {
	if value == "" {
		return defaultCallbackHTML
	}
	return value
}

// StandardOpOptions is an options struct that configures how providers.StandardOp
// operates. See providers.GetDefaultStandardOpOptions for the recommended default
// values to use when using the standardOp for a custom OpenIdProvider.
type StandardOpOptions struct {
	// ClientID is the client ID of the OIDC application. It should be the
	// expected "aud" claim in received ID tokens from the OP.
	ClientID string
	// ClientSecret is the client secret of the OIDC application. Some OPs do
	// not require that this value is set.
	ClientSecret string
	// Issuer is the OP's issuer URI for performing OIDC authorization and
	// discovery.
	Issuer string
	// Scopes is the list of scopes to send to the OP in the initial
	// authorization request.
	Scopes []string
	// ExtraURLParamOpts is a map of additional URL parameters to include in the auth request to the OP.
	ExtraURLParamOpts map[string]string
	// PromptType is the type of prompt to use when requesting authorization from the user. Typically
	// this is set to "consent".
	PromptType string
	// AccessType is the type of access to request from the OP. Typically this is set to "offline".
	AccessType string
	// RedirectURIs is the list of authorized redirect URIs that can be
	// redirected to by the OP after the user completes the authorization code
	// flow exchange. Ensure that your OIDC application is configured to accept
	// these URIs otherwise an error may occur. Each URI must include an
	// explicit port (e.g. "http://localhost:3000/login-callback"): the host is
	// passed directly to net.Listen, and a port-less host makes that call fail
	// with "missing port in address" instead of picking an ephemeral port.
	RedirectURIs []string
	// RemoteRedirectURI is an optional redirect URI to use. If set, this overrides the
	// RedirectURIs value sent to the OP during authorization. We still open a
	// localhost URI expecting the remote server to proxy the request to a localhost port.
	RemoteRedirectURI string
	// GQSign denotes if the received ID token should be upgraded to a GQ token
	// using GQ signatures.
	GQSign bool
	// DeviceFlow denotes if the client should use the device flow instead of the standard
	DeviceFlow bool
	// OpenBrowser denotes if the client's default browser should be opened
	// automatically when performing the OIDC authorization flow. This value
	// should typically be set to true, unless performing some headless
	// automation (e.g. integration tests) where you don't want the browser to
	// open.
	OpenBrowser bool
	// HttpClient is the http.Client to use when making queries to the OP (OIDC
	// code exchange, refresh, verification of ID token, fetch of JWKS endpoint,
	// etc.). If nil, then http.DefaultClient is used, with a timeout.
	HttpClient *http.Client
	// IssuedAtOffset configures the offset to add when validating the "iss" and
	// "exp" claims of received ID tokens from the OP.
	IssuedAtOffset time.Duration
	// CallbackHTML is the HTML content to display to the user after successful
	// authentication. If empty, defaults to "You may now close this window".
	CallbackHTML string
	// CacheConfig specifies the discovery cache (if any) used by this provider
	CacheConfig discover.DiscoveryCacheConfig
}

func GetDefaultStandardOpOptions(issuer string, clientID string) *StandardOpOptions {
	return &StandardOpOptions{
		Issuer:            issuer,
		ClientID:          clientID,
		Scopes:            []string{"openid profile email"},
		ExtraURLParamOpts: map[string]string{},
		PromptType:        "consent",
		AccessType:        "offline",
		RedirectURIs: []string{
			"http://localhost:3000/login-callback",
			"http://localhost:10001/login-callback",
			"http://localhost:11110/login-callback",
		},
		RemoteRedirectURI: "",
		GQSign:            false,
		DeviceFlow:        false,
		OpenBrowser:       true,
		HttpClient:        nil,
		IssuedAtOffset:    1 * time.Minute,
		CallbackHTML:      defaultCallbackHTML,
	}
}

// NewStandardOpWithOptions creates a standard OP with configuration specified
// using an options struct. This is useful if you want to use your own OIDC
// Client or override the configuration.
func NewStandardOpWithOptions(opts *StandardOpOptions) BrowserOpenIdProvider {
	return newStandardOpWithOptions(opts)
}

func newStandardOpWithOptions(opts *StandardOpOptions) *StandardOp {
	return &StandardOp{
		clientID:                  opts.ClientID,
		ClientSecret:              opts.ClientSecret,
		Scopes:                    opts.Scopes,
		ExtraURLParamOpts:         opts.ExtraURLParamOpts,
		PromptType:                opts.PromptType,
		AccessType:                opts.AccessType,
		RedirectURIs:              opts.RedirectURIs,
		RemoteRedirectURI:         opts.RemoteRedirectURI,
		GQSign:                    opts.GQSign,
		DeviceFlow:                opts.DeviceFlow,
		OpenBrowser:               opts.OpenBrowser,
		HttpClient:                opts.HttpClient,
		IssuedAtOffset:            opts.IssuedAtOffset,
		CallbackHTML:              callbackHTMLOrDefault(opts.CallbackHTML),
		issuer:                    opts.Issuer,
		requestTokensOverrideFunc: nil,
		publicKeyFinder: discover.PublicKeyFinder{
			JwksFunc: func(ctx context.Context, issuer string) ([]byte, error) {
				return discover.GetJwksByIssuer(ctx, issuer, opts.HttpClient)
			},
			CacheConfig: opts.CacheConfig,
		},
	}
}

type StandardOp struct {
	util.OutOrErrWriter
	clientID          string
	ClientSecret      string
	Scopes            []string
	PromptType        string
	AccessType        string
	RedirectURIs      []string
	RemoteRedirectURI string
	GQSign            bool
	DeviceFlow        bool
	OpenBrowser       bool
	HttpClient        *http.Client
	IssuedAtOffset    time.Duration
	CallbackHTML      string
	ExtraURLParamOpts map[string]string // Use this to set additional URL params on auth request to the OP (works with auth code and device flow)
	issuer            string
	server            *http.Server
	loginURIHook      LoginURIHook
	// browserOpener replaces util.OpenUrl in tests that exercise browser-open
	// success and failure paths.
	browserOpener             func(string) error
	publicKeyFinder           discover.PublicKeyFinder
	requestTokensOverrideFunc func(string) (*simpleoidc.Tokens, error)
	httpSessionHook           http.HandlerFunc
	reuseBrowserWindowHook    chan string
	keyBindingSigner          crypto.Signer
	keyBindingSignerAlg       string
}

// keyBindingOptions returns the RP options for OpenID Connect Key Binding
// if key binding is configured.
func (s *StandardOp) keyBindingOptions() []rp.Option {
	if s.keyBindingSigner == nil {
		return nil
	}
	return []rp.Option{
		rp.WithKeyBinding(s.keyBindingSigner, jose.SignatureAlgorithm(s.keyBindingSignerAlg)),
	}
}

func NewStandardKeyBindingOpWithOptions(opts *StandardOpOptions) BrowserOpenIdProvider {
	return &KeyBindingOp{
		StandardOp: *newStandardOpWithOptions(opts),
	}
}

// StandardOpRefreshable is a deprecated alias for StandardOp.
//
// Deprecated: refresh support is no longer a separate type. Whether an OP can
// refresh is a property of the OP's configuration, discoverable only from its
// metadata, not something that can be known from its Go type. StandardOp
// therefore implements RefreshableOpenIdProvider directly and this alias is
// kept only for source compatibility.
type StandardOpRefreshable = StandardOp

var _ OpenIdProvider = (*StandardOp)(nil)
var _ BrowserOpenIdProvider = (*StandardOp)(nil)
var _ RefreshableOpenIdProvider = (*StandardOp)(nil)

// NewStandardOp creates a standard OP (OpenID Provider) using the
// default configuration options and returns a BrowserOpenIdProvider.
func NewStandardOp(issuer string, clientID string) BrowserOpenIdProvider {
	options := GetDefaultStandardOpOptions(issuer, clientID)
	return NewStandardOpWithOptions(options)
}

// requestTokens is the internal function to perform the OIDC authentication
func (s *StandardOp) requestTokens(ctx context.Context, cicHash string) (*simpleoidc.Tokens, error) {
	if s.requestTokensOverrideFunc != nil {
		return s.requestTokensOverrideFunc(cicHash)
	}

	if s.DeviceFlow {
		return s.deviceFlowRequestTokens(ctx, cicHash)
	}

	return s.defaultRequestTokens(ctx, cicHash)
}

func (s *StandardOp) defaultRequestTokens(ctx context.Context, cicHash string) (*simpleoidc.Tokens, error) {
	redirectURI, ln, err := FindAvailablePort(s.RedirectURIs)
	if err != nil {
		return nil, err
	}
	chTokens := make(chan *oidc.Tokens[*oidc.IDTokenClaims], 1)
	chErr := make(chan error, 1)

	mux := http.NewServeMux()
	s.server = &http.Server{Handler: mux}

	cookieHandler, err := configCookieHandler()
	if err != nil {
		_ = ln.Close()
		return nil, err
	}
	options := []rp.Option{
		rp.WithCookieHandler(cookieHandler),
		rp.WithSigningAlgsFromDiscovery(),
		rp.WithVerifierOpts(
			rp.WithIssuedAtOffset(s.IssuedAtOffset), rp.WithNonce(
				func(ctx context.Context) string { return cicHash })),
		// These are needed to ensure we notice errors in the RP and then shutdown the go routines and don't hang forever
		rp.WithErrorHandler(func(w http.ResponseWriter, r *http.Request, errorType string, errorDesc string, state string) {
			http.Error(w, errorType+": "+errorDesc, http.StatusInternalServerError)
			select {
			case chErr <- fmt.Errorf("%s: %s", errorType, errorDesc):
			default:
			}
		}),
		rp.WithUnauthorizedHandler(func(w http.ResponseWriter, r *http.Request, desc string, state string) {
			http.Error(w, desc, http.StatusUnauthorized)
			select {
			case chErr <- fmt.Errorf("StatusUnauthorized: %s", desc):
			default:
			}
		}),
	}
	options = append(options, rp.WithPKCE(cookieHandler))
	if s.HttpClient != nil {
		options = append(options, rp.WithHTTPClient(s.HttpClient))
	}
	options = append(options, s.keyBindingOptions()...)

	redirectURIParam := redirectURI.String()
	if s.RemoteRedirectURI != "" {
		redirectURIParam = s.RemoteRedirectURI
	}

	// The reason we don't set the relyingParty on the struct and reuse it,
	// is because refresh requests require a slightly different set of
	// options. For instance we want the option to check the nonce (WithNonce)
	// here, but in RefreshTokens we don't want that option set because
	// a refreshed ID token doesn't have a nonce.
	relyingParty, err := rp.NewRelyingPartyOIDC(ctx,
		s.issuer, s.clientID, s.ClientSecret, redirectURIParam,
		s.Scopes, options...)
	if err != nil {
		_ = ln.Close()
		return nil, fmt.Errorf("error creating provider: %w", err)
	}

	state := func() string {
		return uuid.New().String()
	}

	server := s.server
	shutdownServer := func() {
		if err := server.Shutdown(ctx); err != nil {
			_, _ = fmt.Fprintf(s.ErrWriter(), "Failed to shutdown HTTP server: %v\n", err)
		}
	}

	URLParamOpts := []rp.URLParamOpt{
		rp.WithURLParam("nonce", cicHash),
		// Select account requires that the user click the account they want to use.
		// Results in better UX than just automatically dropping them into their
		// only signed in account.
		// See prompt parameter in OIDC spec https://openid.net/specs/openid-connect-core-1_0.html#AuthRequest
		rp.WithPromptURLParam(s.PromptType),
		rp.WithURLParam("access_type", s.AccessType),
	}
	for k, v := range s.ExtraURLParamOpts {
		URLParamOpts = append(URLParamOpts, rp.WithURLParam(k, v))
	}

	mux.Handle("/login",
		rp.AuthURLHandler(state, relyingParty,
			URLParamOpts...,
		),
	)

	marshalToken := func(w http.ResponseWriter, r *http.Request, retTokens *oidc.Tokens[*oidc.IDTokenClaims], state string, rp rp.RelyingParty) {
		select {
		case chTokens <- retTokens:
		default:
		}

		// If defined the OIDC client hands over control of the HTTP server session to the OpenPubkey client.
		// Useful for redirecting the user's browser window that just finished OIDC Auth flow to the
		// MFA Cosigner Auth URI.
		if s.httpSessionHook != nil {
			s.httpSessionHook(w, r)
			// Shutdown waits for this handler to return, so calling it here directly would
			// deadlock. If no http session hook is set, we do server shutdown in RequestTokens.
			go shutdownServer()
		} else {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = w.Write([]byte(s.CallbackHTML))
		}
	}

	callbackPath := redirectURI.Path
	mux.Handle(callbackPath, rp.CodeExchangeHandler(marshalToken, relyingParty))

	go func() {
		err := s.server.Serve(ln)
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			select {
			case chErr <- fmt.Errorf("OIDC callback server failed: %w", err):
			case <-ctx.Done():
			}
		}
	}()

	// Open /login on the redirect URI's actual host, not a hardcoded
	// "localhost", so the initial navigation targets the same address family
	// that FindAvailablePort bound the listener on above.
	loginURI := fmt.Sprintf("http://%s/login", redirectURI.Host)

	if s.loginURIHook != nil {
		if err := s.loginURIHook(loginURI); err != nil {
			shutdownServer()
			return nil, fmt.Errorf("login URI hook failed: %w", err)
		}
	}

	s.presentLoginURI(loginURI)

	// If httpSessionHook is not defined shutdown the server when done,
	// otherwise keep it open for the httpSessionHook
	// If httpSessionHook is set we handle both possible cases to ensure
	// the server is shutdown:
	// 1. We shut it down if an error occurs in the marshalToken handler
	// 2. We shut it down if the marshalToken handler completes
	if s.httpSessionHook == nil {
		defer shutdownServer()
	}
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case err := <-chErr:
		if s.httpSessionHook != nil {
			defer shutdownServer()
		}
		return nil, err
	case retTokens := <-chTokens:
		// retTokens is a zitadel/oidc struct. We turn it into our simpler token struct
		return &simpleoidc.Tokens{
			IDToken:      nilIfEmpty(retTokens.IDToken),
			RefreshToken: nilIfEmpty(retTokens.RefreshToken),
			AccessToken:  nilIfEmpty(retTokens.AccessToken)}, nil
	}
}

func (s *StandardOp) RequestTokens(ctx context.Context, cic *clientinstance.Claims) (*simpleoidc.Tokens, error) {
	// Define our commitment as the hash of the client instance claims
	cicHash, err := cic.Hash()
	if err != nil {
		return nil, fmt.Errorf("error calculating client instance claim commitment: %w", err)
	}
	tokens, err := s.requestTokens(ctx, string(cicHash))
	if err != nil {
		return nil, err
	}
	if s.GQSign {
		idToken := tokens.IDToken
		if gqToken, err := CreateGQToken(ctx, idToken, s); err != nil {
			return nil, err
		} else {
			tokens.IDToken = gqToken
			return tokens, nil
		}
	}
	return tokens, nil
}

func (s *StandardOp) deviceFlowRequestTokens(ctx context.Context, cicHash string) (*simpleoidc.Tokens, error) {
	cookieHandler, err := configCookieHandler()
	if err != nil {
		return nil, err
	}
	options := []rp.Option{
		rp.WithCookieHandler(cookieHandler),
		rp.WithSigningAlgsFromDiscovery(),
		rp.WithVerifierOpts(
			rp.WithIssuedAtOffset(s.IssuedAtOffset),
			rp.WithNonce(func(ctx context.Context) string { return cicHash }),
		),
	}

	options = append(options, rp.WithPKCE(cookieHandler))
	if s.HttpClient != nil {
		options = append(options, rp.WithHTTPClient(s.HttpClient))
	}
	options = append(options, s.keyBindingOptions()...)
	relyingParty, err := rp.NewRelyingPartyOIDC(
		ctx,
		s.issuer,
		s.clientID,
		s.ClientSecret,
		"",
		s.Scopes,
		options...,
	)
	if err != nil {
		return nil, fmt.Errorf("error creating provider: %w", err)
	}

	dar, err := rp.DeviceAuthorization(ctx, s.Scopes, relyingParty,
		oidchttp.FormAuthorization(func(values url.Values) {
			values.Set("nonce", cicHash)
			for k, v := range s.ExtraURLParamOpts {
				values.Set(k, v)
			}
		}))
	if err != nil {
		return nil, err
	}

	qrCodeURL := dar.VerificationURI
	if dar.VerificationURIComplete != "" {
		qrCodeURL = dar.VerificationURIComplete
	}

	code, err := qrcode.Create(qrCodeURL)
	if err != nil {
		_, _ = fmt.Fprintf(s.ErrWriter(), "Could not create QR code, falling back to textual representation: %v\n", err)
	} else {
		_, _ = fmt.Fprintf(s.OutWriter(), "\n %s\n", strings.ReplaceAll(code, "\n", "\n "))
	}
	textual := strings.Builder{}
	if code != "" {
		textual.WriteString("Scan the QR code or visit: ")
	} else {
		textual.WriteString("Using a browser visit: ")
	}
	textual.WriteString(dar.VerificationURI)
	textual.WriteString(" and enter the code: ")
	textual.WriteString(dar.UserCode)

	textual.WriteString("\n\nComplete URL: ")
	textual.WriteString(qrCodeURL)
	textual.WriteString("\n\nHint: in most terminals ctrl-click/click on the URLs opens them in a browser.")
	textual.WriteString("\n")

	_, _ = fmt.Fprintln(s.OutWriter(), textual.String())

	interval := 3 * time.Second
	if dar.Interval > 0 {
		interval = time.Duration(dar.Interval) * time.Second
	}

	atr, err := rp.DeviceAccessToken(ctx, dar.DeviceCode, interval, relyingParty)
	if err != nil {
		return nil, err
	}

	return &simpleoidc.Tokens{
		IDToken:      nilIfEmpty(atr.IDToken),
		RefreshToken: nilIfEmpty(atr.RefreshToken),
		AccessToken:  nilIfEmpty(atr.AccessToken)}, nil
}

func (s *StandardOp) RefreshTokens(ctx context.Context, refreshToken []byte) (*simpleoidc.Tokens, error) {
	cookieHandler, err := configCookieHandler()
	if err != nil {
		return nil, err
	}
	options := []rp.Option{
		rp.WithCookieHandler(cookieHandler),
		rp.WithVerifierOpts(
			rp.WithIssuedAtOffset(s.IssuedAtOffset),
			rp.WithNonce(nil), // disable nonce check
		),
	}
	if s.HttpClient != nil {
		options = append(options, rp.WithHTTPClient(s.HttpClient))
	}
	options = append(options, s.keyBindingOptions()...)

	// The redirect URI is not sent in the refresh request so we set it to an empty string.
	// According to the OIDC spec the only values send on a refresh request are:
	// client_id, client_secret, grant_type, refresh_token, and scope.
	// https://openid.net/specs/openid-connect-core-1_0.html#RefreshingAccessToken
	redirectURI := ""
	relyingParty, err := rp.NewRelyingPartyOIDC(ctx, s.issuer, s.clientID,
		s.ClientSecret, redirectURI, s.Scopes, options...)
	if err != nil {
		return nil, fmt.Errorf("failed to create RP to verify token: %w", err)
	}
	retTokens, err := rp.RefreshTokens[*oidc.IDTokenClaims](ctx, relyingParty, string(refreshToken), "", "")
	if err != nil {
		return nil, err
	}

	if retTokens.RefreshToken == "" {
		// Google does not rotate refresh tokens, the one you get at the
		// beginning is the only one you'll ever get. This may not be true
		// of OPs.
		retTokens.RefreshToken = string(refreshToken)
	}

	return &simpleoidc.Tokens{
		IDToken:      nilIfEmpty(retTokens.IDToken),
		RefreshToken: nilIfEmpty(retTokens.RefreshToken),
		AccessToken:  nilIfEmpty(retTokens.AccessToken)}, nil
}

func (s *StandardOp) PublicKeyByToken(ctx context.Context, token []byte) (*discover.PublicKeyRecord, error) {
	return s.publicKeyFinder.ByToken(ctx, s.issuer, token, true)
}

func (s *StandardOp) PublicKeyByKeyId(ctx context.Context, keyID string) (*discover.PublicKeyRecord, error) {
	return s.publicKeyFinder.ByKeyID(ctx, s.issuer, keyID, true)
}

func (s *StandardOp) Issuer() string {
	return s.issuer
}

func (s *StandardOp) ClientID() string {
	return s.clientID
}

func (s *StandardOp) VerifyIDToken(ctx context.Context, idt []byte, cic *clientinstance.Claims) error {
	vp := NewProviderVerifier(
		s.issuer,
		ProviderVerifierOpts{
			CommitType:        CommitTypesEnum.NONCE_CLAIM,
			ClientID:          s.clientID,
			DiscoverPublicKey: &s.publicKeyFinder,
		})
	return vp.VerifyIDToken(ctx, idt, cic)
}

func (s *StandardOp) VerifyRefreshedIDToken(ctx context.Context, origIdt []byte, reIdt []byte) error {
	if err := simpleoidc.SameIdentity(origIdt, reIdt); err != nil {
		return fmt.Errorf("refreshed ID Token is for different subject than original ID Token: %w", err)
	}
	if err := simpleoidc.RequireOlder(origIdt, reIdt); err != nil {
		return fmt.Errorf("refreshed ID Token should not be issued before original ID Token: %w", err)
	}

	return s.verifySignatureAndClaims(ctx, reIdt)
}

// verifySignatureAndClaims verifies the OP's signature on a refreshed ID Token
// and its standard claims (issuer, audience, expiry). It finds the OP's public
// keys the same way VerifyIDToken does, so it uses the JWKS cache if there is one.
func (s *StandardOp) verifySignatureAndClaims(ctx context.Context, reIdt []byte) error {
	keySet := &idTokenKeySet{
		idToken: reIdt,
		verifier: NewProviderVerifier(s.issuer, ProviderVerifierOpts{
			DiscoverPublicKey: &s.publicKeyFinder,
		}),
	}
	_, err := rp.VerifyIDToken[*oidc.IDTokenClaims](ctx, string(reIdt), rp.NewIDTokenVerifier(s.issuer, s.clientID, keySet))
	return err
}

// idTokenKeySet lets zitadel's ID Token verifier check the signature on idToken
// with our provider verifier.
type idTokenKeySet struct {
	idToken  []byte
	verifier *DefaultProviderVerifier
}

// VerifySignature verifies idToken rather than parsed, because go-jose can't
// return the exact bytes that were signed. The caller compares the payload
// returned here with the claims it checks.
func (k *idTokenKeySet) VerifySignature(ctx context.Context, parsed *jose.JSONWebSignature) ([]byte, error) {
	_, alg := oidc.GetKeyIDAndAlg(parsed)
	if err := k.verifier.verifySignature(ctx, k.idToken, alg); err != nil {
		return nil, err
	}
	_, payloadB64, _, err := simpleoidc.SplitCompact(k.idToken)
	if err != nil {
		return nil, err
	}
	return util.Base64DecodeForJWT(payloadB64)
}

// Used to ensure that when casting a string to a []byte, if the string is empty we return a nil []byte instead of a []byte with length 0.
func nilIfEmpty(s string) []byte {
	if s == "" {
		return nil
	}
	return []byte(s)
}

// BrowserOpenOverrideFunc is retained for source compatibility.
// Deprecated: use LoginURIHook.
type BrowserOpenOverrideFunc = LoginURIHook

// SetLoginURIHook sets the application callback that handles or
// observes the browser entry URI. See LoginURIHook for invocation
// and error semantics.
func (s *StandardOp) SetLoginURIHook(hook LoginURIHook) {
	s.loginURIHook = hook
}

// presentLoginURI navigates the user to the local /login entry point. When
// reuseBrowserWindowHook is set, the existing browser tab is redirected
// instead of opening a new window. Otherwise automatic opening is attempted
// when enabled, and the URI is printed only if the user must navigate manually.
func (s *StandardOp) presentLoginURI(uri string) {
	if s.reuseBrowserWindowHook != nil {
		s.reuseBrowserWindowHook <- uri
		return
	}

	needsManual := !s.OpenBrowser
	if s.OpenBrowser {
		_, _ = fmt.Fprintf(s.OutWriter(), "Opening browser to %s\n", uri)
		browserOpener := s.browserOpener
		if browserOpener == nil {
			browserOpener = util.OpenUrl
		}
		if err := browserOpener(uri); err != nil {
			_, _ = fmt.Fprintf(s.ErrWriter(), "Failed to open URL: %v\n", err)
			needsManual = true
		}
	}
	if needsManual {
		_, _ = fmt.Fprintf(s.OutWriter(), "Open your browser to: %s\n", uri)
	}
}

// SetOpenBrowserOverride sets a function that is called to open the browser to a specified URL.
// This is used by tests and mocks to override the default behavior of opening the browser.
// Callback errors written to the error writer, but are not returned to preserve the historical
// behavior of this deprecated API.
//
// Deprecated: use SetLoginURIHook.
func (s *StandardOp) SetOpenBrowserOverride(fn BrowserOpenOverrideFunc) {
	s.SetLoginURIHook(func(uri string) error {
		if err := fn(uri); err != nil {
			_, _ = fmt.Fprintf(s.ErrWriter(), "Browser open override failed: %v\n", err)
		}
		return nil
	})
}

// HookHTTPSession provides a means to hook the HTTP Server session resulting
// from the OpenID Provider sending an authcode to the OIDC client by
// redirecting the user's browser with the authcode supplied in the URI.
// If this hook is set, it will be called after the receiving the authcode
// but before send an HTTP response to the user. The code which sets this hook
// can choose what HTTP response to server to the user.
//
// We use this so that we can redirect the user web browser window to
// the MFA Cosigner URI after the user finishes the OIDC Auth flow. This
// method is only available to browser based providers.
func (s *StandardOp) HookHTTPSession(h http.HandlerFunc) {
	s.httpSessionHook = h
}

// ReuseBrowserWindow is needed so that do not open more than one browser window.
// If we are using a web based OpenID Provider chooser, we have already opened one
// window on the user's browser. We should reuse that window here rather than
// opening a second browser window.
func (s *StandardOp) ReuseBrowserWindowHook(h chan string) {
	s.reuseBrowserWindowHook = h
}

// GetBrowserWindowHook ris used by testing to trigger the redirect without
// calling out the OP. This is hidden by not including in the interface.
func (s *StandardOp) TriggerBrowserWindowHook(uri string) {
	s.reuseBrowserWindowHook <- uri
}
