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
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/url"
	"os"
	"testing"
	"time"

	"github.com/lestrrat-go/jwx/v3/jws"
	"github.com/openpubkey/openpubkey/discover"
	"github.com/openpubkey/openpubkey/oidc"
	"github.com/openpubkey/openpubkey/providers/mocks"
	"github.com/openpubkey/openpubkey/util"
	"github.com/stretchr/testify/require"
)

func TestStandardProviders(t *testing.T) {
	t.Parallel()
	testCases := []struct {
		name         string
		gqSign       bool
		providerName string
	}{
		{name: "happy case Google",
			providerName: "google",
			gqSign:       false,
		},
		{name: "happy case Google (GQ sign)",
			providerName: "google",
			gqSign:       true,
		},
		{name: "happy case Azure",
			providerName: "azure",
			gqSign:       false,
		},
		{name: "happy case Azure (GQ sign)",
			providerName: "azure",
			gqSign:       true,
		},
		{name: "happy case Gitlab",
			providerName: "gitlab",
			gqSign:       false,
		},
		{name: "happy case Gitlab (GQ sign)",
			providerName: "gitlab",
			gqSign:       true,
		},
		{name: "happy case Hello",
			providerName: "hello",
			gqSign:       false,
		},
		{name: "happy case Hello (GQ sign)",
			providerName: "hello",
			gqSign:       true,
		},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			var op OpenIdProvider
			var err error

			switch tc.providerName {
			case "google":
				opts := GetDefaultGoogleOpOptions()
				opts.GQSign = tc.gqSign
				op, err = CreateMockGoogleOpWithOpts(opts,
					mocks.UserBrowserInteractionMock{
						SubjectId: "alice@gmail.com",
					})
				require.NoError(t, err, tc.name)
			case "azure":
				opts := GetDefaultAzureOpOptions()
				opts.GQSign = tc.gqSign
				op, err = CreateMockAzureOpWithOpts(opts,
					mocks.UserBrowserInteractionMock{
						SubjectId: "alice@hotmail.com",
					})
				require.NoError(t, err, tc.name)
			case "hello":
				opts := GetDefaultHelloOpOptions()
				opts.GQSign = tc.gqSign
				op, err = CreateMockHelloOpWithOpts(opts,
					mocks.UserBrowserInteractionMock{
						SubjectId: "alice@gmail.com",
					})
				require.NoError(t, err, tc.name)
			case "gitlab":
				opts := GetDefaultGitlabOpOptions()
				opts.GQSign = tc.gqSign
				op, err = CreateMockGitlabOpWithOpts(opts,
					mocks.UserBrowserInteractionMock{
						SubjectId: "alice@gmail.com",
					})
				require.NoError(t, err, tc.name)
			default:
				t.Fatalf("unsupported provider name: %s", tc.providerName)
			}

			cic := GenCIC(t)

			tokens, err := op.RequestTokens(context.Background(), cic)
			require.NoError(t, err, tc.name)
			idToken := tokens.IDToken

			cicHash, err := cic.Hash()
			require.NoError(t, err, tc.name)
			require.NotNil(t, cicHash, tc.name)

			headerB64, payloadB64, _, err := oidc.SplitCompact(idToken)
			require.NoError(t, err, tc.name)
			headerJson, err := util.Base64DecodeForJWT(headerB64)
			require.NoError(t, err, tc.name)

			if tc.gqSign {
				headers := jws.NewHeaders()
				err = json.Unmarshal(headerJson, &headers)
				require.NoError(t, err, tc.name)
				algFound, ok := headers.Algorithm()
				require.True(t, ok, "alg should be present")
				require.Equal(t, string("GQ256"), algFound.String(), "alg in jwt header should match GQ256")
			} else {
				payload, err := util.Base64DecodeForJWT(payloadB64)
				require.NoError(t, err, tc.name)
				require.Contains(t, string(payload), string(cicHash), tc.name)
			}
			require.Contains(t, string(tokens.RefreshToken), "mock-refresh-token", tc.name)
			require.Equal(t, "mock-access-token", string(tokens.AccessToken), tc.name)

			err = op.VerifyIDToken(context.Background(), idToken, cic)
			require.NoError(t, err, tc.name)

			switch op := op.(type) {
			case RefreshableOpenIdProvider:
				reTokens, err := op.RefreshTokens(context.Background(), tokens.RefreshToken)
				require.NoError(t, err, tc.name)

				require.Contains(t, string(reTokens.RefreshToken), "mock-refresh-token", tc.name)
				require.Equal(t, "mock-access-token", string(reTokens.AccessToken), tc.name)

				err = op.VerifyRefreshedIDToken(context.Background(), tokens.IDToken, reTokens.IDToken)
				require.NoError(t, err, tc.name)

			default:
				// Make sure a bug doesn't cause us to skip refreshed ID Token tests.
				// Every browser-based OP built on StandardOp supports the refresh
				// flow; whether a given OP deployment will honour it depends on
				// its configuration, not on its Go type.
				require.NotEqual(t, tc.providerName, "google", tc.name, "google provider should be refreshable")
				require.NotEqual(t, tc.providerName, "azure", tc.name, "azure provider should be refreshable")
				require.NotEqual(t, tc.providerName, "gitlab", tc.name, "gitlab provider should be refreshable")
				require.NotEqual(t, tc.providerName, "hello", tc.name, "hello provider should be refreshable")
			}
		})
	}
}

func TestDefaultConstructors(t *testing.T) {
	googOp := NewGoogleOp()
	require.NotNil(t, googOp, "Google provider should be created")

	azureOp := NewAzureOp()
	require.NotNil(t, azureOp, "Azure provider should be created")

	GitlabOp := NewGitlabOp()
	require.NotNil(t, GitlabOp, "Gitlab provider should be created")

	helloOp := NewHelloOp()
	require.NotNil(t, helloOp, "Hello provider should be created")
}

func TestRemoteRedirectURI(t *testing.T) {
	// As this test opens a http listener on a specific port, it is best to not run in parallel in order to avoid port conflicts

	remoteRedirectURIExpected := "http://localhost:8182/login-callback"
	opts := GetDefaultGoogleOpOptions()
	opts.RemoteRedirectURI = remoteRedirectURIExpected
	op, err := CreateMockGoogleOpWithOpts(opts,
		mocks.UserBrowserInteractionMock{
			SubjectId: "alice@gmail.com",
		})
	require.NoError(t, err)

	// This checks that we can override the redirect URI by opening a
	// http listener to make sure we get redirected to the expected redirect URI
	// that we set above
	ctx, cancel := context.WithCancel(context.Background())
	mux := http.NewServeMux()
	mux.HandleFunc("/login-callback", func(w http.ResponseWriter, r *http.Request) {
		defer cancel()
		uriReceived := r.URL.String()
		require.Contains(t, uriReceived, "/login-callback?code=", "callback URI path should match")
	})

	ln, err := net.Listen("tcp", "localhost:8182")
	require.NoError(t, err)
	srv := &http.Server{Handler: mux}

	go func() {
		err := srv.Serve(ln)
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			t.Errorf("server error: %v", err)
		}
	}()

	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
	})

	// We only call request tokens to trigger the callback to see if the correct
	// redirect URI param is set. We do not care about the result.
	_, _ = op.RequestTokens(ctx, GenCIC(t))
}

func TestCallbackHTML(t *testing.T) {
	testCases := []struct {
		name             string
		callbackHTML     string
		setCallback      bool
		expectedResponse string
	}{
		{
			name:             "default callback HTML",
			setCallback:      false,
			expectedResponse: "You may now close this window",
		},
		{
			name:             "custom plain text",
			callbackHTML:     "Authentication successful! You can close this tab now.",
			setCallback:      true,
			expectedResponse: "Authentication successful! You can close this tab now.",
		},
		{
			name:             "custom HTML",
			callbackHTML:     "<html><body><h1>Success!</h1><p>You may close this window.</p></body></html>",
			setCallback:      true,
			expectedResponse: "<html><body><h1>Success!</h1><p>You may close this window.</p></body></html>",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			clientId := "fake-client-id"
			issuer := googleIssuer

			opts := GetDefaultStandardOpOptions(issuer, clientId)
			opts.ClientSecret = "test-secret"

			// Set custom callback HTML if this test case requires it
			if tc.setCallback {
				opts.CallbackHTML = tc.callbackHTML
			}

			idp, err := mocks.NewMockOp(issuer, []mocks.Subject{
				{
					SubjectID: "alice@gmail.com",
				},
			})
			require.NoError(t, err)
			require.NotNil(t, idp)

			expSigningKey, expKeyID, expRecord := idp.RandomSigningKey()
			idp.MockProviderBackend.IDTokenTemplate = &mocks.IDTokenTemplate{
				CommitFunc: mocks.AddNonceCommit,
				Issuer:     issuer,
				Nonce:      "empty",
				NoNonce:    false,
				Aud:        clientId,
				KeyID:      expKeyID,
				NoKeyID:    false,
				Alg:        expRecord.Alg,
				NoAlg:      false,
				SigningKey: expSigningKey,
			}

			rt := idp.GetHTTPClient()
			require.NotNil(t, rt)
			opts.HttpClient = rt
			opts.OpenBrowser = false

			op := NewStandardOpWithOptions(opts)

			userAuth := mocks.UserBrowserInteractionMock{
				SubjectId: "alice@gmail.com",
			}

			browserOpenOverrideFn := userAuth.BrowserOpenOverrideFunc(idp)
			opUnwrapped := op.(*StandardOp)
			opUnwrapped.SetLoginURIHook(browserOpenOverrideFn)

			cic := GenCIC(t)
			require.NotNil(t, cic)

			tokens, err := op.RequestTokens(context.Background(), cic)
			require.NoError(t, err)
			require.NotNil(t, tokens)

			// The test verifies that the feature is configurable and the value is
			// correctly stored in StandardOp. The actual HTTP response verification
			// would require intercepting the callback, which is complex with the
			// current mock setup. The important part is that CallbackHTML is
			// properly passed through to StandardOp.
			require.Equal(t, tc.expectedResponse, opUnwrapped.CallbackHTML,
				"CallbackHTML should be set correctly in StandardOp")
		})
	}
}

func TestHTTPSessionHookRespondsToBrowser(t *testing.T) {
	op, openBrowser := newAuthorizationURLTestOp(t, false)
	op.HookHTTPSession(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://cosigner.example.com/mfa-auth-init", http.StatusFound)
	})
	browserDone := make(chan error, 1)
	var callbackHost string
	op.SetLoginURIHook(func(uri string) error {
		loginURL, err := url.Parse(uri)
		if err != nil {
			return err
		}
		callbackHost = loginURL.Host
		go func() { browserDone <- openBrowser(uri) }()
		return nil
	})

	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	_, err := op.RequestTokens(ctx, GenCIC(t))
	require.NoError(t, err)

	select {
	case err := <-browserDone:
		require.NoError(t, err)
	case <-time.After(5 * time.Second):
		t.Fatal("browser did not receive the response written by the HTTP session hook")
	}

	// The callback server must still shut down after responding
	require.Eventually(t, func() bool {
		conn, err := net.Dial("tcp", callbackHost)
		if err == nil {
			_ = conn.Close()
		}
		return err != nil
	}, 5*time.Second, 10*time.Millisecond)
}

func newAuthorizationURLTestOp(t *testing.T, openBrowser bool) (*StandardOp, func(string) error) {
	t.Helper()

	clientID := "fake-client-id"
	issuer := googleIssuer
	opts := GetDefaultStandardOpOptions(issuer, clientID)
	opts.OpenBrowser = openBrowser

	idp, err := mocks.NewMockOp(issuer, []mocks.Subject{{SubjectID: "alice@gmail.com"}})
	require.NoError(t, err)

	expSigningKey, expKeyID, expRecord := idp.RandomSigningKey()
	idp.MockProviderBackend.IDTokenTemplate = &mocks.IDTokenTemplate{
		CommitFunc: mocks.AddNonceCommit,
		Issuer:     issuer,
		Nonce:      "empty",
		Aud:        clientID,
		KeyID:      expKeyID,
		Alg:        expRecord.Alg,
		SigningKey: expSigningKey,
	}
	opts.HttpClient = idp.GetHTTPClient()

	op := NewStandardOpWithOptions(opts).(*StandardOp)
	browserInteraction := mocks.UserBrowserInteractionMock{SubjectId: "alice@gmail.com"}
	return op, browserInteraction.BrowserOpenOverrideFunc(idp)
}

func TestLoginURIHookRecoversFromBrowserOpenFailure(t *testing.T) {
	op, completeAuthentication := newAuthorizationURLTestOp(t, true)
	expectedOpenErr := errors.New("browser unavailable")
	var browserOpenAttempted bool
	var output, errorOutput bytes.Buffer
	require.NoError(t, SetOutWriter(op, &output))
	require.NoError(t, SetErrWriter(op, &errorOutput))
	op.browserOpener = func(string) error {
		browserOpenAttempted = true
		return expectedOpenErr
	}

	var authorizationURL string
	err := SetLoginURIHook(op, func(url string) error {
		authorizationURL = url
		return completeAuthentication(url)
	})
	require.NoError(t, err)

	tokens, err := op.RequestTokens(context.Background(), GenCIC(t))
	require.NoError(t, err)
	require.NotNil(t, tokens)
	require.True(t, browserOpenAttempted)
	require.Contains(t, authorizationURL, "/login")
	require.Contains(t, output.String(), "Open your browser to:")
	require.Contains(t, errorOutput.String(), "Failed to open URL: browser unavailable")
}

func TestReuseBrowserWindowHookDoesNotPrintLoginURI(t *testing.T) {
	op, completeAuthentication := newAuthorizationURLTestOp(t, true)
	var output bytes.Buffer
	require.NoError(t, SetOutWriter(op, &output))

	redirectCh := make(chan string, 1)
	op.ReuseBrowserWindowHook(redirectCh)
	go func() {
		uri := <-redirectCh
		_ = completeAuthentication(uri)
	}()

	tokens, err := op.RequestTokens(context.Background(), GenCIC(t))
	require.NoError(t, err)
	require.NotNil(t, tokens)
	require.NotContains(t, output.String(), "Open your browser to:")
}

func TestOpenBrowserSuccessDoesNotPrintLoginURI(t *testing.T) {
	op, completeAuthentication := newAuthorizationURLTestOp(t, true)
	var output bytes.Buffer
	require.NoError(t, SetOutWriter(op, &output))
	op.browserOpener = func(uri string) error {
		return completeAuthentication(uri)
	}

	tokens, err := op.RequestTokens(context.Background(), GenCIC(t))
	require.NoError(t, err)
	require.NotNil(t, tokens)
	require.NotContains(t, output.String(), "Open your browser to:")
}

func TestSetOpenBrowserOverridePreservesIgnoredErrors(t *testing.T) {
	op, completeAuthentication := newAuthorizationURLTestOp(t, false)
	var output, errOutput bytes.Buffer
	require.NoError(t, SetOutWriter(op, &output))
	require.NoError(t, SetErrWriter(op, &errOutput))

	expectedErr := errors.New("legacy callback error")
	op.SetOpenBrowserOverride(func(url string) error {
		require.NoError(t, completeAuthentication(url))
		return expectedErr
	})

	tokens, err := op.RequestTokens(context.Background(), GenCIC(t))
	require.NoError(t, err)
	require.NotNil(t, tokens)

	require.Contains(t, errOutput.String(), "Browser open override failed: legacy callback error")
}

func TestLoginURIHookBuiltInProviders(t *testing.T) {
	providers := map[string]BrowserOpenIdProvider{
		"standard":          NewStandardOp("https://issuer.example.com", "client-id"),
		"google":            NewGoogleOp(),
		"azure":             NewAzureOp(),
		"gitlab":            NewGitlabOp(),
		"hello":             NewHelloOp(),
		"hello key binding": NewHelloKeyBindingOpWithOptions(GetDefaultHelloOpOptions()),
	}

	for name, provider := range providers {
		t.Run(name, func(t *testing.T) {
			err := SetLoginURIHook(provider, func(string) error { return nil })
			require.NoError(t, err)
		})
	}
}

func TestErrWriterBuiltInProviders(t *testing.T) {
	providers := map[string]BrowserOpenIdProvider{
		"standard":          NewStandardOp("https://issuer.example.com", "client-id"),
		"google":            NewGoogleOp(),
		"azure":             NewAzureOp(),
		"gitlab":            NewGitlabOp(),
		"hello":             NewHelloOp(),
		"hello key binding": NewHelloKeyBindingOpWithOptions(GetDefaultHelloOpOptions()),
	}

	for name, provider := range providers {
		t.Run(name, func(t *testing.T) {
			require.NoError(t, SetErrWriter(provider, io.Discard))
		})
	}
}

func TestOutWriterBuiltInProviders(t *testing.T) {
	providers := map[string]BrowserOpenIdProvider{
		"standard":          NewStandardOp("https://issuer.example.com", "client-id"),
		"google":            NewGoogleOp(),
		"azure":             NewAzureOp(),
		"gitlab":            NewGitlabOp(),
		"hello":             NewHelloOp(),
		"hello key binding": NewHelloKeyBindingOpWithOptions(GetDefaultHelloOpOptions()),
	}

	for name, provider := range providers {
		t.Run(name, func(t *testing.T) {
			require.NoError(t, SetOutWriter(provider, io.Discard))
		})
	}
}

func TestUseStdOutErrBuiltInProviders(t *testing.T) {
	providers := map[string]BrowserOpenIdProvider{
		"standard":          NewStandardOp("https://issuer.example.com", "client-id"),
		"google":            NewGoogleOp(),
		"azure":             NewAzureOp(),
		"gitlab":            NewGitlabOp(),
		"hello":             NewHelloOp(),
		"hello key binding": NewHelloKeyBindingOpWithOptions(GetDefaultHelloOpOptions()),
	}

	for name, provider := range providers {
		t.Run(name, func(t *testing.T) {
			require.NoError(t, UseStdOutErr(provider))

			accessor, ok := provider.(interface {
				OutWriter() io.Writer
				ErrWriter() io.Writer
			})
			require.True(t, ok, "provider should expose writer accessors")
			require.Equal(t, os.Stdout, accessor.OutWriter())
			require.Equal(t, os.Stderr, accessor.ErrWriter())
		})
	}
}

func TestCallbackHTMLEmptyDefaults(t *testing.T) {
	clientId := "fake-client-id"
	issuer := googleIssuer

	opts := GetDefaultStandardOpOptions(issuer, clientId)
	opts.CallbackHTML = ""

	op := NewStandardOpWithOptions(opts)
	opUnwrapped := op.(*StandardOp)
	require.Equal(t, defaultCallbackHTML, opUnwrapped.CallbackHTML,
		"CallbackHTML should default when empty")
}

func TestCallbackHTMLProviderSpecific(t *testing.T) {
	// Test that CallbackHTML works with provider-specific options
	customHTML := "<html><body><h1>Custom Success!</h1></body></html>"

	t.Run("GoogleOptions", func(t *testing.T) {
		opts := GetDefaultGoogleOpOptions()
		opts.CallbackHTML = customHTML
		op := NewGoogleOpWithOptions(opts)
		opUnwrapped := op.(*StandardOpRefreshable)
		require.Equal(t, customHTML, opUnwrapped.CallbackHTML,
			"CallbackHTML should be set correctly from GoogleOptions")
	})

	t.Run("AzureOptions", func(t *testing.T) {
		opts := GetDefaultAzureOpOptions()
		opts.CallbackHTML = customHTML
		op := NewAzureOpWithOptions(opts)
		opUnwrapped := op.(*StandardOpRefreshable)
		require.Equal(t, customHTML, opUnwrapped.CallbackHTML,
			"CallbackHTML should be set correctly from AzureOptions")
	})

	t.Run("GitlabOptions", func(t *testing.T) {
		opts := GetDefaultGitlabOpOptions()
		opts.CallbackHTML = customHTML
		op := NewGitlabOpWithOptions(opts)
		opUnwrapped := op.(*StandardOpRefreshable)
		require.Equal(t, customHTML, opUnwrapped.CallbackHTML,
			"CallbackHTML should be set correctly from GitlabOptions")
	})

	t.Run("HelloOptions", func(t *testing.T) {
		opts := GetDefaultHelloOpOptions()
		opts.CallbackHTML = customHTML
		op := NewHelloOpWithOptions(opts)
		opUnwrapped := op.(*StandardOp)
		require.Equal(t, customHTML, opUnwrapped.CallbackHTML,
			"CallbackHTML should be set correctly from HelloOptions")
	})
}

func TestVerifyRefreshedIDTokenJwksCache(t *testing.T) {
	const issuer = "https://op.example.com"
	const clientID = "client-id"

	opBackend, err := mocks.NewMockOp(issuer, nil)
	require.NoError(t, err)
	opJwks, err := opBackend.MockProviderBackend.GetJwks()
	require.NoError(t, err)
	// Has the same key IDs as opBackend but different keys.
	otherBackend, err := mocks.NewMockOp(issuer, nil)
	require.NoError(t, err)
	otherJwks, err := otherBackend.MockProviderBackend.GetJwks()
	require.NoError(t, err)

	_, userSigner, userAlg := GenCICDeterministic(t, map[string]any{})
	cnf := map[string]any{"jwk": keyBindingTestJWK(t, userSigner, userAlg)}
	otherSigner, _, otherRecord := otherBackend.RandomSigningKey()
	otherIssuer := map[string]any{"iss": "https://other.example.com"}
	otherCnf := map[string]any{"jwk": keyBindingTestJWK(t, otherSigner, otherRecord.Alg)}

	testCases := []struct {
		name string
		// keyBindingOnly cases do not apply to StandardOp.
		keyBindingOnly bool
		noCache        bool
		cachedJwks     []byte
		opDown         bool
		signer         *mocks.MockOp
		audience       string
		origClaims     map[string]any
		claims         map[string]any
		wantRequests   int
		wantErr        string
	}{
		// One request is for the discovery document and one for the JWKS.
		{name: "no cache", noCache: true, wantRequests: 2},
		{name: "no cache and OP down", noCache: true, opDown: true, wantRequests: 1, wantErr: "failed to fetch fresh JWKS"},
		{name: "empty cache", wantRequests: 2},
		{name: "empty cache and OP down", opDown: true, wantRequests: 1, wantErr: "failed to fetch fresh JWKS"},
		{name: "cached JWKS", cachedJwks: opJwks},
		{name: "cached JWKS and OP down", cachedJwks: opJwks, opDown: true},
		{name: "OP rotated its keys", cachedJwks: otherJwks, wantRequests: 2},
		{name: "OP rotated to new key IDs", cachedJwks: bytes.ReplaceAll(opJwks, []byte("kid-"), []byte("old-kid-")), wantRequests: 2},
		{name: "signed by another key", cachedJwks: opJwks, signer: otherBackend, wantRequests: 2, wantErr: "signature verification failed"},
		{name: "wrong audience", cachedJwks: opJwks, audience: "other-client", wantErr: "audience is not valid"},
		{name: "issuer differs from original", cachedJwks: opJwks, claims: otherIssuer, wantErr: "different issuers"},
		{name: "both tokens have wrong issuer", cachedJwks: opJwks, origClaims: otherIssuer, claims: otherIssuer, wantErr: "issuer does not match"},
		{name: "expired", cachedJwks: opJwks, claims: map[string]any{"exp": 1}, wantErr: "token has expired"},
		{name: "bound to another user key", keyBindingOnly: true, cachedJwks: opJwks, claims: map[string]any{"cnf": otherCnf}, wantErr: "different cnf claim"},
	}

	for _, keyBinding := range []bool{false, true} {
		issueIDToken := func(t *testing.T, signer *mocks.MockOp, audience string, claims map[string]any) []byte {
			signingKey, keyID, record := signer.RandomSigningKey()
			template := mocks.IDTokenTemplate{
				Issuer:      issuer,
				Aud:         audience,
				NoNonce:     true,
				KeyID:       keyID,
				Alg:         record.Alg,
				SigningKey:  signingKey,
				ExtraClaims: map[string]any{},
			}
			if keyBinding {
				template.ExtraClaims["cnf"] = cnf
				template.ExtraProtectedClaims = map[string]any{"typ": KEYBOUND_TYP}
			}
			maps.Copy(template.ExtraClaims, claims)
			tokens, err := template.IssueTokens()
			require.NoError(t, err)
			return tokens.IDToken
		}

		for _, tc := range testCases {
			if tc.keyBindingOnly && !keyBinding {
				continue
			}
			t.Run(fmt.Sprintf("%s (key binding %t)", tc.name, keyBinding), func(t *testing.T) {
				requests := 0
				opts := GetDefaultStandardOpOptions(issuer, clientID)
				opts.HttpClient = &http.Client{
					Transport: mocks.RoundTripFunc(func(req *http.Request) (*http.Response, error) {
						requests++
						if tc.opDown {
							return nil, errors.New("OP is down")
						}
						return opBackend.GetHTTPClient().Transport.RoundTrip(req)
					}),
				}
				if !tc.noCache {
					cache := discover.NewMapDiscoveryCache()
					if tc.cachedJwks != nil {
						require.NoError(t, cache.Write(issuer, tc.cachedJwks))
					}
					opts.CacheConfig = discover.DiscoveryCacheConfig{
						Cache:          cache,
						StandardMaxAge: time.Hour,
						FallbackMaxAge: time.Hour,
					}
				}
				var op RefreshableOpenIdProvider = newStandardOpWithOptions(opts)
				if keyBinding {
					op = &KeyBindingOp{StandardOp: *newStandardOpWithOptions(opts)}
				}

				signer, audience := tc.signer, tc.audience
				if signer == nil {
					signer = opBackend
				}
				if audience == "" {
					audience = clientID
				}
				idToken := issueIDToken(t, opBackend, clientID, tc.origClaims)
				refreshedIDToken := issueIDToken(t, signer, audience, tc.claims)

				err := op.VerifyRefreshedIDToken(context.Background(), idToken, refreshedIDToken)
				if tc.wantErr == "" {
					require.NoError(t, err)
				} else {
					require.ErrorContains(t, err, tc.wantErr)
				}
				require.Equal(t, tc.wantRequests, requests)
			})
		}
	}
}
