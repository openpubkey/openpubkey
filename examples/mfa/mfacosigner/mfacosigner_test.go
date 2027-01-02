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

package mfacosigner

import (
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/openpubkey/openpubkey/client"
	"github.com/openpubkey/openpubkey/cosigner"
	"github.com/openpubkey/openpubkey/discover"
	wauthnmock "github.com/openpubkey/openpubkey/examples/mfa/mfacosigner/mocks"
	"github.com/openpubkey/openpubkey/jose"
	"github.com/openpubkey/openpubkey/pktoken"
	"github.com/openpubkey/openpubkey/pktoken/mocks"
	"github.com/openpubkey/openpubkey/providers"
	provmocks "github.com/openpubkey/openpubkey/providers/mocks"
	"github.com/openpubkey/openpubkey/util"
	"github.com/openpubkey/openpubkey/verifier"
	"github.com/stretchr/testify/require"
)

func TestFullFlow(t *testing.T) {
	// Step 0: Setup
	// Create our PK Token and signer
	alg := jose.ES256
	signer, err := util.GenKeyPair(alg)
	require.NoError(t, err)

	template := provmocks.DefaultIDTokenTemplate()
	pkt, backend, err := mocks.GenerateMockPKTokenWithOpts(t, signer, alg, template, &mocks.MockPKTokenOpts{
		CommitType:     providers.CommitTypesEnum.NONCE_CLAIM,
		CorrectCicHash: true,
		CorrectCicSig:  true,
	})
	require.NoError(t, err)
	op := providers.NewProviderVerifier(template.Issuer, providers.ProviderVerifierOpts{
		CommitType:        providers.CommitTypesEnum.NONCE_CLAIM,
		ClientID:          template.Aud,
		DiscoverPublicKey: backend.GetPublicKeyFinder(),
	})
	pktVerifier, err := verifier.New(op)
	require.NoError(t, err)

	// Create our MFA Cosigner
	cosSigner, err := util.GenKeyPair(alg)
	require.NoError(t, err)

	kid := "test-kid"
	cosignerURI := "https://example.com"
	rpID := "http://localhost"
	RPOrigin := "http://localhost"

	// WebAuthn configuration
	cfg := &webauthn.Config{
		RPDisplayName: "OpenPubkey",
		RPID:          rpID,
		RPOrigins:     []string{RPOrigin},
	}
	cos, err := New(cosSigner, alg, cosignerURI, kid, cfg, pktVerifier)
	require.NoError(t, err)

	// Create our MFA device
	wauthnDevice, err := wauthnmock.NewWebauthnDevice(rpID)
	require.NoError(t, err)

	// Init MFA Cosigner flow
	cosP := client.CosignerProvider{
		Issuer:       "https://example.com",
		CallbackPath: "/mfaredirect",
	}
	redirectURI := fmt.Sprintf("%s%s", "http://localhost:5555", cosP.CallbackPath)

	initAuthMsgJson, nonce, err := cosP.CreateInitAuthSig(redirectURI)
	require.NoError(t, err)
	sig, err := pkt.NewSignedMessage(initAuthMsgJson, signer)
	require.NoError(t, err)
	// As in the HTTP handler, verify the deserialized token rather than the
	// same object the client used to sign the request.
	wire, err := json.Marshal(pkt)
	require.NoError(t, err)
	var received pktoken.PKToken
	require.NoError(t, json.Unmarshal(wire, &received))
	authID, err := cos.InitAuth(t.Context(), &received, sig)
	require.NoError(t, err)

	// Register MFA device
	createCreation, err := cos.BeginRegistration(authID)
	require.NoError(t, err)
	require.NotNil(t, createCreation, "expected cred creation to not be nil")

	credCreationResp, err := wauthnDevice.RegResp(createCreation)
	require.NoError(t, err)

	err = cos.FinishRegistration(authID, credCreationResp)
	require.NoError(t, err)

	// Login MFA device
	credAssert, err := cos.BeginLogin(authID)
	require.NoError(t, err)

	loginResp, err := wauthnDevice.LoginResp(credAssert)
	require.NoError(t, err)

	authcode, ruriRet, err := cos.FinishLogin(authID, loginResp)
	require.NoError(t, err)
	require.NotNil(t, credAssert, "expected cred creation to not be nil")
	require.Equal(t, redirectURI, ruriRet)

	// Sign the authcode
	// and exchange it with the Cosigner to get the PK Token cosigned
	authcodeSig, err := cosP.SignAuthcode(pkt, authcode, signer)
	require.NoError(t, err)

	cosSig, err := cos.RedeemAuthcode(authcodeSig)
	require.NoError(t, err)
	require.NotNil(t, cosSig, "expected pktCos to be cosigned")

	require.NoError(t, cosP.ValidateCos(cosSig, nonce, redirectURI))
	err = pkt.AddSignature(cosSig, pktoken.COS)
	require.NoError(t, err)

	// The relying party requires the new COS signature. The verifier at
	// InitAuth above must only require the original OP and CIC signatures.
	fetch, err := discover.MockGetJwksByIssuerOneKey(cosSigner.Public(), kid, alg)
	require.NoError(t, err)
	cosVerifier := cosigner.NewCosignerVerifier(cosignerURI, cosigner.CosignerVerifierOpts{
		DiscoverPublicKey: &discover.PublicKeyFinder{JwksFunc: fetch},
	})
	rp, err := verifier.New(op, verifier.WithCosignerVerifiers(cosVerifier))
	require.NoError(t, err)
	require.NoError(t, rp.VerifyPKToken(t.Context(), pkt))
	pktCom, err := pkt.Compact()
	require.NoError(t, err)
	_, err = rp.VerifyCompact(t.Context(), pktCom)
	require.NoError(t, err)
}

func TestBadCosSigTyp(t *testing.T) {
	// This a regression test for a bug where we overwrote the cosigner
	// signature typ claim rather than checked the claim.

	// TODO: This test should eventually be moved into pktoken tests
	// and cover all possible typ claims and outcomes.

	// Create our PK Token and signer
	alg := jose.ES256
	signer, err := util.GenKeyPair(alg)
	require.NoError(t, err)

	pkt, err := mocks.GenerateMockPKToken(t, signer, alg)
	require.NoError(t, err)

	// Create our MFA Cosigner
	cosSigner, err := util.GenKeyPair(alg)
	require.NoError(t, err)

	kid := "test-kid"
	cos := cosigner.Cosigner{Signer: cosSigner, Alg: alg}

	tests := []struct {
		typ           string
		wantError     bool
		errorContains string
	}{
		{typ: string(pktoken.COS), wantError: false, errorContains: ""},
		{typ: "", wantError: true, errorContains: "incorrect 'typ' claim in protected, expected (COS)"},
		{typ: string(pktoken.CIC), wantError: true, errorContains: "incorrect 'typ' claim in protected, expected (COS)"},
		{typ: "JWT", wantError: true, errorContains: "incorrect 'typ' claim in protected, expected (COS)"},
		{typ: "abcd", wantError: true, errorContains: "incorrect 'typ' claim in protected, expected (COS)"},
	}

	for i, tc := range tests {

		protected := pktoken.CosignerClaims{
			Issuer:      "https://example.com",
			KeyID:       kid,
			Algorithm:   alg,
			AuthID:      "test-auth-id",
			AuthTime:    time.Now().Unix(),
			IssuedAt:    time.Now().Unix(),
			Expiration:  time.Now().Add(time.Hour).Unix(),
			RedirectURI: "http://localhost:5555/mfaredirect",
			Nonce:       "23EE",
			Typ:         tc.typ,
		}

		// Change the signatures typ claim
		cosSig, err := cos.Cosign(pkt, protected)
		require.NoError(t, err)

		err = pkt.AddSignature(cosSig, pktoken.COS)

		if tc.wantError {
			require.ErrorContains(t, err, "incorrect 'typ' claim in protected, expected (COS)",
				"test %d for typ %s", i+1, tc.typ, err)
		} else {
			require.NoError(t, err, "test %d for typ %s: expected: nil, got: %v", i+1, tc.typ, err)
		}
	}

}
