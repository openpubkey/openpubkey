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

package cosigner_test

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"testing"

	"github.com/openpubkey/openpubkey/client"
	"github.com/openpubkey/openpubkey/cosigner"
	cosmock "github.com/openpubkey/openpubkey/cosigner/mocks"
	"github.com/openpubkey/openpubkey/jose"
	"github.com/openpubkey/openpubkey/pktoken"
	"github.com/openpubkey/openpubkey/pktoken/mocks"
	"github.com/openpubkey/openpubkey/providers"
	provmocks "github.com/openpubkey/openpubkey/providers/mocks"
	"github.com/openpubkey/openpubkey/util"
	"github.com/openpubkey/openpubkey/verifier"
	"github.com/stretchr/testify/require"
)

func TestInitAuth(t *testing.T) {
	cos := CreateAuthCosigner(t)

	alg := jose.ES256
	signer, err := util.GenKeyPair(alg)
	require.NoError(t, err, "failed to generate key pair")

	pkt, err := mocks.GenerateMockPKToken(t, signer, alg)
	require.NoError(t, err, "failed to generate mock PK Token")

	cosP := client.CosignerProvider{
		Issuer:       "https://example.com",
		CallbackPath: "/mfaredirect",
	}
	redirectURI := fmt.Sprintf("%s/%s", "http://localhost:5555", cosP.CallbackPath)

	initAuthMsgJson, _, _ := cosP.CreateInitAuthSig(redirectURI)
	sig, _ := pkt.NewSignedMessage(initAuthMsgJson, signer)
	authID1, err := cos.InitAuth(context.Background(), pkt, sig)
	require.NoError(t, err, "failed to initiate auth")
	require.NotEmpty(t, authID1)

	emptySig := []byte{}
	authID2, err := cos.InitAuth(context.Background(), pkt, emptySig)
	require.ErrorContains(t, err, "failed to verify sig")
	require.ErrorContains(t, err, "invalid byte sequence")
	require.Empty(t, authID2)

	// Regression test: a message of null used to cause a panic
	nullSig, err := pkt.NewSignedMessage([]byte("null"), signer)
	require.NoError(t, err)
	authID3, err := cos.InitAuth(t.Context(), pkt, nullSig)
	require.ErrorContains(t, err, "signed message is for wrong cosigner")
	require.Empty(t, authID3)

	// Regression test: a PK Token of null used to cause a panic
	var nullPkt *pktoken.PKToken
	require.NoError(t, json.Unmarshal([]byte("null"), &nullPkt))
	authID4, err := cos.InitAuth(t.Context(), nullPkt, sig)
	require.ErrorContains(t, err, "a PK Token is required")
	require.Empty(t, authID4)
}

func TestRedeemAuthcode(t *testing.T) {
	cos := CreateAuthCosigner(t)

	alg := jose.ES256
	signer, err := util.GenKeyPair(alg)
	require.NoError(t, err, "failed to generate key pair")

	pkt, err := mocks.GenerateMockPKToken(t, signer, alg)
	require.NoError(t, err, "failed to generate mock PK Token")

	cosP := client.CosignerProvider{
		Issuer:       "https://example.com",
		CallbackPath: "/mfaredirect",
	}
	redirectURI := fmt.Sprintf("%s/%s", "http://localhost:5555", cosP.CallbackPath)

	diffSigner, err := util.GenKeyPair(alg)
	require.NoError(t, err, "failed to generate key pair")

	tests := []struct {
		name         string
		signAuthcode func(authcode string) ([]byte, error)
		expError     string
	}{
		{name: "happy case",
			signAuthcode: func(authcode string) ([]byte, error) {
				return cosP.SignAuthcode(pkt, authcode, signer)
			}},
		{name: "signed by another key",
			signAuthcode: func(authcode string) ([]byte, error) {
				return cosP.SignAuthcode(pkt, authcode, diffSigner)
			},
			expError: "error verifying sig"},
		{name: "wrong message",
			signAuthcode: func(authcode string) ([]byte, error) {
				pktHash, err := pkt.Hash()
				require.NoError(t, err)
				return pkt.SignToken(signer, alg, map[string]any{"typ": "osm", "kid": pktHash, "ra": authcode})
			},
			expError: "unexpected cosigner authcode message payload"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			// Always start a valid session, only redeeming the authcode varies
			initAuthMsgJson, _, err := cosP.CreateInitAuthSig(redirectURI)
			require.NoError(t, err)
			sig, err := pkt.NewSignedMessage(initAuthMsgJson, signer)
			require.NoError(t, err)
			authID, err := cos.InitAuth(t.Context(), pkt, sig)
			require.NoError(t, err)
			authcode, err := cos.NewAuthcode(authID)
			require.NoError(t, err)

			acSig, err := tc.signAuthcode(authcode)
			require.NoError(t, err)
			cosSig, err := cos.RedeemAuthcode(acSig)
			if tc.expError != "" {
				require.ErrorContains(t, err, tc.expError)
				require.Empty(t, cosSig)
			} else {
				require.NoError(t, err)
				require.NotEmpty(t, cosSig)
			}
		})
	}
}

func TestCanOnlyRedeemAuthcodeOnce(t *testing.T) {
	alg := jose.ES256
	signer, _ := util.GenKeyPair(alg)
	pkt, err := mocks.GenerateMockPKToken(t, signer, alg)
	require.NoError(t, err, "failed to generate mock PK Token")

	cos := CreateAuthCosigner(t)

	cosP := client.CosignerProvider{
		Issuer:       "https://example.com",
		CallbackPath: "/mfaredirect",
	}
	redirectURI := fmt.Sprintf("%s/%s", "http://localhost:5555", cosP.CallbackPath)

	// reuse the same authcode twice, it should fail
	initAuthMsgJson, nonce, err := cosP.CreateInitAuthSig(redirectURI)
	require.NoError(t, err, "CreateInitAuthSig err: %v", err)

	sig, err := pkt.NewSignedMessage(initAuthMsgJson, signer)
	require.NoError(t, err, "NewSignedMessage err: %v", err)

	authID, err := cos.InitAuth(context.Background(), pkt, sig)
	require.Empty(t, err)

	authcode, err := cos.NewAuthcode(authID)
	require.Empty(t, err)

	acSig1, err := cosP.SignAuthcode(pkt, authcode, signer)
	require.Empty(t, err)

	acSig2, err := cosP.SignAuthcode(pkt, authcode, signer)
	require.Empty(t, err)

	cosSig, err := cos.RedeemAuthcode(acSig1)
	require.NotEmpty(t, cosSig)
	require.Empty(t, err)

	err = cosP.ValidateCos(cosSig, nonce, redirectURI)
	require.NoError(t, err, "ValidateCos err: %v", err)

	// Should fail because authcode has already been issued
	cosSig, err = cos.RedeemAuthcode(acSig2)
	require.Empty(t, cosSig)
	require.ErrorContains(t, err, "authcode has already been redeemed")
}

func TestNewAuthcodeFailure(t *testing.T) {
	cosAlg := jose.ES256
	cosSigner, err := util.GenKeyPair(cosAlg)
	require.NoError(t, err, "failed to generate key pair")

	hmacKey := []byte{0x1, 0x2, 0x3}
	store := cosmock.NewAuthStateInMemoryStore(hmacKey)
	cos := cosigner.AuthCosigner{
		Cosigner: cosigner.Cosigner{
			Alg:    cosAlg,
			Signer: cosSigner,
		},
		Issuer:         "https://example.com",
		KeyID:          "kid1234",
		AuthStateStore: store,
	}

	// Ensure failure if AuthID not recorded by cosigner
	authID := "123456789ABCEF123456789ABCEF123456789ABCEF123456789ABCEF"

	authcode, err := cos.NewAuthcode(authID)
	require.ErrorContains(t, err, "no such authID")
	require.Empty(t, authcode)
}

func CreateAuthCosigner(t *testing.T) *cosigner.AuthCosigner {
	cosAlg := jose.ES256
	signer, err := util.GenKeyPair(cosAlg)
	require.NoError(t, err, "failed to generate key pair")
	issuer := "https://example.com"
	keyID := "kid1234"

	hmacKey := make([]byte, 64)
	_, err = rand.Read(hmacKey)
	require.NoError(t, err, "failed to create auth cosigner")
	store := cosmock.NewAuthStateInMemoryStore(hmacKey)

	authCosigner, err := cosigner.New(signer, cosAlg, issuer, keyID, store, acceptAllVerifier{})
	require.NoError(t, err, "failed to create auth cosigner")
	return authCosigner
}

// acceptAllVerifier is for tests that are not about verifying the PK Token
type acceptAllVerifier struct{}

func (acceptAllVerifier) VerifyPKToken(context.Context, *pktoken.PKToken, ...verifier.Check) error {
	return nil
}

func TestInitAuthVerifiesPKToken(t *testing.T) {
	alg := jose.ES256
	signer, err := util.GenKeyPair(alg)
	require.NoError(t, err)

	template := provmocks.DefaultIDTokenTemplate()
	mockPKToken := func() (*pktoken.PKToken, *provmocks.MockProviderBackend) {
		pkt, backend, err := mocks.GenerateMockPKTokenWithOpts(t, signer, alg, template, &mocks.MockPKTokenOpts{
			CommitType:     providers.CommitTypesEnum.NONCE_CLAIM,
			CorrectCicHash: true,
			CorrectCicSig:  true,
		})
		require.NoError(t, err)
		return pkt, backend
	}
	pkt, op := mockPKToken()
	// Has the same claims as pkt but is not signed by the OP
	forgedPkt, _ := mockPKToken()

	testCases := []struct {
		name     string
		pkt      *pktoken.PKToken
		clientID string
		expError string
	}{
		{name: "happy case", pkt: pkt, clientID: template.Aud},
		{name: "not signed by the OP", pkt: forgedPkt, clientID: template.Aud, expError: "signature verification failed"},
		{name: "client ID the cosigner does not accept", pkt: pkt, clientID: "other-client", expError: "audience does not contain clientID"},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			pktVerifier, err := verifier.New(providers.NewProviderVerifier(template.Issuer, providers.ProviderVerifierOpts{
				CommitType:        providers.CommitTypesEnum.NONCE_CLAIM,
				ClientID:          tc.clientID,
				DiscoverPublicKey: op.GetPublicKeyFinder(),
			}))
			require.NoError(t, err)
			cos := CreateAuthCosigner(t)
			cos.PktVerifier = pktVerifier

			cosP := client.CosignerProvider{Issuer: cos.Issuer}
			initAuthMsgJson, _, err := cosP.CreateInitAuthSig("http://localhost:5555")
			require.NoError(t, err)
			sig, err := tc.pkt.NewSignedMessage(initAuthMsgJson, signer)
			require.NoError(t, err)

			authID, err := cos.InitAuth(context.Background(), tc.pkt, sig)
			if tc.expError != "" {
				require.ErrorContains(t, err, "failed to verify PK Token")
				require.ErrorContains(t, err, tc.expError)
				require.Empty(t, authID)
			} else {
				require.NoError(t, err)
				require.NotEmpty(t, authID)
			}
		})
	}

	_, err = cosigner.New(signer, alg, "https://example.com", "kid1234", cosmock.NewAuthStateInMemoryStore([]byte{0x1}), nil)
	require.ErrorContains(t, err, "a PK Token verifier is required")
}
