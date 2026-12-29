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
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"github.com/openpubkey/openpubkey/cosigner"
	"github.com/openpubkey/openpubkey/jose"
	"github.com/openpubkey/openpubkey/oidc"
	"github.com/openpubkey/openpubkey/pktoken"
	"github.com/openpubkey/openpubkey/pktoken/mocks"
	"github.com/openpubkey/openpubkey/util"
	"github.com/stretchr/testify/require"
)

func TestSimpleCosigner(t *testing.T) {
	// Generate the key pair for our cosigner
	alg := jose.ES256
	signer, err := util.GenKeyPair(alg)
	require.NoError(t, err, "failed to generate key pair")

	cos := &cosigner.Cosigner{
		Alg:    alg,
		Signer: signer,
	}

	pkt, err := mocks.GenerateMockPKToken(t, signer, alg)
	require.NoError(t, err)

	cosignerClaims := pktoken.CosignerClaims{
		Issuer:      "example.com",
		KeyID:       "none",
		Algorithm:   cos.Alg,
		AuthID:      "none",
		AuthTime:    time.Now().Unix(),
		IssuedAt:    time.Now().Unix(),
		Expiration:  time.Now().Add(time.Hour).Unix(),
		RedirectURI: "none",
		Nonce:       "test-nonce",
		Typ:         "COS",
	}

	cosToken, err := cos.Cosign(pkt, cosignerClaims)
	require.NoError(t, err, "failed cosign PK Token")
	require.NotNil(t, cosToken, "cosign signature is nil")
}

func TestCosignChecksPayloadMatchesCic(t *testing.T) {
	type user struct {
		cicToken func(idToken []byte) []byte
		cicHash  string
		jwk      string
	}
	newUser := func() user {
		signer, err := util.GenKeyPair(jose.ES256)
		require.NoError(t, err)
		pkt, err := mocks.GenerateMockPKToken(t, signer, jose.ES256)
		require.NoError(t, err)
		cic, err := pkt.GetCicValues()
		require.NoError(t, err)
		cicHash, err := cic.Hash()
		require.NoError(t, err)

		var cicHeader struct {
			Upk json.RawMessage `json:"upk"`
		}
		protected, _, _, err := oidc.SplitCompact(pkt.CicToken)
		require.NoError(t, err)
		require.NoError(t, oidc.ParseJWTSegment(protected, &cicHeader))

		return user{
			cicToken: func(idToken []byte) []byte {
				cicToken, err := cic.Sign(signer, jose.ES256, idToken)
				require.NoError(t, err)
				return cicToken
			},
			cicHash: string(cicHash),
			jwk:     string(cicHeader.Upk),
		}
	}
	alice, mallory := newUser(), newUser()

	const nonceMismatch = "nonce claim does not match the CIC"
	const cnfMismatch = "public key in cnf claim does not match the CIC"

	// The PK Token always has Alice's CIC. Mallory is a malicious OP that also
	// puts its own key in the payload.
	testCases := []struct {
		name     string
		claims   string
		expError string
	}{
		{name: "nonce matches",
			claims: fmt.Sprintf(`"nonce":%q`, alice.cicHash)},
		{name: "cnf matches, no nonce",
			claims: fmt.Sprintf(`"cnf":{"jwk":%s}`, alice.jwk)},
		{name: "nonce and cnf match",
			claims: fmt.Sprintf(`"nonce":%q,"cnf":{"jwk":%s}`, alice.cicHash, alice.jwk)},
		{name: "no nonce or cnf",
			claims: `"aud":"other"`},
		{name: "cnf without jwk",
			claims: fmt.Sprintf(`"nonce":%q,"cnf":{"jkt":"abc"}`, alice.cicHash)},
		{name: "nonce matches but cnf is another key",
			claims:   fmt.Sprintf(`"nonce":%q,"cnf":{"jwk":%s}`, alice.cicHash, mallory.jwk),
			expError: cnfMismatch},
		{name: "cnf matches but nonce is another CIC",
			claims:   fmt.Sprintf(`"nonce":%q,"cnf":{"jwk":%s}`, mallory.cicHash, alice.jwk),
			expError: nonceMismatch},
		{name: "cnf matches but nonce is another CIC, hidden by a Nonce claim",
			claims:   fmt.Sprintf(`"nonce":%q,"Nonce":%q,"cnf":{"jwk":%s}`, mallory.cicHash, alice.cicHash, alice.jwk),
			expError: nonceMismatch},
		{name: "nonce is another CIC",
			claims:   fmt.Sprintf(`"nonce":%q`, mallory.cicHash),
			expError: nonceMismatch},
		{name: "nonce is not a string",
			claims:   `"nonce":1`,
			expError: nonceMismatch},
		{name: "cnf jwk is not a key",
			claims:   `"cnf":{"jwk":{"kty":"bad"}}`,
			expError: "failed to compute thumbprint of cnf claim"},
	}

	cosSigner, err := util.GenKeyPair(jose.ES256)
	require.NoError(t, err)
	cos := &cosigner.Cosigner{Alg: jose.ES256, Signer: cosSigner}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			payload := fmt.Sprintf(`{"iss":"https://op.example.com","sub":"alice",%s}`, tc.claims)
			// Cosign does not verify the OP's signature, so a placeholder is enough
			idToken := fmt.Appendf(nil, "%s.%s.%s",
				util.Base64EncodeForJWT([]byte(`{"alg":"RS256","typ":"JWT"}`)),
				util.Base64EncodeForJWT([]byte(payload)),
				util.Base64EncodeForJWT([]byte("fake-signature")))
			pkt, err := pktoken.New(idToken, alice.cicToken(idToken))
			require.NoError(t, err)

			cosToken, err := cos.Cosign(pkt, pktoken.CosignerClaims{Algorithm: cos.Alg, Typ: string(pktoken.COS)})
			if tc.expError != "" {
				require.ErrorContains(t, err, tc.expError)
				require.Nil(t, cosToken)
				return
			}
			require.NoError(t, err)
			require.NoError(t, pkt.AddSignature(cosToken, pktoken.COS))
		})
	}
}
