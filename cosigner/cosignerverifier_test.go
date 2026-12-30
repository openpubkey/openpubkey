// Copyright 2025 OpenPubkey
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
	"encoding/json"
	"testing"
	"time"

	"github.com/lestrrat-go/jwx/v4/jwk"
	"github.com/openpubkey/openpubkey/cosigner"
	"github.com/openpubkey/openpubkey/discover"
	"github.com/openpubkey/openpubkey/jose"
	"github.com/openpubkey/openpubkey/pktoken"
	"github.com/openpubkey/openpubkey/pktoken/mocks"
	"github.com/openpubkey/openpubkey/util"
	"github.com/stretchr/testify/require"
)

func TestCosignerVerifier(t *testing.T) {
	const issuer = "https://example.com"
	const kid = "1234"
	const allowedURI = "https://app.example.com/mfaredirect"
	const notAllowed = "is not a loopback URI and is not in AllowedRedirectURIs"
	const scheme = "must use http or https"
	const userInfo = "must not contain user information"
	const invalid = "invalid redirect URI"

	testCases := []struct {
		redirectURI string
		expError    string
	}{
		{redirectURI: "http://127.0.0.1:5555/mfaredirect"},
		{redirectURI: "http://127.0.0.2:5555/mfaredirect"},
		{redirectURI: "http://[::1]:5555/mfaredirect"},
		{redirectURI: "http://localhost:5555/mfaredirect"},
		{redirectURI: "https://localhost/mfaredirect"},
		{redirectURI: allowedURI},

		{redirectURI: "https://attacker.example/mfaredirect", expError: notAllowed},
		{redirectURI: "http://192.168.1.10:5555/mfaredirect", expError: notAllowed},
		{redirectURI: "http://0.0.0.0:5555/mfaredirect", expError: notAllowed},
		{redirectURI: "", expError: "missing required headers: [ruri]"},
		{redirectURI: "/mfaredirect", expError: scheme},
		{redirectURI: "//attacker.example/mfaredirect", expError: scheme},
		{redirectURI: "attacker://127.0.0.1/mfaredirect", expError: scheme},

		// Close to an allowed redirect URI
		{redirectURI: allowedURI + "/other", expError: notAllowed},
		{redirectURI: allowedURI + "?next=https://attacker.example", expError: notAllowed},
		{redirectURI: "http://app.example.com/mfaredirect", expError: notAllowed},

		// Look like loopback
		{redirectURI: "http://localhost.attacker.example/mfaredirect", expError: notAllowed},
		{redirectURI: "http://127.0.0.1.attacker.example/mfaredirect", expError: notAllowed},
		{redirectURI: "http://attacker.example/127.0.0.1", expError: notAllowed},
		{redirectURI: "http://attacker.example#@127.0.0.1/", expError: notAllowed},
		{redirectURI: "http:///attacker.example", expError: notAllowed},
		{redirectURI: "http:attacker.example", expError: notAllowed},
		{redirectURI: "http://127.0.0.1@attacker.example/", expError: userInfo},
		{redirectURI: "http://attacker.example@127.0.0.1/", expError: userInfo},
		// Browsers treat a backslash as a slash and drop tabs and newlines
		{redirectURI: `http://attacker.example\@127.0.0.1/`, expError: invalid},
		{redirectURI: `http://attacker.example\.127.0.0.1/`, expError: invalid},
		{redirectURI: "http://attacker.example\t/@127.0.0.1/", expError: invalid},
	}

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

	mockPublicKeyFinder := func(ctx context.Context, issuer string) ([]byte, error) {
		keySet := jwk.NewSet()
		jwkKey, err := jwk.PublicKeyOf(signer)
		if err != nil {
			return nil, err
		}
		if err := jwkKey.Set(jwk.AlgorithmKey, alg); err != nil {
			return nil, err
		}
		if err := jwkKey.Set(jwk.KeyIDKey, kid); err != nil {
			return nil, err
		}
		if err := keySet.AddKey(jwkKey); err != nil {
			return nil, err
		}
		return json.MarshalIndent(keySet, "", "  ")
	}

	allowedRedirectURIs := []string{allowedURI}
	cosVerifier := cosigner.NewCosignerVerifier(issuer, cosigner.CosignerVerifierOpts{
		DiscoverPublicKey: &discover.PublicKeyFinder{
			JwksFunc: mockPublicKeyFinder,
		},
		AllowedRedirectURIs: allowedRedirectURIs,
	})

	for _, tc := range testCases {
		t.Run(tc.redirectURI, func(t *testing.T) {
			cosToken, err := cos.Cosign(pkt, pktoken.CosignerClaims{
				Issuer:      issuer,
				KeyID:       kid,
				Algorithm:   cos.Alg,
				AuthID:      "none",
				AuthTime:    time.Now().Unix(),
				IssuedAt:    time.Now().Unix(),
				Expiration:  time.Now().Add(time.Hour).Unix(),
				RedirectURI: tc.redirectURI,
				Nonce:       "test-nonce",
				Typ:         "COS",
			})
			require.NoError(t, err, "failed cosign PK Token")
			require.NotNil(t, cosToken, "cosign signature is nil")

			err = pkt.AddSignature(cosToken, pktoken.COS)
			require.NoError(t, err, "failed to add cosign signature to pk token")

			err = cosVerifier.VerifyCosigner(context.Background(), pkt)
			if tc.expError != "" {
				require.ErrorContains(t, err, tc.expError)
			} else {
				require.NoError(t, err, "failed to verify cosigned pk token")
			}
		})
	}
}
