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

package cosigner

import (
	"bytes"
	"crypto"
	"encoding/json"
	"fmt"

	"github.com/openpubkey/openpubkey/internal/jwx"
	"github.com/openpubkey/openpubkey/jose"
	"github.com/openpubkey/openpubkey/oidc"
	"github.com/openpubkey/openpubkey/pktoken"
)

type Cosigner struct {
	Alg    jose.KeyAlgorithm
	Signer crypto.Signer
}

// Cosign signs the payload of the PK Token with the cosigner claims as the
// protected header. It returns an error if the payload names a user key other
// than the one in the CIC.
func (c *Cosigner) Cosign(pkt *pktoken.PKToken, cosClaims pktoken.CosignerClaims) ([]byte, error) {
	if err := checkPayloadMatchesCic(pkt); err != nil {
		return nil, fmt.Errorf("refusing to cosign PK Token: %w", err)
	}

	jsonBytes, err := json.Marshal(cosClaims)
	if err != nil {
		return nil, err
	}
	var headers map[string]any
	if err := json.Unmarshal(jsonBytes, &headers); err != nil {
		return nil, err
	}
	return pkt.SignToken(c.Signer, c.Alg, headers)
}

// checkPayloadMatchesCic checks that the nonce and cnf claims, when present,
// both match the CIC. The cosigner signature covers only the payload, so if they
// named different keys a malicious OP could reuse it for a PK Token bound to the
// other key.
func checkPayloadMatchesCic(pkt *pktoken.PKToken) error {
	cic, err := pkt.GetCicValues()
	if err != nil {
		return err
	}

	// Verifiers look up the nonce by its exact name. Decoding into a struct
	// would also match names that differ by case, such as "Nonce".
	var claims map[string]any
	if err := json.Unmarshal(pkt.Payload, &claims); err != nil {
		return fmt.Errorf("malformed payload: %w", err)
	}
	if nonce, ok := claims["nonce"]; ok {
		cicHash, err := cic.Hash()
		if err != nil {
			return fmt.Errorf("failed to hash CIC: %w", err)
		}
		if nonce != string(cicHash) {
			return fmt.Errorf("nonce claim does not match the CIC, got %q, expected %q", nonce, cicHash)
		}
	}

	var oidcClaims oidc.OidcClaims
	if err := json.Unmarshal(pkt.Payload, &oidcClaims); err != nil {
		return fmt.Errorf("malformed payload: %w", err)
	}
	if oidcClaims.Cnf != nil && len(oidcClaims.Cnf.Jwk) != 0 {
		cnfThumbprint, err := oidc.CnfThumbprint(oidcClaims.Cnf)
		if err != nil {
			return fmt.Errorf("failed to compute thumbprint of cnf claim: %w", err)
		}
		cicThumbprint, err := jwx.PublicKeyThumbprint(cic.PublicKey())
		if err != nil {
			return fmt.Errorf("failed to compute thumbprint of CIC public key: %w", err)
		}
		if !bytes.Equal(cnfThumbprint, cicThumbprint) {
			return fmt.Errorf("public key in cnf claim does not match the CIC")
		}
	}
	return nil
}
