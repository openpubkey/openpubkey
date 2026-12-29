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
	"context"
	"crypto"
	"encoding/json"
	"fmt"
	"time"

	"github.com/lestrrat-go/jwx/v3/jws"
	"github.com/openpubkey/openpubkey/cosigner/msgs"
	"github.com/openpubkey/openpubkey/jose"
	"github.com/openpubkey/openpubkey/pktoken"
	"github.com/openpubkey/openpubkey/verifier"
)

// PKTokenVerifier verifies PK Tokens, see verifier.Verifier.
type PKTokenVerifier interface {
	VerifyPKToken(ctx context.Context, pkt *pktoken.PKToken, extraChecks ...verifier.Check) error
}

type AuthCosigner struct {
	Cosigner
	Issuer         string
	KeyID          string
	AuthStateStore AuthStateStore
	PktVerifier    PKTokenVerifier
}

// New creates an AuthCosigner. The pktVerifier decides which OPs and client IDs
// the cosigner accepts PK Tokens from.
func New(signer crypto.Signer, alg jose.KeyAlgorithm, issuer, keyID string, store AuthStateStore, pktVerifier PKTokenVerifier) (*AuthCosigner, error) {
	if pktVerifier == nil {
		return nil, fmt.Errorf("a PK Token verifier is required")
	}
	return &AuthCosigner{
		Cosigner: Cosigner{
			Alg:    alg,
			Signer: signer},
		Issuer:         issuer,
		KeyID:          keyID,
		AuthStateStore: store,
		PktVerifier:    pktVerifier,
	}, nil
}

// InitAuth verifies the PK Token and the signed InitMFAAuth message, and then
// creates an auth session for the user in the PK Token.
func (c *AuthCosigner) InitAuth(ctx context.Context, pkt *pktoken.PKToken, sig []byte) (string, error) {
	msg, err := pkt.VerifySignedMessage(sig)
	if err != nil {
		return "", fmt.Errorf("failed to verify sig: %w", err)
	}
	var initMFAAuth *msgs.InitMFAAuth
	if err := json.Unmarshal(msg, &initMFAAuth); err != nil {
		return "", fmt.Errorf("failed to parse InitMFAAuth message: %w", err)
	} else if initMFAAuth.Issuer != c.Issuer {
		return "", fmt.Errorf("signed message is for wrong cosigner, got issuer=(%s), expected issuer=(%s)", initMFAAuth.Issuer, c.Issuer)
	} else if time.Since(time.Unix(initMFAAuth.TimeSigned, 0)).Minutes() > 2 {
		return "", fmt.Errorf("timestamp (%d) in InitMFAAuth message too old, current time is (%d)", initMFAAuth.TimeSigned, time.Now().Unix())
	} else if time.Until(time.Unix(initMFAAuth.TimeSigned, 0)).Minutes() > 2 {
		return "", fmt.Errorf("timestamp (%d) in InitMFAAuth message too far in the future, current time is (%d)", initMFAAuth.TimeSigned, time.Now().Unix())
	} else if err := c.PktVerifier.VerifyPKToken(ctx, pkt); err != nil {
		return "", fmt.Errorf("failed to verify PK Token: %w", err)
	} else if authID, err := c.AuthStateStore.CreateNewAuthSession(pkt, initMFAAuth.RedirectUri, initMFAAuth.Nonce); err != nil {
		return "", err
	} else {
		return authID, nil
	}
}

func (c *AuthCosigner) NewAuthcode(authID string) (string, error) {
	return c.AuthStateStore.CreateAuthcode(authID)
}

func (c *AuthCosigner) RedeemAuthcode(sig []byte) ([]byte, error) {
	msg, err := jws.Parse(sig)
	if err != nil {
		return nil, fmt.Errorf("failed to parse sig: %w", err)
	}
	if len(msg.Signatures()) != 1 {
		return nil, fmt.Errorf("expected one signature, received %d", len(msg.Signatures()))
	}
	var authcode string
	if err := msg.Signatures()[0].ProtectedHeaders().Get("ra", &authcode); err != nil {
		return nil, fmt.Errorf("missing authcode in ra protected header: %w", err)
	}

	// We need redemption to be inside of our mutexes to ensure the same authcode can't be redeemed if requested at the same moment
	if authState, authID, err := c.AuthStateStore.RedeemAuthcode(authcode); err != nil {
		return nil, err
	} else {
		pkt := authState.Pkt
		_, err := pkt.VerifySignedMessage(sig) // We check this after redeeming the authcode, so can't try the same correct authcode twice
		if err != nil {
			return nil, fmt.Errorf("error verifying sig: %w", err)
		}
		return c.IssueSignature(pkt, authState, authID)
	}
}

func (c *AuthCosigner) IssueSignature(pkt *pktoken.PKToken, authState AuthState, authID string) ([]byte, error) {

	protected := pktoken.CosignerClaims{
		Issuer:      c.Issuer,
		KeyID:       c.KeyID,
		Algorithm:   c.Alg,
		AuthID:      authID,
		AuthTime:    time.Now().Unix(),
		IssuedAt:    time.Now().Unix(),
		Expiration:  time.Now().Add(time.Hour).Unix(),
		RedirectURI: authState.RedirectURI,
		Nonce:       authState.Nonce,
		Typ:         string(pktoken.COS),
	}

	// Now that our mfa has authenticated the user, we can add our signature
	return c.Cosign(pkt, protected)
}
