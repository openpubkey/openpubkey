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
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/lestrrat-go/jwx/v3/jwa"
	"github.com/lestrrat-go/jwx/v3/jwk"
	"github.com/lestrrat-go/jwx/v3/jws"
	"github.com/openpubkey/openpubkey/discover"
	"github.com/openpubkey/openpubkey/gq"
	"github.com/openpubkey/openpubkey/internal/jwx"
	"github.com/openpubkey/openpubkey/jose"
	"github.com/openpubkey/openpubkey/oidc"
	"github.com/openpubkey/openpubkey/pktoken/clientinstance"
	"github.com/openpubkey/openpubkey/util"
)

const AudPrefixForGQCommitment = "OPENPUBKEY-PKTOKEN:"

type DefaultProviderVerifier struct {
	issuer     string
	commitType CommitType
	options    ProviderVerifierOpts
}

type ProviderVerifierOpts struct {
	// If ClientID is specified, then verification will require that the ClientID
	// be present in the audience ("aud") claim of the PK token payload
	ClientID string
	// Describes the place where the cicHash is committed to in the the ID token.
	// For instance the nonce payload claim name where the cicHash was stored during issuance
	CommitType CommitType
	// Specifies whether to skip the Client ID check, defaults to false
	SkipClientIDCheck bool
	// Custom function for discovering public key of Provider
	DiscoverPublicKey *discover.PublicKeyFinder
	// Only allows GQ signatures, a provider signature under any other algorithm
	// is seen as an error
	GQOnly bool
	// GQAudiencePrefix is the required prefix for the audience claim in GQ commitments.
	// If empty (not set), defaults to AudPrefixForGQCommitment ("OPENPUBKEY-PKTOKEN:").
	// Set to a custom value to use a different prefix.
	GQAudiencePrefix string
	// AudClaimPrefix optionally requires the aud to be this prefix followed by
	// the cicHash. Only valid with AUD_CLAIM. See RFC 8725 Section 3.12.
	AudClaimPrefix string
}

// Creates a new ProviderVerifier with required fields
//
// issuer: Is the OpenID provider issuer as seen in ID token e.g. "https://accounts.google.com"
// commitmentClaim: the ID token payload claim name where the cicHash was stored during issuance
func NewProviderVerifier(issuer string, options ProviderVerifierOpts) *DefaultProviderVerifier {
	v := &DefaultProviderVerifier{
		issuer:     issuer,
		commitType: options.CommitType,
		options:    options,
	}

	// If no custom DiscoverPublicKey function is set, set default
	if v.options.DiscoverPublicKey == nil {
		v.options.DiscoverPublicKey = discover.DefaultPubkeyFinder()
	}

	// Initialize GQ audience prefix with default if not set
	if v.options.GQAudiencePrefix == "" {
		v.options.GQAudiencePrefix = AudPrefixForGQCommitment
	}

	return v
}

func (v *DefaultProviderVerifier) Issuer() string {
	return v.issuer
}

func (v *DefaultProviderVerifier) VerifyIDToken(ctx context.Context, idToken []byte, cic *clientinstance.Claims) error {
	// Sanity check that if GQCommitment is enabled then the other options
	// are set correctly for doing GQ commitment verification. The intention is
	// to catch misconfigurations early and provide meaningful error messages.
	if v.options.CommitType.GQCommitment {
		if !v.options.GQOnly {
			return fmt.Errorf("GQCommitment requires that GQOnly is true, but GQOnly is (%t)", v.options.GQOnly)
		}
		if v.commitType.Claim != "" {
			return fmt.Errorf("GQCommitment requires that commitmentClaim is empty but commitmentClaim is (%s)", v.commitType.Claim)
		}
		if !v.options.SkipClientIDCheck {
			// When we bind the commitment to the ID Token using GQ Signatures,
			// We require that the audience is prefixed with
			// "OPENPUBKEY-PKTOKEN:". Thus, the audience can't be the client-id
			// If you are hitting this error of set SkipClientIDCheck to true
			return fmt.Errorf("GQCommitment requires that audience (aud) is not set to client-id")
		}
	} else {
		// If GQAudiencePrefix is set but this isn't a GQ ProviderVerifier, fail
		if v.options.GQAudiencePrefix != "" && v.options.GQAudiencePrefix != AudPrefixForGQCommitment {
			return fmt.Errorf("GQAudiencePrefix is set but CommitType does not use GQCommitment")
		}
	}

	if v.options.AudClaimPrefix != "" && v.commitType != CommitTypesEnum.AUD_CLAIM {
		return fmt.Errorf("AudClaimPrefix is set but CommitType is not AUD_CLAIM")
	}

	idt, err := oidc.NewJwt(idToken)
	if err != nil {
		return err
	}

	// Check whether Audience claim matches provided Client ID
	// No error is thrown if option is set to skip client ID check
	if err := verifyAudience(idt, v.options.ClientID); err != nil && !v.options.SkipClientIDCheck {
		return err
	}

	algStr := idt.GetSignature().GetProtectedClaims().Alg
	if algStr == "" {
		return fmt.Errorf("provider algorithm type missing")
	}
	if algStr != jose.GQ256 && v.options.GQOnly {
		return fmt.Errorf("non-GQ signatures are not supported")
	}

	switch algStr {
	case jose.GQ256:
		// GQ signatures need special handling (extract original headers, etc.)
		if err := v.verifyGQSig(ctx, idt); err != nil {
			return fmt.Errorf("error verifying OP GQ signature on PK Token: %w", err)
		}
	default:
		// Generic verification for RS256, ES256, EdDSA, and future algorithms
		if err := v.verifySignature(ctx, idToken, algStr); err != nil {
			return err
		}
	}

	if err := v.verifyCommitment(idt, cic); err != nil {
		return err
	}

	return nil
}

// verifySignature verifies a non-GQ ID token signature. If a cached key fails,
// for instance because the OP rotated its keys, it tries again with a fresh JWKS.
func (v *DefaultProviderVerifier) verifySignature(ctx context.Context, idToken []byte, algStr jose.KeyAlgorithm) error {
	// Since jwx v3.1 the registered EdDSA is marked deprecated, so
	// jwa.NewSignatureAlgorithm("EdDSA") no longer equals jwa.EdDSA() and
	// would fail the switch in verifyIDTokenSig. Only construct a value for
	// names jwx does not know (the gq package registers GQ256).
	alg, known := jwa.LookupSignatureAlgorithm(algStr)
	if !known {
		alg = jwa.NewSignatureAlgorithm(algStr)
	}
	wasCached, err := v.verifyIDTokenSig(ctx, idToken, alg, true)
	if err != nil && wasCached {
		_, err = v.verifyIDTokenSig(ctx, idToken, alg, false)
	}
	return err
}

// verifyIDTokenSig verifies a non-GQ ID token signature.  Returns a bool indicating
// whether the key it used to attempt verification came from a cache (true) or was
// freshly retrieved from the provider (false), and the error (if any) that occurred
// during verification.
func (v *DefaultProviderVerifier) verifyIDTokenSig(ctx context.Context, idToken []byte, alg jwa.SignatureAlgorithm, mayUseCache bool) (bool, error) {
	pubKeyRecord, err := v.providerPublicKey(ctx, idToken, mayUseCache)
	if err != nil {
		return pubKeyRecord.WasCached, fmt.Errorf("failed to get OP public key: %w", err)
	}

	// Validate that key type matches the algorithm in the token
	switch alg {
	case jwa.RS256(), jwa.PS256():
		if _, ok := pubKeyRecord.PublicKey.(*rsa.PublicKey); !ok {
			return pubKeyRecord.WasCached, fmt.Errorf("algorithm %s requires RSA key, got %T", alg, pubKeyRecord.PublicKey)
		}
	case jwa.ES256():
		if _, ok := pubKeyRecord.PublicKey.(*ecdsa.PublicKey); !ok {
			return pubKeyRecord.WasCached, fmt.Errorf("algorithm %s requires ECDSA key, got %T", alg, pubKeyRecord.PublicKey)
		}
	case jwa.EdDSA(), jwa.EdDSAEd25519():
		if _, ok := pubKeyRecord.PublicKey.(ed25519.PublicKey); !ok {
			return pubKeyRecord.WasCached, fmt.Errorf("algorithm %s requires Ed25519 key, got %T", alg, pubKeyRecord.PublicKey)
		}
	default:
		// we always return wasCached as false here, since an unsupported algorithm is always a hard fail
		return false, fmt.Errorf("unsupported signature algorithm %s", alg)
	}

	// jws.Verify handles all algorithms generically
	if _, err := jws.Verify(idToken, jws.WithKey(alg, pubKeyRecord.PublicKey)); err != nil {
		return pubKeyRecord.WasCached, fmt.Errorf("signature verification failed: %w", err)
	}
	return pubKeyRecord.WasCached, nil
}

// This function takes in an OIDC Provider created ID token or GQ-signed modification of one and returns
// the associated public key
func (v *DefaultProviderVerifier) providerPublicKey(ctx context.Context, idToken []byte, mayUseCache bool) (*discover.PublicKeyRecord, error) {
	return v.options.DiscoverPublicKey.ByToken(ctx, v.Issuer(), idToken, mayUseCache)
}

func (v *DefaultProviderVerifier) verifyCommitment(idt *oidc.Jwt, cic *clientinstance.Claims) error {
	var claims map[string]any
	payload, err := util.Base64DecodeForJWT([]byte(idt.GetPayload()))
	if err != nil {
		return err
	}
	if err := json.Unmarshal(payload, &claims); err != nil {
		return err
	}

	idtTyp := idt.GetSignature().GetProtectedClaims().Type
	if idtTyp == KEYBOUND_TYP && v.commitType != CommitTypesEnum.KEY_BOUND {
		return fmt.Errorf("expected commitment type %v but got key-bound ID token (typ=%v)", v.commitType.Claim, idtTyp)
	}
	if idtTyp != KEYBOUND_TYP && v.commitType == CommitTypesEnum.KEY_BOUND {
		return fmt.Errorf("expected key-bound ID token (typ=%v) but got ID Token (typ=%v)", KEYBOUND_TYP, idtTyp)
	}

	expectedCommitment, err := cic.Hash()
	if err != nil {
		return err
	}

	var commitment any
	var commitmentFound bool
	if v.options.CommitType.GQCommitment {
		aud, ok := claims["aud"]
		if !ok {
			return fmt.Errorf("require audience claim prefix missing in PK Token's GQCommitment")
		}
		audStr, ok := aud.(string)
		if !ok {
			return fmt.Errorf("audience claim in PK Token's GQCommitment must be a string, got %T", aud)
		}

		// To prevent attacks where a attacker takes someone else's ID Token
		// and turns it into a PK Token using a GQCommitment, we require that
		// all GQ commitments explicitly signal they want to be used as
		// PK Tokens. To signal this, they prefix the audience (aud)
		// claim with a configured prefix (default: "OPENPUBKEY-PKTOKEN:").
		// We reject all GQ commitment PK Tokens that don't have this prefix
		// in the aud claim.
		if _, ok := strings.CutPrefix(audStr, v.options.GQAudiencePrefix); !ok {
			return fmt.Errorf("audience claim in PK Token's GQCommitment must be prefixed by (%s), got (%s) instead",
				v.options.GQAudiencePrefix, audStr)
		}

		// Get the commitment from the GQ signed protected header claim "cic" in the ID Token
		commitment = idt.GetSignature().GetProtectedClaims().CIC
		if commitment == "" {
			return fmt.Errorf("missing GQ commitment")
		}
	} else if v.options.CommitType == CommitTypesEnum.KEY_BOUND {
		if idt.GetClaims().Cnf == nil {
			return fmt.Errorf("expected key-bound ID token but cnf claim is missing")
		}
		if len(idt.GetClaims().Cnf.Jwk) == 0 {
			return fmt.Errorf("expected key-bound ID token but cnf claim does not contain a jwk")
		}

		cicJwk, err := jwk.PublicKeyOf(cic.PublicKey())
		if err != nil {
			return fmt.Errorf("error converting CIC public key to JWK: %w", err)
		}
		jwaAlg, ok := jwx.FromJoseAlgorithm(cic.KeyAlgorithm())
		if ok {
			if err := cicJwk.Set(jwk.AlgorithmKey, jwaAlg); err != nil {
				return fmt.Errorf("error setting algorithm on CIC JWK: %w", err)
			}
		}
		// Compare JKTs rather than exact values as OPs may strip non-required claims from the CNF JWK
		cnfJkt, err := oidc.CnfThumbprint(idt.GetClaims().Cnf)
		if err != nil {
			return fmt.Errorf("error computing thumbprint (JKT) for CNF JWK: %w", err)
		}
		cicJkt, err := cicJwk.Thumbprint(crypto.SHA256)
		if err != nil {
			return fmt.Errorf("error computing thumbprint (JKT) for CIC JWK: %w", err)
		}
		if bytes.Equal(cnfJkt, cicJkt) {
			return nil
		}

		return fmt.Errorf("jwk thumbprint in cnf claim does not match public key in CIC, got %x, expected %x", cnfJkt, cicJkt)
	} else {
		if v.commitType.Claim == "" {
			return fmt.Errorf("verifier configured with empty commitment claim")
		}

		commitment, commitmentFound = claims[v.commitType.Claim]
		if !commitmentFound {
			return fmt.Errorf("missing commitment claim %s", v.commitType.Claim)
		}

		if v.options.AudClaimPrefix != "" {
			audStr, ok := commitment.(string)
			if !ok {
				return fmt.Errorf("audience claim must be a string when AudClaimPrefix is set, got %T", commitment)
			}
			rest, found := strings.CutPrefix(audStr, v.options.AudClaimPrefix)
			if !found {
				return fmt.Errorf("audience claim must be prefixed by (%s), got (%s) instead",
					v.options.AudClaimPrefix, audStr)
			}
			commitment = rest
		}
	}

	if commitment != string(expectedCommitment) {
		return fmt.Errorf("commitment claim doesn't match, got %q, expected %s", commitment, string(expectedCommitment))
	}
	return nil
}

// verifyGQSig verifies the signature of a PK token with a GQ signature. The
// parameter issuer should be the issuer of the ProviderVerifier not the
// issuer of the PK Token
func (v *DefaultProviderVerifier) verifyGQSig(ctx context.Context, idt *oidc.Jwt) error {
	algStr := idt.GetSignature().GetProtectedClaims().Alg
	if algStr == "" {
		return fmt.Errorf("missing provider algorithm header")
	}
	if algStr != jose.GQ256 {
		return fmt.Errorf("signature is not of type GQ")
	}

	origHeaders, err := originalTokenHeaders(idt.GetRaw())
	if err != nil {
		return fmt.Errorf("malformed ID Token headers: %w", err)
	}

	origAlg, ok := origHeaders.Algorithm()
	if !ok {
		return fmt.Errorf("missing algorithm in original headers")
	}
	if origAlg != jwa.RS256() {
		return fmt.Errorf("expected original headers to contain RS256 alg, got %s", origAlg)
	}

	if idt.GetClaims().Issuer == "" {
		return fmt.Errorf("missing issuer in payload: %s", idt.GetPayload())
	}
	if idt.GetClaims().Issuer != v.issuer {
		return fmt.Errorf("issuer of ID Token (%s) doesn't match expected issuer (%s)", idt.GetClaims().Issuer, v.issuer)
	}

	// try first allowing the issuer's JWT to come from the cache
	if wasCached, err := v.verifyGQSigAgainstIssuer(ctx, idt, true); err != nil {
		if !wasCached {
			// failed to verify with a fresh JWK - this is a definite failure
			return err
		}
		// failed to verify with a cached JWK, try again without cache
		if _, err := v.verifyGQSigAgainstIssuer(ctx, idt, false); err != nil {
			return err
		}

	}
	return nil
}

func (v *DefaultProviderVerifier) verifyGQSigAgainstIssuer(ctx context.Context, idt *oidc.Jwt, mayUseCache bool) (bool, error) {
	publicKeyRecord, err := v.options.DiscoverPublicKey.ByToken(ctx, v.Issuer(), idt.GetRaw(), mayUseCache)
	if err != nil {
		return publicKeyRecord.WasCached, fmt.Errorf("failed to get provider public key: %w", err)
	}

	rsaKey, ok := publicKeyRecord.PublicKey.(*rsa.PublicKey)
	if !ok {
		return publicKeyRecord.WasCached, fmt.Errorf("jwk is not an RSA key")
	}
	ok, err = gq.GQ256VerifyJWT(rsaKey, idt.GetRaw())
	if err != nil {
		return publicKeyRecord.WasCached, err
	}
	if !ok {
		return publicKeyRecord.WasCached, fmt.Errorf("error verifying OP GQ signature on PK Token (ID Token invalid)")
	}
	return publicKeyRecord.WasCached, nil
}

func originalTokenHeaders(token []byte) (jws.Headers, error) {
	origHeadersB64, err := gq.OriginalJWTHeaders(token)
	if err != nil {
		return nil, fmt.Errorf("malformatted PK token headers: %w", err)
	}

	origHeaders, err := util.Base64DecodeForJWT(origHeadersB64)
	if err != nil {
		return nil, fmt.Errorf("error decoding original token headers: %w", err)
	}

	headers := jws.NewHeaders()
	err = json.Unmarshal(origHeaders, &headers)
	if err != nil {
		return nil, fmt.Errorf("error parsing segment: %w", err)
	}

	return headers, nil
}

func verifyAudience(idt *oidc.Jwt, clientID string) error {

	if idt.GetClaims().Audience == "" {
		return fmt.Errorf("missing audience claim")
	}

	for _, audience := range strings.Split(idt.GetClaims().Audience, ",") {
		if audience == clientID {
			return nil
		}
	}
	return fmt.Errorf("audience does not contain clientID %s, aud = %v", clientID, idt.GetClaims().Audience)
}
