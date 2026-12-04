//go:build darwin

package keychain

import (
	"bytes"
	"crypto/ecdh"
	"crypto/elliptic"
	"crypto/subtle"
	"fmt"
	"runtime"

	"lds.li/keychain/internal/corefoundation"
	"lds.li/keychain/internal/security"
)

// SecureEnclaveECDHKey is a device-bound P-256, P-384 or X25519 key-agreement key. The private
// key never leaves the Secure Enclave. Like [SecureEnclaveKey], it is not stored
// in a keychain and is persisted with DataRepresentation, which relies on the
// private kSecAttrTokenOID attribute. The zero value is not usable.
//
// It implements [ecdh.KeyExchanger], so it can be used with crypto/hpke via
// hpke.NewDHKEMPrivateKey, or with a [SecureEnclaveDecapsulationKey] in
// hpke.NewHybridPrivateKey for MLKEM768-P256, MLKEM1024-P384 or
// MLKEM768-X25519 (X-Wing).
//
// P-256 and X25519 keys are deprecated for use on their own: 256-bit
// elliptic curves may be significantly weaker than expected (see the NSA
// advisory of December 2026). They remain appropriate as the classical half
// of an ML-KEM hybrid, whose security rests on ML-KEM. For plain ECDH, use
// P-384 as an interim choice, and move to ML-KEM.
//
// Keep key-agreement and signing keys separate: the underlying native key
// can do both, and LoadSecureEnclaveKey will accept a key-agreement
// blob, but using one key for both purposes is not recommended.
type SecureEnclaveECDHKey struct {
	cf    *corefoundation.Framework
	sec   *security.Framework
	key   security.Key
	curve ecdh.Curve
	pub   *ecdh.PublicKey
	data  []byte
}

var _ ecdh.KeyExchanger = (*SecureEnclaveECDHKey)(nil)

// SecureEnclaveECDHKeyOptions configures a new key-agreement key.
type SecureEnclaveECDHKeyOptions struct {
	// Curve is required: ecdh.P384, ecdh.P256 or ecdh.X25519. P-256 and
	// X25519 are deprecated except as the classical half of an ML-KEM hybrid;
	// see [SecureEnclaveECDHKey]. P-384 and X25519 are not documented for the
	// Secure Enclave but are supported by current hardware; where they are
	// not, creation fails with ErrUnsupportedAlgorithm.
	Curve ecdh.Curve
	// AccessControl has the same defaults and constraints as
	// SecureEnclaveKeyOptions.AccessControl. Any presence requirement applies
	// to each key exchange.
	AccessControl *AccessControl
	// AuthContext supplies an LAContext for authentication.
	AuthContext *AuthContext
}

// CreateSecureEnclaveECDHKey generates a key-agreement key in the Secure Enclave
// without creating a keychain item. Save DataRepresentation to load the key in
// another process.
func CreateSecureEnclaveECDHKey(options SecureEnclaveECDHKeyOptions) (*SecureEnclaveECDHKey, error) {
	cf, err := corefoundation.Get()
	if err != nil {
		return nil, err
	}
	sec, err := security.Get()
	if err != nil {
		return nil, err
	}
	keyType := sec.AttrKeyTypeECSECPrimeRandom
	var bits int64
	switch options.Curve {
	case nil:
		return nil, fmt.Errorf("no Secure Enclave ECDH curve chosen: set SecureEnclaveECDHKeyOptions.Curve")
	case ecdh.P256():
		bits = 256
	case ecdh.P384():
		bits = 384
	case ecdh.X25519():
		if !sec.SupportsX25519() {
			return nil, fmt.Errorf("%w: X25519 requires OS support", ErrUnsupportedAlgorithm)
		}
		keyType = sec.AttrKeyTypeX25519
	default:
		return nil, fmt.Errorf("unsupported Secure Enclave ECDH curve %v", options.Curve)
	}
	var size corefoundation.TypeRef
	if bits != 0 {
		size = corefoundation.TypeRef(cf.NumberFromInt(bits))
		if size == 0 {
			return nil, fmt.Errorf("creating key size number")
		}
		defer cf.Release(size)
	}
	key, err := createSecureEnclaveNativeKey(cf, sec, keyType, size, options.AccessControl, options.AuthContext)
	if err != nil {
		if bits != 256 {
			name := "P-384"
			if bits == 0 {
				name = "X25519"
			}
			return nil, undocumentedKeyCreateError(name, err)
		}
		return nil, secureEnclaveCreateError(err)
	}
	return newSecureEnclaveECDHKey(cf, sec, key)
}

// LoadSecureEnclaveECDHKey opens a key-agreement key from its opaque
// DataRepresentation on the originating device and user account. The original
// access rules remain in effect.
func LoadSecureEnclaveECDHKey(data []byte, options SecureEnclaveLoadOptions) (*SecureEnclaveECDHKey, error) {
	cf, sec, key, err := loadSecureEnclaveNativeKey(data, options)
	if err != nil {
		return nil, err
	}
	return newSecureEnclaveECDHKey(cf, sec, key)
}

func newSecureEnclaveECDHKey(cf *corefoundation.Framework, sec *security.Framework, nativeKey security.Key) (*SecureEnclaveECDHKey, error) {
	info, err := inspectSecureEnclaveKey(cf, sec, nativeKey)
	if err != nil {
		return nil, err
	}
	var curve ecdh.Curve
	switch {
	case info.isType(cf, sec.AttrKeyTypeECSECPrimeRandom):
		ec, err := info.ecCurve()
		if err != nil {
			return nil, err
		}
		curve = ecdh.P256()
		if ec == elliptic.P384() {
			curve = ecdh.P384()
		}
	case info.isType(cf, sec.AttrKeyTypeX25519):
		curve = ecdh.X25519()
	default:
		return nil, fmt.Errorf("%w: native key type %q is not a key-agreement type", ErrUnsupportedAlgorithm, info.keyType)
	}
	if !nativeKey.IsOperationSupported(security.OperationKeyExchange, sec.KeyAlgorithmECDHKeyExchangeStandard) {
		return nil, fmt.Errorf("%w: key does not support ECDH", ErrUnsupportedAlgorithm)
	}
	pub, err := curve.NewPublicKey(info.pub)
	if err != nil {
		return nil, fmt.Errorf("parsing Secure Enclave public key: %w", err)
	}
	return &SecureEnclaveECDHKey{cf: cf, sec: sec, key: nativeKey, curve: curve, pub: pub, data: info.data}, nil
}

// PublicKey returns the public key, or nil for an uninitialized key.
func (k *SecureEnclaveECDHKey) PublicKey() *ecdh.PublicKey {
	if k == nil {
		return nil
	}
	return k.pub
}

// Curve returns ecdh.P256, ecdh.P384 or ecdh.X25519, or nil for an
// uninitialized key.
func (k *SecureEnclaveECDHKey) Curve() ecdh.Curve {
	if k == nil {
		return nil
	}
	return k.curve
}

// ECDH performs ECDH in the Secure Enclave and returns the shared secret as
// crypto/ecdh does: the x-coordinate of the shared point for NIST curves, or
// the RFC 7748 output for X25519, where an all-zero result is an error.
// remote must be on the key's curve.
func (k *SecureEnclaveECDHKey) ECDH(remote *ecdh.PublicKey) ([]byte, error) {
	if k == nil || k.pub == nil || k.curve == nil {
		return nil, fmt.Errorf("uninitialized Secure Enclave key")
	}
	if remote == nil || remote.Curve() != k.curve {
		return nil, fmt.Errorf("ECDH requires a %v public key", k.curve)
	}
	defer runtime.KeepAlive(k)
	peer, err := k.nativePublicKey(remote.Bytes())
	if err != nil {
		return nil, err
	}
	shared, err := k.key.KeyExchange(peer, k.sec.KeyAlgorithmECDHKeyExchangeStandard)
	if err != nil {
		return nil, fmt.Errorf("ECDH with Secure Enclave key: %w", normalizeNativeError(err))
	}
	want := 32 // P-256 and X25519.
	if k.curve == ecdh.P384() {
		want = 48
	}
	if len(shared) != want {
		return nil, fmt.Errorf("unexpected %v ECDH shared secret length %d, want %d", k.curve, len(shared), want)
	}
	// Match crypto/ecdh, which rejects low-order X25519 peers this way.
	if k.curve == ecdh.X25519() && subtle.ConstantTimeCompare(shared, make([]byte, len(shared))) == 1 {
		return nil, fmt.Errorf("bad X25519 remote ECDH input: low order point")
	}
	return shared, nil
}

// nativePublicKey imports an uncompressed EC point or X25519 key as a SecKey.
func (k *SecureEnclaveECDHKey) nativePublicKey(point []byte) (security.Key, error) {
	data := k.cf.BytesToCFData(point)
	if data == 0 {
		return security.Key{}, fmt.Errorf("creating peer public key data")
	}
	defer k.cf.Release(corefoundation.TypeRef(data))
	attrs, err := k.cf.MapToCFDictionary(map[corefoundation.TypeRef]corefoundation.TypeRef{
		corefoundation.TypeRef(k.sec.AttrKeyType):  corefoundation.TypeRef(k.nativeKeyType()),
		corefoundation.TypeRef(k.sec.AttrKeyClass): corefoundation.TypeRef(k.sec.AttrKeyClassPublic),
	})
	if err != nil {
		return security.Key{}, err
	}
	defer k.cf.Release(corefoundation.TypeRef(attrs))
	peer, err := k.sec.CreateKeyWithData(data, attrs)
	if err != nil {
		return security.Key{}, fmt.Errorf("importing peer public key: %w", normalizeNativeError(err))
	}
	return peer, nil
}

// DataRepresentation returns a copy of the opaque blob needed to reload this
// key, with the same caveats as [SecureEnclaveKey.DataRepresentation].
func (k *SecureEnclaveECDHKey) DataRepresentation() []byte {
	if k == nil {
		return nil
	}
	return bytes.Clone(k.data)
}

func (k *SecureEnclaveECDHKey) nativeKeyType() corefoundation.StringRef {
	if k.curve == ecdh.X25519() {
		return k.sec.AttrKeyTypeX25519
	}
	return k.sec.AttrKeyTypeECSECPrimeRandom
}
