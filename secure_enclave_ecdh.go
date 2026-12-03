//go:build darwin

package keychain

import (
	"bytes"
	"crypto/ecdh"
	"fmt"
	"runtime"

	"lds.li/keychain/internal/corefoundation"
	"lds.li/keychain/internal/security"
)

// SecureEnclaveECDHKey is a device-bound P-256 key-agreement key. The private
// key never leaves the Secure Enclave. Like [SecureEnclaveKey], it is not stored
// in a keychain and is persisted with DataRepresentation, which relies on the
// private kSecAttrTokenOID attribute. The zero value is not usable.
//
// It implements [ecdh.KeyExchanger], so it can be used with crypto/hpke via
// hpke.NewDHKEMPrivateKey, or with a [SecureEnclaveDecapsulationKey] in
// hpke.NewHybridPrivateKey for MLKEM768-P256.
//
// Keep key-agreement and signing keys separate: the underlying native key
// can do both, and LoadSecureEnclaveKey will accept a P-256 key-agreement
// blob, but using one key for both purposes is not recommended.
type SecureEnclaveECDHKey struct {
	cf   *corefoundation.Framework
	sec  *security.Framework
	key  security.Key
	pub  *ecdh.PublicKey
	data []byte
}

var _ ecdh.KeyExchanger = (*SecureEnclaveECDHKey)(nil)

// SecureEnclaveECDHKeyOptions configures a new key-agreement key.
type SecureEnclaveECDHKeyOptions struct {
	// AccessControl has the same defaults and constraints as
	// SecureEnclaveKeyOptions.AccessControl. Any presence requirement applies
	// to each key exchange.
	AccessControl *AccessControl
	// AuthContext supplies an LAContext for authentication.
	AuthContext *AuthContext
}

// CreateSecureEnclaveECDHKey generates a P-256 key in the Secure Enclave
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
	size := corefoundation.TypeRef(cf.NumberFromInt(256))
	if size == 0 {
		return nil, fmt.Errorf("creating key size number")
	}
	defer cf.Release(size)
	key, err := createSecureEnclaveNativeKey(cf, sec, sec.AttrKeyTypeECSECPrimeRandom, size, options.AccessControl, options.AuthContext)
	if err != nil {
		return nil, secureEnclaveCreateError(err)
	}
	return newSecureEnclaveECDHKey(cf, sec, key)
}

// LoadSecureEnclaveECDHKey opens a P-256 key from its opaque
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
	if info.keyType != cf.CFStringToString(sec.AttrKeyTypeECSECPrimeRandom) || (info.size != 0 && info.size != 256) {
		return nil, fmt.Errorf("%w: native key type %q (size %d) is not P-256", ErrUnsupportedAlgorithm, info.keyType, info.size)
	}
	if !nativeKey.IsOperationSupported(security.OperationKeyExchange, sec.KeyAlgorithmECDHKeyExchangeStandard) {
		return nil, fmt.Errorf("%w: key does not support ECDH", ErrUnsupportedAlgorithm)
	}
	pub, err := ecdh.P256().NewPublicKey(info.pub)
	if err != nil {
		return nil, fmt.Errorf("parsing Secure Enclave public key: %w", err)
	}
	return &SecureEnclaveECDHKey{cf: cf, sec: sec, key: nativeKey, pub: pub, data: info.data}, nil
}

// PublicKey returns the P-256 public key, or nil for an uninitialized key.
func (k *SecureEnclaveECDHKey) PublicKey() *ecdh.PublicKey {
	if k == nil {
		return nil
	}
	return k.pub
}

// Curve returns ecdh.P256.
func (k *SecureEnclaveECDHKey) Curve() ecdh.Curve {
	return ecdh.P256()
}

// ECDH performs P-256 ECDH in the Secure Enclave and returns the shared
// secret, the x-coordinate of the shared point, as crypto/ecdh does.
func (k *SecureEnclaveECDHKey) ECDH(remote *ecdh.PublicKey) ([]byte, error) {
	if k == nil || k.pub == nil {
		return nil, fmt.Errorf("uninitialized Secure Enclave key")
	}
	if remote == nil || remote.Curve() != ecdh.P256() {
		return nil, fmt.Errorf("ECDH requires a P-256 public key")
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
	if len(shared) != 32 {
		return nil, fmt.Errorf("unexpected P-256 ECDH shared secret length %d", len(shared))
	}
	return shared, nil
}

// nativePublicKey imports an uncompressed P-256 point as a SecKey.
func (k *SecureEnclaveECDHKey) nativePublicKey(point []byte) (security.Key, error) {
	data := k.cf.BytesToCFData(point)
	if data == 0 {
		return security.Key{}, fmt.Errorf("creating peer public key data")
	}
	defer k.cf.Release(corefoundation.TypeRef(data))
	attrs, err := k.cf.MapToCFDictionary(map[corefoundation.TypeRef]corefoundation.TypeRef{
		corefoundation.TypeRef(k.sec.AttrKeyType):  corefoundation.TypeRef(k.sec.AttrKeyTypeECSECPrimeRandom),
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
