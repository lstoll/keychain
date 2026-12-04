//go:build darwin

package keychain

import (
	"bytes"
	"crypto"
	"crypto/mlkem"
	"fmt"
	"runtime"

	"lds.li/keychain/internal/corefoundation"
	"lds.li/keychain/internal/security"
)

// SecureEnclaveKEMAlgorithm selects a hardware-backed key encapsulation
// mechanism. The zero value is not an algorithm: callers must choose one
// explicitly.
type SecureEnclaveKEMAlgorithm int

const (
	// SecureEnclaveMLKEM768 is ML-KEM-768.
	SecureEnclaveMLKEM768 SecureEnclaveKEMAlgorithm = iota + 1
	// SecureEnclaveMLKEM1024 is ML-KEM-1024, the parameter set CNSA 2.0
	// requires.
	SecureEnclaveMLKEM1024
)

func (a SecureEnclaveKEMAlgorithm) String() string {
	switch a {
	case SecureEnclaveMLKEM768:
		return "ML-KEM-768"
	case SecureEnclaveMLKEM1024:
		return "ML-KEM-1024"
	}
	return fmt.Sprintf("SecureEnclaveKEMAlgorithm(%d)", int(a))
}

func (a SecureEnclaveKEMAlgorithm) parameterSet() int {
	if a == SecureEnclaveMLKEM1024 {
		return 1024
	}
	return 768
}

func (a SecureEnclaveKEMAlgorithm) ciphertextSize() int {
	if a == SecureEnclaveMLKEM1024 {
		return mlkem.CiphertextSize1024
	}
	return mlkem.CiphertextSize768
}

// SecureEnclaveDecapsulationKey is a device-bound ML-KEM decapsulation key.
// The private key never leaves the Secure Enclave. Like [SecureEnclaveKey], it
// is not stored in a keychain and is persisted with DataRepresentation, which
// relies on the private kSecAttrTokenOID attribute. The zero value is not usable.
//
// It implements [crypto.Decapsulator], so it can be used with crypto/hpke via
// hpke.NewMLKEMPrivateKey. Encapsulation only needs the public key, and is done
// in software by the crypto/mlkem key returned from Encapsulator.
type SecureEnclaveDecapsulationKey struct {
	key       security.Key
	pub       crypto.Encapsulator // *mlkem.EncapsulationKey768 or *mlkem.EncapsulationKey1024
	algorithm SecureEnclaveKEMAlgorithm
	data      []byte
}

var _ crypto.Decapsulator = (*SecureEnclaveDecapsulationKey)(nil)

// SecureEnclaveKEMKeyOptions configures a new decapsulation key.
type SecureEnclaveKEMKeyOptions struct {
	// Algorithm is required; there is no default.
	Algorithm SecureEnclaveKEMAlgorithm
	// AccessControl has the same defaults and constraints as
	// SecureEnclaveKeyOptions.AccessControl. Any presence requirement applies
	// to each decapsulation.
	AccessControl *AccessControl
	// AuthContext supplies an LAContext for authentication.
	AuthContext *AuthContext
}

// CreateSecureEnclaveDecapsulationKey generates an ML-KEM key in the Secure
// Enclave without creating a keychain item. It returns an error wrapping
// [ErrUnsupportedAlgorithm] when the OS or hardware lacks ML-KEM support.
// Save DataRepresentation to load the key in another process.
func CreateSecureEnclaveDecapsulationKey(options SecureEnclaveKEMKeyOptions) (*SecureEnclaveDecapsulationKey, error) {
	switch options.Algorithm {
	case SecureEnclaveMLKEM768, SecureEnclaveMLKEM1024:
	case 0:
		return nil, fmt.Errorf("no Secure Enclave KEM algorithm chosen: set SecureEnclaveKEMKeyOptions.Algorithm")
	default:
		return nil, fmt.Errorf("unknown Secure Enclave KEM algorithm %v", options.Algorithm)
	}
	cf, err := corefoundation.Get()
	if err != nil {
		return nil, err
	}
	sec, err := security.Get()
	if err != nil {
		return nil, err
	}
	if !sec.SupportsMLKEM(options.Algorithm.parameterSet()) {
		return nil, fmt.Errorf("%w: %v requires OS support", ErrUnsupportedAlgorithm, options.Algorithm)
	}
	size := sec.AttrKeySizeMLKEM768
	if options.Algorithm == SecureEnclaveMLKEM1024 {
		size = sec.AttrKeySizeMLKEM1024
	}
	key, err := createSecureEnclaveNativeKey(cf, sec, sec.AttrKeyTypeMLKEM, corefoundation.TypeRef(size), options.AccessControl, options.AuthContext)
	if err != nil {
		if isUnimplemented(err) {
			return nil, fmt.Errorf("%w: %w", ErrUnsupportedAlgorithm, normalizeNativeError(err))
		}
		return nil, secureEnclaveCreateError(err)
	}
	if !key.IsOperationSupported(security.OperationDecapsulate, sec.KeyAlgorithmKEMMLKEM) {
		return nil, fmt.Errorf("%w: key does not support ML-KEM decapsulation", ErrUnsupportedAlgorithm)
	}
	return newSecureEnclaveDecapsulationKey(cf, sec, key)
}

// LoadSecureEnclaveDecapsulationKey opens a key from its opaque
// DataRepresentation on the originating device and user account. The
// original access rules remain in effect.
func LoadSecureEnclaveDecapsulationKey(data []byte, options SecureEnclaveLoadOptions) (*SecureEnclaveDecapsulationKey, error) {
	cf, sec, key, err := loadSecureEnclaveNativeKey(data, options)
	if err != nil {
		return nil, err
	}
	return newSecureEnclaveDecapsulationKey(cf, sec, key)
}

func newSecureEnclaveDecapsulationKey(cf *corefoundation.Framework, sec *security.Framework, nativeKey security.Key) (*SecureEnclaveDecapsulationKey, error) {
	info, err := inspectSecureEnclaveKey(cf, sec, nativeKey)
	if err != nil {
		return nil, err
	}
	if !info.isMLKEM(cf, sec) {
		return nil, fmt.Errorf("%w: native key type %q is not ML-KEM; use LoadSecureEnclaveKey for signing keys", ErrUnsupportedAlgorithm, info.keyType)
	}
	var pub crypto.Encapsulator
	var algorithm SecureEnclaveKEMAlgorithm
	switch info.size {
	case 768:
		algorithm = SecureEnclaveMLKEM768
		pub, err = mlkem.NewEncapsulationKey768(info.pub)
	case 1024:
		algorithm = SecureEnclaveMLKEM1024
		pub, err = mlkem.NewEncapsulationKey1024(info.pub)
	default:
		return nil, fmt.Errorf("%w: ML-KEM parameter set %d", ErrUnsupportedAlgorithm, info.size)
	}
	if err != nil {
		return nil, fmt.Errorf("parsing Secure Enclave public key: %w", err)
	}
	return &SecureEnclaveDecapsulationKey{key: nativeKey, pub: pub, algorithm: algorithm, data: info.data}, nil
}

// Encapsulator returns the public key, an *mlkem.EncapsulationKey768 or
// *mlkem.EncapsulationKey1024. It returns nil for an uninitialized key.
func (k *SecureEnclaveDecapsulationKey) Encapsulator() crypto.Encapsulator {
	if k == nil {
		return nil
	}
	return k.pub
}

// Decapsulate recovers the 32-byte shared key from ciphertext in the Secure
// Enclave. Per ML-KEM, a corrupted ciphertext of the right length yields an
// unrelated shared key rather than an error.
func (k *SecureEnclaveDecapsulationKey) Decapsulate(ciphertext []byte) ([]byte, error) {
	if k == nil || k.pub == nil {
		return nil, fmt.Errorf("uninitialized Secure Enclave key")
	}
	defer runtime.KeepAlive(k)
	if want := k.algorithm.ciphertextSize(); len(ciphertext) != want {
		return nil, fmt.Errorf("invalid %v ciphertext length: got %d, want %d", k.algorithm, len(ciphertext), want)
	}
	shared, err := k.key.Decapsulate(ciphertext)
	if err != nil {
		return nil, fmt.Errorf("decapsulating with Secure Enclave key: %w", normalizeNativeError(err))
	}
	if len(shared) != mlkem.SharedKeySize {
		return nil, fmt.Errorf("unexpected ML-KEM shared key length %d", len(shared))
	}
	return shared, nil
}

// DataRepresentation returns a copy of the opaque blob needed to reload this
// key, with the same caveats as [SecureEnclaveKey.DataRepresentation].
func (k *SecureEnclaveDecapsulationKey) DataRepresentation() []byte {
	if k == nil {
		return nil
	}
	return bytes.Clone(k.data)
}

// Algorithm reports the key's ML-KEM parameter set. A nil key returns the
// zero value, which is not an algorithm.
func (k *SecureEnclaveDecapsulationKey) Algorithm() SecureEnclaveKEMAlgorithm {
	if k == nil {
		return 0
	}
	return k.algorithm
}
