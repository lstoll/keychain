//go:build darwin

package keychain

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"errors"
	"fmt"
	"io"
	"runtime"
	"strconv"

	"lds.li/keychain/internal/corefoundation"
	"lds.li/keychain/internal/security"
)

// SecureEnclaveAlgorithm selects a hardware-backed signing algorithm. The zero
// value is not an algorithm: callers must choose one explicitly.
type SecureEnclaveAlgorithm int

const (
	// SecureEnclaveP256 is ECDSA over NIST P-256.
	//
	// Deprecated: 256-bit elliptic curves may be significantly weaker than
	// expected; see the NSA advisory of December 2026. Use
	// SecureEnclaveMLDSA65 or SecureEnclaveMLDSA87, or SecureEnclaveP384 as an
	// interim choice. P-256 remains for hardware without the alternatives.
	SecureEnclaveP256 SecureEnclaveAlgorithm = iota + 1
	// SecureEnclaveMLDSA65 is ML-DSA-65. It requires Go 1.27 and OS support.
	SecureEnclaveMLDSA65
	// SecureEnclaveMLDSA87 is ML-DSA-87. It requires Go 1.27 and OS support.
	SecureEnclaveMLDSA87
	// SecureEnclaveP384 is ECDSA over NIST P-384. Security.framework documents
	// only P-256 for the Secure Enclave, but current hardware accepts P-384.
	SecureEnclaveP384
	// SecureEnclaveEd25519 is pure Ed25519 (RFC 8032). Like P-384 it is not
	// documented for the Secure Enclave, but current hardware supports it.
	//
	// Deprecated: 256-bit elliptic curves, including Curve25519, may be
	// significantly weaker than expected; see the NSA advisory of December
	// 2026. Use SecureEnclaveMLDSA65 or SecureEnclaveMLDSA87, or
	// SecureEnclaveP384 as an interim choice.
	SecureEnclaveEd25519
)

func (a SecureEnclaveAlgorithm) String() string {
	switch a {
	case SecureEnclaveP256:
		return "P-256"
	case SecureEnclaveMLDSA65:
		return "ML-DSA-65"
	case SecureEnclaveMLDSA87:
		return "ML-DSA-87"
	case SecureEnclaveP384:
		return "P-384"
	case SecureEnclaveEd25519:
		return "Ed25519"
	}
	return fmt.Sprintf("SecureEnclaveAlgorithm(%d)", int(a))
}

// ErrUnsupportedAlgorithm means the requested algorithm is unavailable in this
// build, OS, or hardware. Authentication and other operational failures are distinct.
var ErrUnsupportedAlgorithm = errors.New("unsupported Secure Enclave algorithm")

// SecureEnclaveKey is a device-bound signing key. The private key never
// leaves the Secure Enclave. Keys are not stored in either keychain and do not
// require keychain access-group entitlements. The zero value is not usable.
//
// Persistence uses the private Security.framework attribute kSecAttrTokenOID
// ("toid"), which is not a supported public API and may change across macOS releases.
type SecureEnclaveKey struct {
	sec       *security.Framework
	key       security.Key
	pub       crypto.PublicKey
	algorithm SecureEnclaveAlgorithm
	data      []byte
}

// SecureEnclaveKeyOptions configures a new key's access rules.
// Security.framework validates flag combinations and platform availability.
type SecureEnclaveKeyOptions struct {
	// Algorithm is required; there is no default. Prefer ML-DSA, which
	// requires the Go 1.27 stdlib bridge and runtime support in
	// Security.framework and the Secure Enclave, or P-384 as an interim
	// choice. P-384 and Ed25519 require Secure Enclave support.
	Algorithm SecureEnclaveAlgorithm
	// AccessControl defaults (when nil) to WhenUnlockedThisDeviceOnly with no
	// presence requirement. If provided, a zero Protection also defaults to
	// WhenUnlockedThisDeviceOnly. PrivateKeyUsage is always added automatically.
	// Rules are embedded in the opaque blob and cannot be changed when loading it.
	AccessControl *AccessControl
	// AuthContext supplies an LAContext for authentication.
	AuthContext *AuthContext
}

// SecureEnclaveLoadOptions configures authentication when loading a key.
type SecureEnclaveLoadOptions struct {
	// AuthContext supplies an LAContext to reuse authentication. If nil,
	// Security.framework authenticates as needed.
	AuthContext *AuthContext
}

var _ crypto.Signer = (*SecureEnclaveKey)(nil)

// CreateSecureEnclaveKey generates a key without creating a keychain item.
// options.Algorithm is required. With no access control, the key can be used
// while the device is unlocked without a user-presence prompt. Save
// DataRepresentation to load the key in another process. Secure Enclave
// hardware and a logged-in user session are required.
//
// There is no automatic fallback. When an algorithm is unavailable the error
// wraps [ErrUnsupportedAlgorithm], so callers can choose another explicitly:
//
//	key, err := CreateSecureEnclaveKey(SecureEnclaveKeyOptions{Algorithm: SecureEnclaveMLDSA65})
//	if errors.Is(err, ErrUnsupportedAlgorithm) {
//		key, err = CreateSecureEnclaveKey(SecureEnclaveKeyOptions{Algorithm: SecureEnclaveP384})
//	}
func CreateSecureEnclaveKey(options SecureEnclaveKeyOptions) (*SecureEnclaveKey, error) {
	if err := validateSecureEnclaveAlgorithm(options.Algorithm); err != nil {
		return nil, err
	}
	return createSecureEnclaveKey(options)
}

func validateSecureEnclaveAlgorithm(algorithm SecureEnclaveAlgorithm) error {
	switch algorithm {
	case SecureEnclaveP256, SecureEnclaveP384, SecureEnclaveEd25519, SecureEnclaveMLDSA65, SecureEnclaveMLDSA87:
		return nil
	case 0:
		return fmt.Errorf("no Secure Enclave algorithm chosen: set SecureEnclaveKeyOptions.Algorithm")
	default:
		return fmt.Errorf("unknown Secure Enclave algorithm %v", algorithm)
	}
}

func secureEnclaveAccessControl(requested *AccessControl) AccessControl {
	ac := AccessControl{}
	if requested != nil {
		ac = *requested
	}
	if ac.Protection == AccessibleUnspecified {
		ac.Protection = AccessibleWhenUnlockedThisDeviceOnly
	}
	ac.Flags |= 1 << 30 // kSecAccessControlPrivateKeyUsage
	return ac
}

func createSecureEnclaveKey(options SecureEnclaveKeyOptions) (*SecureEnclaveKey, error) {
	cf, err := corefoundation.Get()
	if err != nil {
		return nil, err
	}
	sec, err := security.Get()
	if err != nil {
		return nil, err
	}
	var keyType corefoundation.StringRef
	var sizeRef corefoundation.TypeRef
	switch options.Algorithm {
	case SecureEnclaveP256, SecureEnclaveP384:
		bits := int64(256)
		if options.Algorithm == SecureEnclaveP384 {
			bits = 384
		}
		keyType = sec.AttrKeyTypeECSECPrimeRandom
		sizeRef = corefoundation.TypeRef(cf.NumberFromInt(bits))
		if sizeRef == 0 {
			return nil, fmt.Errorf("creating key size number")
		}
		defer cf.Release(sizeRef)
	case SecureEnclaveMLDSA65, SecureEnclaveMLDSA87:
		parameterSet := 65
		if options.Algorithm == SecureEnclaveMLDSA87 {
			parameterSet = 87
		}
		if !stdlibMLDSAAvailable || !sec.SupportsMLDSA(parameterSet) {
			return nil, fmt.Errorf("%w: %v requires Go 1.27 and runtime support", ErrUnsupportedAlgorithm, options.Algorithm)
		}
		keyType = sec.AttrKeyTypeMLDSA
		sizeRef = corefoundation.TypeRef(sec.AttrKeySizeMLDSA65)
		if parameterSet == 87 {
			sizeRef = corefoundation.TypeRef(sec.AttrKeySizeMLDSA87)
		}
	case SecureEnclaveEd25519:
		if !sec.SupportsEd25519() {
			return nil, fmt.Errorf("%w: Ed25519 requires OS support", ErrUnsupportedAlgorithm)
		}
		keyType = sec.AttrKeyTypeEd25519
	}
	key, err := createSecureEnclaveNativeKey(cf, sec, keyType, sizeRef, options.AccessControl, options.AuthContext)
	if err != nil {
		if options.Algorithm == SecureEnclaveP384 || options.Algorithm == SecureEnclaveEd25519 {
			return nil, undocumentedKeyCreateError(options.Algorithm.String(), err)
		}
		if options.Algorithm != SecureEnclaveP256 && isUnimplemented(err) {
			return nil, fmt.Errorf("%w: %w", ErrUnsupportedAlgorithm, normalizeNativeError(err))
		}
		return nil, secureEnclaveCreateError(err)
	}
	if (options.Algorithm == SecureEnclaveMLDSA65 || options.Algorithm == SecureEnclaveMLDSA87) && !key.IsAlgorithmSupported(sec.KeyAlgorithmMLDSASignatureMessage) {
		return nil, fmt.Errorf("%w: key does not support ML-DSA message signing", ErrUnsupportedAlgorithm)
	}
	if options.Algorithm == SecureEnclaveEd25519 && !key.IsAlgorithmSupported(sec.KeyAlgorithmEdDSASignatureMessageCurve25519SHA512) {
		return nil, fmt.Errorf("%w: key does not support Ed25519 signing", ErrUnsupportedAlgorithm)
	}
	return newSecureEnclaveKey(cf, sec, key)
}

// LoadSecureEnclaveKey opens a key from its opaque DataRepresentation on the
// originating device and user account. It does not create a keychain item.
// Leave options.AuthContext nil to let Security.framework authenticate
// as needed, or provide one to reuse authentication. The original
// access rules remain in effect.
func LoadSecureEnclaveKey(data []byte, options SecureEnclaveLoadOptions) (*SecureEnclaveKey, error) {
	cf, sec, key, err := loadSecureEnclaveNativeKey(data, options)
	if err != nil {
		return nil, err
	}
	return newSecureEnclaveKey(cf, sec, key)
}

func newSecureEnclaveKey(cf *corefoundation.Framework, sec *security.Framework, nativeKey security.Key) (*SecureEnclaveKey, error) {
	info, err := inspectSecureEnclaveKey(cf, sec, nativeKey)
	if err != nil {
		return nil, err
	}
	keyType, pubData, data := info.keyType, info.pub, info.data
	var pub crypto.PublicKey
	var algorithm SecureEnclaveAlgorithm
	// kSecAttrKeyTypeMLDSA is an optional private symbol, absent on older OSes.
	isMLDSA := sec.AttrKeyTypeMLDSA != 0 && keyType == cf.CFStringToString(sec.AttrKeyTypeMLDSA)
	switch {
	case keyType == cf.CFStringToString(sec.AttrKeyTypeECSECPrimeRandom):
		var curve elliptic.Curve
		curve, err = info.ecCurve()
		if err != nil {
			return nil, err
		}
		algorithm = SecureEnclaveP256
		if curve == elliptic.P384() {
			algorithm = SecureEnclaveP384
		}
		pub, err = ecdsa.ParseUncompressedPublicKey(curve, pubData)
	case isMLDSA:
		switch size := info.size; size {
		case 65:
			algorithm = SecureEnclaveMLDSA65
		case 87:
			algorithm = SecureEnclaveMLDSA87
		default:
			return nil, fmt.Errorf("%w: ML-DSA parameter set %d", ErrUnsupportedAlgorithm, size)
		}
		pub, err = parseMLDSAPublicKey(algorithm, pubData)
	case info.isType(cf, sec.AttrKeyTypeEd25519):
		if len(pubData) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("invalid Ed25519 public key length %d", len(pubData))
		}
		algorithm = SecureEnclaveEd25519
		pub = ed25519.PublicKey(bytes.Clone(pubData))
	case info.isMLKEM(cf, sec):
		return nil, fmt.Errorf("%w: ML-KEM key; use LoadSecureEnclaveDecapsulationKey", ErrUnsupportedAlgorithm)
	case info.isType(cf, sec.AttrKeyTypeX25519):
		return nil, fmt.Errorf("%w: X25519 key; use LoadSecureEnclaveECDHKey", ErrUnsupportedAlgorithm)
	default:
		return nil, fmt.Errorf("%w: native key type %q", ErrUnsupportedAlgorithm, keyType)
	}
	if err != nil {
		return nil, fmt.Errorf("parsing Secure Enclave public key: %w", err)
	}
	key := &SecureEnclaveKey{sec: sec, key: nativeKey, pub: pub, algorithm: algorithm, data: data}
	return key, nil
}

// DataRepresentation returns a copy of the opaque blob needed to reload this
// key. It contains no plaintext private key, but should be protected against
// copying: another process with access to it may use the key on this device.
// Deleting the blob does not revoke other copies.
func (k *SecureEnclaveKey) DataRepresentation() []byte {
	if k == nil {
		return nil
	}
	return bytes.Clone(k.data)
}

// Public returns an *ecdsa.PublicKey (P-256 or P-384), an ed25519.PublicKey,
// or an immutable stdlib ML-DSA public key.
func (k *SecureEnclaveKey) Public() crypto.PublicKey {
	if k == nil || k.pub == nil {
		return nil
	}
	if pub, ok := k.pub.(*ecdsa.PublicKey); ok {
		// Return a copy, so callers cannot modify the key's own value.
		if b, err := pub.Bytes(); err == nil {
			if c, err := ecdsa.ParseUncompressedPublicKey(pub.Curve, b); err == nil {
				return c
			}
		}
		return nil
	}
	if pub, ok := k.pub.(ed25519.PublicKey); ok {
		return ed25519.PublicKey(bytes.Clone(pub))
	}
	return k.pub
}

// Sign signs a SHA-256, SHA-384, or SHA-512 digest with P-256 or P-384 and returns an
// ASN.1 DER ECDSA signature. Options must name the hash and the digest must
// have the corresponding length.
//
// Ed25519 takes the original message and nil or zero-hash options, as
// ed25519.PrivateKey does. Only pure Ed25519 is supported: Ed25519ph and
// Ed25519ctx options are rejected. Signatures differ between calls, unlike
// RFC 8032's deterministic signing, but verify with any Ed25519 verifier.
//
// ML-DSA instead takes the original message and nil or zero-hash options.
// mldsa.Options may supply a context of up to 255 bytes. Precomputed digests
// and external mu are rejected; the native API computes mu internally.
//
// Security.framework supplies randomness; the io.Reader argument is ignored.
func (k *SecureEnclaveKey) Sign(_ io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	if k == nil || k.pub == nil {
		return nil, fmt.Errorf("uninitialized Secure Enclave key")
	}
	defer runtime.KeepAlive(k)
	if k.algorithm == SecureEnclaveEd25519 {
		if err := checkEd25519Options(opts); err != nil {
			return nil, err
		}
		signature, err := k.key.CreateSignature(digest, k.sec.KeyAlgorithmEdDSASignatureMessageCurve25519SHA512)
		if err != nil {
			return nil, fmt.Errorf("signing with Secure Enclave Ed25519 key: %w", normalizeNativeError(err))
		}
		return signature, nil
	}
	if k.algorithm == SecureEnclaveMLDSA65 || k.algorithm == SecureEnclaveMLDSA87 {
		context, err := mldsaSigningContext(opts)
		if err != nil {
			return nil, err
		}
		if !k.key.IsAlgorithmSupported(k.sec.KeyAlgorithmMLDSASignatureMessage) {
			return nil, ErrUnsupportedAlgorithm
		}
		if context != "" && !k.sec.SupportsMLDSAContext() {
			return nil, fmt.Errorf("%w: ML-DSA context signing is unavailable", ErrUnsupportedAlgorithm)
		}
		signature, err := k.key.CreateMLDSASignature(digest, []byte(context))
		if err != nil {
			return nil, fmt.Errorf("signing with Secure Enclave ML-DSA key: %w", normalizeNativeError(err))
		}
		return signature, nil
	}
	if opts == nil {
		return nil, fmt.Errorf("nil signing options")
	}
	hash := opts.HashFunc()
	var algorithm security.SecKeyAlgorithm
	switch hash {
	case crypto.SHA256:
		algorithm = k.sec.KeyAlgorithmECDSASignatureDigestX962SHA256
	case crypto.SHA384:
		algorithm = k.sec.KeyAlgorithmECDSASignatureDigestX962SHA384
	case crypto.SHA512:
		algorithm = k.sec.KeyAlgorithmECDSASignatureDigestX962SHA512
	default:
		return nil, fmt.Errorf("unsupported hash function: %v", hash)
	}
	if len(digest) != hash.Size() {
		return nil, fmt.Errorf("invalid %v digest length: got %d, want %d", hash, len(digest), hash.Size())
	}
	// kSecKeyOperationTypeSign = 0.
	if !k.key.IsAlgorithmSupported(algorithm) {
		return nil, fmt.Errorf("signing with %v is not supported by Secure Enclave keys", hash)
	}
	signature, err := k.key.CreateSignature(digest, algorithm)
	if err != nil {
		return nil, fmt.Errorf("signing with Secure Enclave key: %w", normalizeNativeError(err))
	}
	return signature, nil
}

// Algorithm reports the key's algorithm. A nil key returns the zero value, which is not an algorithm.
func (k *SecureEnclaveKey) Algorithm() SecureEnclaveAlgorithm {
	if k == nil {
		return 0
	}
	return k.algorithm
}

// createSecureEnclaveNativeKey generates an ephemeral (non-keychain) Secure
// Enclave key. Errors are returned unwrapped for algorithm-specific mapping.
func createSecureEnclaveNativeKey(cf *corefoundation.Framework, sec *security.Framework, keyType corefoundation.StringRef, size corefoundation.TypeRef, requested *AccessControl, authContext *AuthContext) (security.Key, error) {
	defer runtime.KeepAlive(authContext)
	access, err := createAccessControl(sec, secureEnclaveAccessControl(requested))
	if err != nil {
		return security.Key{}, fmt.Errorf("creating Secure Enclave access control: %w", err)
	}
	defer cf.Release(corefoundation.TypeRef(access))
	private, err := cf.MapToCFDictionary(map[corefoundation.TypeRef]corefoundation.TypeRef{
		corefoundation.TypeRef(sec.AttrIsPermanent):   corefoundation.TypeRef(cf.BooleanFalse),
		corefoundation.TypeRef(sec.AttrAccessControl): corefoundation.TypeRef(access),
	})
	if err != nil {
		return security.Key{}, err
	}
	defer cf.Release(corefoundation.TypeRef(private))
	parameters := map[corefoundation.TypeRef]corefoundation.TypeRef{
		corefoundation.TypeRef(sec.AttrKeyType):     corefoundation.TypeRef(keyType),
		corefoundation.TypeRef(sec.AttrTokenID):     corefoundation.TypeRef(sec.AttrTokenIDSecureEnclave),
		corefoundation.TypeRef(sec.PrivateKeyAttrs): corefoundation.TypeRef(private),
	}
	// Curve25519 key types have no size attribute.
	if size != 0 {
		parameters[corefoundation.TypeRef(sec.AttrKeySizeInBits)] = size
	}
	if err := secureEnclaveAuthContext(parameters, sec, authContext); err != nil {
		return security.Key{}, err
	}
	attrs, err := cf.MapToCFDictionary(parameters)
	if err != nil {
		return security.Key{}, err
	}
	defer cf.Release(corefoundation.TypeRef(attrs))
	return sec.CreateRandomKey(attrs)
}

// isUnimplemented reports whether a native error means the algorithm is not
// implemented by the OS or Secure Enclave.
func isUnimplemented(err error) bool {
	var nativeError *security.NativeError
	return errors.As(err, &nativeError) && nativeError.Domain == "NSOSStatusErrorDomain" && nativeError.Code == int64(security.ErrSecUnimplemented)
}

// undocumentedKeyCreateError maps a creation failure for a key type that the
// Secure Enclave supports but Apple does not document (P-384, Ed25519,
// X25519). A Secure Enclave without the type is expected to reject it with
// errSecParam, as P-521 is today, or errSecUnimplemented; the rest of the
// request matches the supported P-256 one.
func undocumentedKeyCreateError(name string, err error) error {
	var nativeError *security.NativeError
	if errors.As(err, &nativeError) && nativeError.Domain == "NSOSStatusErrorDomain" &&
		(nativeError.Code == int64(security.ErrSecParam) || nativeError.Code == int64(security.ErrSecUnimplemented)) {
		return fmt.Errorf("%w: %s: %w", ErrUnsupportedAlgorithm, name, normalizeNativeError(err))
	}
	return secureEnclaveCreateError(err)
}

// checkEd25519Options accepts the options ed25519.PrivateKey.Sign takes for
// pure Ed25519.
func checkEd25519Options(opts crypto.SignerOpts) error {
	if opts == nil {
		return nil
	}
	if opts.HashFunc() != 0 {
		return fmt.Errorf("%w: Ed25519ph; sign the message itself", ErrUnsupportedAlgorithm)
	}
	if o, ok := opts.(*ed25519.Options); ok && o != nil && o.Context != "" {
		return fmt.Errorf("%w: Ed25519ctx contexts", ErrUnsupportedAlgorithm)
	}
	return nil
}

func secureEnclaveCreateError(err error) error {
	return fmt.Errorf("creating Secure Enclave key: %w", normalizeNativeError(err))
}

func loadSecureEnclaveNativeKey(data []byte, options SecureEnclaveLoadOptions) (*corefoundation.Framework, *security.Framework, security.Key, error) {
	defer runtime.KeepAlive(options.AuthContext)
	if len(data) == 0 {
		return nil, nil, security.Key{}, fmt.Errorf("empty Secure Enclave key representation")
	}
	cf, err := corefoundation.Get()
	if err != nil {
		return nil, nil, security.Key{}, err
	}
	sec, err := security.Get()
	if err != nil {
		return nil, nil, security.Key{}, err
	}
	oid := cf.StringToCFString("toid")
	defer cf.Release(corefoundation.TypeRef(oid))
	blob := cf.BytesToCFData(data)
	if blob == 0 {
		return nil, nil, security.Key{}, fmt.Errorf("creating key representation data")
	}
	defer cf.Release(corefoundation.TypeRef(blob))
	parameters := map[corefoundation.TypeRef]corefoundation.TypeRef{
		corefoundation.TypeRef(sec.AttrTokenID): corefoundation.TypeRef(sec.AttrTokenIDSecureEnclave),
		corefoundation.TypeRef(oid):             corefoundation.TypeRef(blob),
	}
	if err := secureEnclaveAuthContext(parameters, sec, options.AuthContext); err != nil {
		return nil, nil, security.Key{}, err
	}
	attrs, err := cf.MapToCFDictionary(parameters)
	if err != nil {
		return nil, nil, security.Key{}, err
	}
	defer cf.Release(corefoundation.TypeRef(attrs))
	// The token path uses the object ID, not the keyData argument.
	key, err := sec.CreateKeyWithData(0, attrs)
	if err != nil {
		return nil, nil, security.Key{}, fmt.Errorf("loading Secure Enclave key: %w", normalizeNativeError(err))
	}
	return cf, sec, key, nil
}

// secureEnclaveKeyInfo is what every Secure Enclave key type needs from the
// native key's attributes.
type secureEnclaveKeyInfo struct {
	data    []byte // opaque toid blob
	pub     []byte // public key external representation
	keyType string
	size    int // 0 when absent or unparseable
}

// isType reports whether the key has the given type, which may be an
// optional symbol that is absent (zero) on older OSes.
func (i secureEnclaveKeyInfo) isType(cf *corefoundation.Framework, keyType corefoundation.StringRef) bool {
	return keyType != 0 && i.keyType == cf.CFStringToString(keyType)
}

func (i secureEnclaveKeyInfo) isMLKEM(cf *corefoundation.Framework, sec *security.Framework) bool {
	// kSecAttrKeyTypeMLKEM is an optional private symbol, absent on older OSes.
	return sec.AttrKeyTypeMLKEM != 0 && i.keyType == cf.CFStringToString(sec.AttrKeyTypeMLKEM)
}

// ecCurve returns the curve of an EC key, from its size or, when that is
// absent, its uncompressed public point length.
func (i secureEnclaveKeyInfo) ecCurve() (elliptic.Curve, error) {
	switch {
	case i.size == 256 || (i.size == 0 && len(i.pub) == 65):
		return elliptic.P256(), nil
	case i.size == 384 || (i.size == 0 && len(i.pub) == 97):
		return elliptic.P384(), nil
	}
	return nil, fmt.Errorf("%w: EC key size %d", ErrUnsupportedAlgorithm, i.size)
}

func inspectSecureEnclaveKey(cf *corefoundation.Framework, sec *security.Framework, nativeKey security.Key) (secureEnclaveKeyInfo, error) {
	attrs, err := nativeKey.CopyAttributes()
	if err != nil {
		return secureEnclaveKeyInfo{}, normalizeNativeError(err)
	}
	defer cf.Release(corefoundation.TypeRef(attrs))
	token, ok := cf.GetDictionaryString(attrs, sec.AttrTokenID)
	if !ok || token != cf.CFStringToString(sec.AttrTokenIDSecureEnclave) {
		return secureEnclaveKeyInfo{}, fmt.Errorf("key is not a Secure Enclave key")
	}
	oid := cf.StringToCFString("toid")
	defer cf.Release(corefoundation.TypeRef(oid))
	data, ok := cf.GetDictionaryData(attrs, oid)
	if !ok || len(data) == 0 {
		return secureEnclaveKeyInfo{}, fmt.Errorf("no opaque representation for Secure Enclave key")
	}
	publicKey, err := nativeKey.CopyPublicKey()
	if err != nil {
		return secureEnclaveKeyInfo{}, normalizeNativeError(err)
	}
	pub, err := publicKey.ExternalRepresentation()
	if err != nil {
		return secureEnclaveKeyInfo{}, normalizeNativeError(err)
	}
	keyType, ok := cf.GetDictionaryString(attrs, sec.AttrKeyType)
	if !ok {
		return secureEnclaveKeyInfo{}, fmt.Errorf("no key type for Secure Enclave key")
	}
	// Post-quantum key sizes are parameter-set names and may be CFStrings.
	size, ok := cf.GetDictionaryInt(attrs, sec.AttrKeySizeInBits)
	if !ok {
		if text, found := cf.GetDictionaryString(attrs, sec.AttrKeySizeInBits); found {
			size, _ = strconv.Atoi(text)
		}
	}
	return secureEnclaveKeyInfo{data: data, pub: pub, keyType: keyType, size: size}, nil
}

func secureEnclaveAuthContext(parameters map[corefoundation.TypeRef]corefoundation.TypeRef, sec *security.Framework, context *AuthContext) error {
	if context == nil {
		return nil
	}
	if context.id == 0 {
		return fmt.Errorf("uninitialized authentication context")
	}
	parameters[corefoundation.TypeRef(sec.UseAuthenticationContext)] = corefoundation.TypeRef(context.id)
	return nil
}
