//go:build darwin

package security

import (
	"sync"
	"unsafe"

	cf "lds.li/keychain/internal/corefoundation"
)

type (
	SecKeychainItemRef  uintptr
	SecIdentityRef      uintptr
	SecCertificateRef   uintptr
	SecTrustRef         uintptr
	SecPolicyRef        uintptr
	OSStatus            int32
	SecKeyRef           uintptr
	SecCodeRef          uintptr
	SecStaticCodeRef    uintptr
	SecAccessControlRef uintptr
	SecKeyAlgorithm     uintptr
)

const ( // https://gist.github.com/lefloh/3b4200a8eca40eb3c5596e6b6a7d83e5
	ErrSecSuccess               OSStatus = 0
	ErrSecUnimplemented         OSStatus = -4
	ErrSecParam                 OSStatus = -50
	ErrSecUserCanceled          OSStatus = -128
	ErrSecAuthFailed            OSStatus = -25293
	ErrSecDuplicateItem         OSStatus = -25299
	ErrSecItemNotFound          OSStatus = -25300
	ErrSecInteractionNotAllowed OSStatus = -25308
	ErrSecMissingEntitlement    OSStatus = -34018
)

const (
	SecCSDefaultFlags       = 0
	SecCSSigningInformation = 1 << 1
)

type Framework struct {
	CoreFoundation *cf.Framework

	SecKeychainItemModifyAttributesAndData func(item SecKeychainItemRef, attributes unsafe.Pointer, length uint32, data *byte) OSStatus
	SecKeychainItemDelete                  func(item SecKeychainItemRef) OSStatus
	// KeychainCopyDefault and ItemImport let tests import keys into a file keychain.
	KeychainCopyDefault func(keychain *uintptr) OSStatus
	ItemImport          func(data cf.DataRef, name cf.StringRef, format, itemType *uint32, flags uint32, keyParams unsafe.Pointer, keychain uintptr, out *cf.ArrayRef) OSStatus

	AttrAccessibleAfterFirstUnlockThisDeviceOnly cf.StringRef
	AttrAccessibleWhenPasscodeSetThisDeviceOnly  cf.StringRef
	AttrKeyType                                  cf.StringRef
	AttrKeyClass                                 cf.StringRef
	AttrKeyClassPrivate                          cf.StringRef
	AttrKeyClassPublic                           cf.StringRef
	AttrKeyTypeECSECPrimeRandom                  cf.StringRef
	AttrTokenIDSecureEnclave                     cf.StringRef
	AttrIsPermanent                              cf.StringRef
	PrivateKeyAttrs                              cf.StringRef
	AttrAccessibleWhenUnlockedThisDeviceOnly     cf.StringRef

	ClassIdentity                    cf.StringRef
	ClassCertificate                 cf.StringRef
	ClassKey                         cf.StringRef
	ClassGenericPassword             cf.StringRef
	MatchLimitAll                    cf.StringRef
	MatchLimitOne                    cf.StringRef
	Class                            cf.StringRef
	ReturnRef                        cf.StringRef
	ReturnAttributes                 cf.StringRef
	ReturnData                       cf.StringRef
	MatchLimit                       cf.StringRef
	AttrAccount                      cf.StringRef
	AttrService                      cf.StringRef
	AttrLabel                        cf.StringRef
	AttrGeneric                      cf.StringRef
	ValueData                        cf.StringRef
	AttrTokenID                      cf.StringRef
	AttrApplicationLabel             cf.StringRef
	AttrKeySizeInBits                cf.StringRef
	ValueRef                         cf.StringRef
	AttrSynchronizable               cf.StringRef
	AttrSynchronizableAny            cf.StringRef
	AttrAccessible                   cf.StringRef
	AttrAccessibleWhenUnlocked       cf.StringRef
	AttrAccessibleAfterFirstUnlock   cf.StringRef
	UseDataProtectionKeychain        cf.StringRef
	AttrAccessGroup                  cf.StringRef
	AttrAccessControl                cf.StringRef
	UseAuthenticationContext         cf.StringRef
	CodeInfoTeamIdentifier           cf.StringRef
	CodeInfoCdHashes                 cf.StringRef
	CodeInfoDigestAlgorithms         cf.StringRef
	CodeSignatureHashSHA1            int32
	CodeSignatureHashSHA256          int32
	CodeSignatureHashSHA256Truncated int32
	CodeSignatureHashSHA384          int32
	CodeSignatureHashSHA512          int32

	KeyAlgorithmECDSASignatureDigestX962SHA256 SecKeyAlgorithm
	KeyAlgorithmECDSASignatureDigestX962SHA384 SecKeyAlgorithm
	KeyAlgorithmECDSASignatureDigestX962SHA512 SecKeyAlgorithm
	KeyAlgorithmECDHKeyExchangeStandard        SecKeyAlgorithm

	AttrKeyTypeMLDSA                  cf.StringRef
	AttrKeySizeMLDSA65                cf.StringRef
	AttrKeySizeMLDSA87                cf.StringRef
	KeyAlgorithmMLDSASignatureMessage SecKeyAlgorithm
	KeySignatureParameterContext      cf.StringRef
	KeyCreateMLDSASignature           MLDSASignatureFunc

	AttrKeyTypeMLKEM         cf.StringRef
	AttrKeySizeMLKEM768      cf.StringRef
	AttrKeySizeMLKEM1024     cf.StringRef
	KeyAlgorithmKEMMLKEM     SecKeyAlgorithm
	KeyCreateDecapsulatedKey DecapsulateFunc

	AttrKeyTypeEd25519                                cf.StringRef
	AttrKeyTypeX25519                                 cf.StringRef
	KeyAlgorithmEdDSASignatureMessageCurve25519SHA512 SecKeyAlgorithm

	KeyCreateRandomKey      func(parameters cf.DictionaryRef, errOut *cf.ErrorRef) SecKeyRef
	KeyCreateWithData       func(data cf.DataRef, parameters cf.DictionaryRef, errOut *cf.ErrorRef) SecKeyRef
	KeyIsAlgorithmSupported func(key SecKeyRef, operation cf.Index, algorithm SecKeyAlgorithm) bool

	ItemCopyMatching               func(query cf.DictionaryRef, res *cf.TypeRef) OSStatus
	ItemAdd                        func(attributes cf.DictionaryRef, result *cf.TypeRef) OSStatus
	ItemUpdate                     func(query cf.DictionaryRef, attributes cf.DictionaryRef) OSStatus
	ItemDelete                     func(query cf.DictionaryRef) OSStatus
	AccessControlCreateWithFlags   func(allocator cf.AllocatorRef, protection cf.TypeRef, flags uint64, err *cf.ErrorRef) SecAccessControlRef
	CopyErrorMessageString         func(s OSStatus, reserved uintptr) cf.StringRef
	CodeCopySelf                   func(flags uint32, code *SecCodeRef) OSStatus
	CodeCheckValidity              func(code SecCodeRef, flags uint32, requirement cf.TypeRef) OSStatus
	CodeCopySigningInformation     func(code SecStaticCodeRef, flags uint32, information *cf.DictionaryRef) OSStatus
	KeyCopyAttributes              func(key SecKeyRef) cf.DictionaryRef
	KeyCopyPublicKey               func(key SecKeyRef) SecKeyRef
	KeyCopyExternalRepresentation  func(key SecKeyRef, errOut *cf.ErrorRef) cf.DataRef
	KeyCreateSignature             func(key SecKeyRef, algorithm SecKeyAlgorithm, signedData cf.DataRef, errOut *cf.ErrorRef) cf.DataRef
	KeyCopyKeyExchangeResult       func(privateKey SecKeyRef, algorithm SecKeyAlgorithm, publicKey SecKeyRef, parameters cf.DictionaryRef, errOut *cf.ErrorRef) cf.DataRef
	IdentityCopyPrivateKey         func(identity SecIdentityRef, privateKey *SecKeyRef) OSStatus
	IdentityCopyCertificate        func(identity SecIdentityRef, certificate *SecCertificateRef) OSStatus
	CertificateCopyData            func(certificate SecCertificateRef) cf.DataRef
	CertificateCreateWithData      func(allocator cf.AllocatorRef, data cf.DataRef) SecCertificateRef
	PolicyCreateBasicX509          func() SecPolicyRef
	PolicyCreateSSL                func(server uint8, hostname cf.StringRef) SecPolicyRef
	TrustCreateWithCertificates    func(certificates cf.ArrayRef, policies cf.ArrayRef, trust *SecTrustRef) OSStatus
	TrustSetNetworkFetchAllowed    func(trust SecTrustRef, allowed uint8) OSStatus
	TrustSetAnchorCertificates     func(trust SecTrustRef, anchorCertificates cf.ArrayRef) OSStatus
	TrustSetAnchorCertificatesOnly func(trust SecTrustRef, anchorOnly uint8) OSStatus
	TrustEvaluateWithError         func(trust SecTrustRef, errOut *cf.ErrorRef) bool
	TrustCopyCertificateChain      func(trust SecTrustRef) cf.ArrayRef
}

var (
	framework     *Framework
	frameworkErr  error
	frameworkOnce sync.Once
)

func Get() (*Framework, error) {
	frameworkOnce.Do(func() { framework, frameworkErr = load() })
	return framework, frameworkErr
}

type MLDSASignatureFunc func(key SecKeyRef, algorithm SecKeyAlgorithm, signedData cf.DataRef, parameters cf.DictionaryRef, errOut *cf.ErrorRef) cf.DataRef

// loadOptionalMLDSASymbols deliberately ignores missing symbols so older OS
// releases retain all their non-ML-DSA functionality.
func loadOptionalMLDSASymbols(
	s *Framework,
	lookupConstant func(name string) (uintptr, error),
	lookupFunction func() (uintptr, error),
	registerFunction func(symbol uintptr) (MLDSASignatureFunc, error),
) {
	constants := []struct {
		name string
		dest *cf.TypeRef
	}{
		{"kSecAttrKeyTypeMLDSA", (*cf.TypeRef)(&s.AttrKeyTypeMLDSA)},
		{"kSecAttrKeySizeMLDSA65", (*cf.TypeRef)(&s.AttrKeySizeMLDSA65)},
		{"kSecAttrKeySizeMLDSA87", (*cf.TypeRef)(&s.AttrKeySizeMLDSA87)},
		{"kSecKeyAlgorithmMLDSASignatureMessage", (*cf.TypeRef)(&s.KeyAlgorithmMLDSASignatureMessage)},
		{"kSecKeySignatureParameterContext", (*cf.TypeRef)(&s.KeySignatureParameterContext)},
	}
	for _, item := range constants {
		if value, err := lookupConstant(item.name); err == nil {
			*item.dest = cf.TypeRef(value)
		}
	}
	if symbol, err := lookupFunction(); err == nil {
		if fn, err := registerFunction(symbol); err == nil {
			s.KeyCreateMLDSASignature = fn
		}
	}
}

// SupportsMLDSA reports whether the requested parameter set has all required
// Security.framework symbols available on the current operating system.
func (f *Framework) SupportsMLDSA(parameterSet int) bool {
	if f == nil || f.AttrKeyTypeMLDSA == 0 || f.KeyAlgorithmMLDSASignatureMessage == 0 {
		return false
	}
	switch parameterSet {
	case 65:
		return f.AttrKeySizeMLDSA65 != 0
	case 87:
		return f.AttrKeySizeMLDSA87 != 0
	default:
		return false
	}
}

// SupportsMLDSAContext reports whether Security.framework supports the context
// parameter for ML-DSA message signatures.
func (f *Framework) SupportsMLDSAContext() bool {
	return f != nil && f.KeySignatureParameterContext != 0 && f.KeyCreateMLDSASignature != nil
}

// DecapsulateFunc is SecKeyCreateDecapsulatedKey. It is exported by
// Security.framework but absent from the public SDK headers.
type DecapsulateFunc func(key SecKeyRef, algorithm SecKeyAlgorithm, ciphertext cf.DataRef, errOut *cf.ErrorRef) cf.DataRef

// loadOptionalMLKEMSymbols deliberately ignores missing symbols so older OS
// releases retain all their non-ML-KEM functionality.
func loadOptionalMLKEMSymbols(
	s *Framework,
	lookupConstant func(name string) (uintptr, error),
	lookupFunction func() (uintptr, error),
	registerFunction func(symbol uintptr) (DecapsulateFunc, error),
) {
	constants := []struct {
		name string
		dest *cf.TypeRef
	}{
		{"kSecAttrKeyTypeMLKEM", (*cf.TypeRef)(&s.AttrKeyTypeMLKEM)},
		{"kSecAttrKeySizeMLKEM768", (*cf.TypeRef)(&s.AttrKeySizeMLKEM768)},
		{"kSecAttrKeySizeMLKEM1024", (*cf.TypeRef)(&s.AttrKeySizeMLKEM1024)},
		{"kSecKeyAlgorithmKEMMLKEM", (*cf.TypeRef)(&s.KeyAlgorithmKEMMLKEM)},
	}
	for _, item := range constants {
		if value, err := lookupConstant(item.name); err == nil {
			*item.dest = cf.TypeRef(value)
		}
	}
	if symbol, err := lookupFunction(); err == nil {
		if fn, err := registerFunction(symbol); err == nil {
			s.KeyCreateDecapsulatedKey = fn
		}
	}
}

// SupportsMLKEM reports whether the requested parameter set has all required
// Security.framework symbols available on the current operating system.
func (f *Framework) SupportsMLKEM(parameterSet int) bool {
	if f == nil || f.AttrKeyTypeMLKEM == 0 || f.KeyAlgorithmKEMMLKEM == 0 || f.KeyCreateDecapsulatedKey == nil {
		return false
	}
	switch parameterSet {
	case 768:
		return f.AttrKeySizeMLKEM768 != 0
	case 1024:
		return f.AttrKeySizeMLKEM1024 != 0
	default:
		return false
	}
}

// loadOptionalCurve25519Symbols loads the private Ed25519 and X25519 key
// types, ignoring any that are missing.
func loadOptionalCurve25519Symbols(s *Framework, lookupConstant func(name string) (uintptr, error)) {
	for _, item := range []struct {
		name string
		dest *cf.TypeRef
	}{
		{"kSecAttrKeyTypeEd25519", (*cf.TypeRef)(&s.AttrKeyTypeEd25519)},
		{"kSecAttrKeyTypeX25519", (*cf.TypeRef)(&s.AttrKeyTypeX25519)},
		{"kSecKeyAlgorithmEdDSASignatureMessageCurve25519SHA512", (*cf.TypeRef)(&s.KeyAlgorithmEdDSASignatureMessageCurve25519SHA512)},
	} {
		if value, err := lookupConstant(item.name); err == nil {
			*item.dest = cf.TypeRef(value)
		}
	}
}

// SupportsEd25519 reports whether the Ed25519 key type and signature
// algorithm are available on the current operating system.
func (f *Framework) SupportsEd25519() bool {
	return f != nil && f.AttrKeyTypeEd25519 != 0 && f.KeyAlgorithmEdDSASignatureMessageCurve25519SHA512 != 0
}

// SupportsX25519 reports whether the X25519 key type is available on the
// current operating system.
func (f *Framework) SupportsX25519() bool {
	return f != nil && f.AttrKeyTypeX25519 != 0
}
