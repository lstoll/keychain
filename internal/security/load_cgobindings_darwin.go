//go:build darwin && goexperiment.cgobindings && cgobindings

package security

import "C"

import (
	"runtime/cgo"
	"unsafe"

	cf "lds.li/keychain/internal/corefoundation"
)

const securityPath = "/System/Library/Frameworks/Security.framework/Security"

// cgo bindings cannot use types from other packages, so the bound methods use
// these local equivalents of the corefoundation types, and load converts.
type (
	cfAllocatorRef  uintptr
	cfArrayRef      uintptr
	cfDataRef       uintptr
	cfDictionaryRef uintptr
	cfErrorRef      uintptr
	cfIndex         int64
	cfStringRef     uintptr
	cfTypeRef       uintptr
)

// secLib binds Security.framework with the experimental cgo bindings
// (GOEXPERIMENT=cgobindings), so no C toolchain or purego is needed.
//
//cgo:dynload secLib
//cgo:var secLib.classIdentity kSecClassIdentity
//cgo:var secLib.classGenericPassword kSecClassGenericPassword
//cgo:var secLib.matchLimitAll kSecMatchLimitAll
//cgo:var secLib.matchLimitOne kSecMatchLimitOne
//cgo:var secLib.class kSecClass
//cgo:var secLib.returnRef kSecReturnRef
//cgo:var secLib.returnAttributes kSecReturnAttributes
//cgo:var secLib.returnData kSecReturnData
//cgo:var secLib.matchLimit kSecMatchLimit
//cgo:var secLib.attrAccount kSecAttrAccount
//cgo:var secLib.attrService kSecAttrService
//cgo:var secLib.attrLabel kSecAttrLabel
//cgo:var secLib.attrGeneric kSecAttrGeneric
//cgo:var secLib.valueData kSecValueData
//cgo:var secLib.attrTokenID kSecAttrTokenID
//cgo:var secLib.attrApplicationLabel kSecAttrApplicationLabel
//cgo:var secLib.attrKeySizeInBits kSecAttrKeySizeInBits
//cgo:var secLib.valueRef kSecValueRef
//cgo:var secLib.codeInfoCdHashes kSecCodeInfoCdHashes
//cgo:var secLib.codeInfoDigestAlgorithms kSecCodeInfoDigestAlgorithms
//cgo:var secLib.keyAlgorithmECDSASignatureDigestX962SHA256 kSecKeyAlgorithmECDSASignatureDigestX962SHA256
//cgo:var secLib.keyAlgorithmECDSASignatureDigestX962SHA384 kSecKeyAlgorithmECDSASignatureDigestX962SHA384
//cgo:var secLib.keyAlgorithmECDSASignatureDigestX962SHA512 kSecKeyAlgorithmECDSASignatureDigestX962SHA512
//cgo:var secLib.keyAlgorithmECDHKeyExchangeStandard kSecKeyAlgorithmECDHKeyExchangeStandard
//cgo:var secLib.attrAccessibleAfterFirstUnlockThisDeviceOnly kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
//cgo:var secLib.attrAccessibleWhenPasscodeSetThisDeviceOnly kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly
//cgo:var secLib.classCertificate kSecClassCertificate
//cgo:var secLib.classKey kSecClassKey
//cgo:var secLib.attrKeyType kSecAttrKeyType
//cgo:var secLib.attrKeyClass kSecAttrKeyClass
//cgo:var secLib.attrKeyClassPrivate kSecAttrKeyClassPrivate
//cgo:var secLib.attrKeyClassPublic kSecAttrKeyClassPublic
//cgo:var secLib.attrKeyTypeECSECPrimeRandom kSecAttrKeyTypeECSECPrimeRandom
//cgo:var secLib.attrTokenIDSecureEnclave kSecAttrTokenIDSecureEnclave
//cgo:var secLib.attrIsPermanent kSecAttrIsPermanent
//cgo:var secLib.privateKeyAttrs kSecPrivateKeyAttrs
//cgo:var secLib.attrAccessibleWhenUnlockedThisDeviceOnly kSecAttrAccessibleWhenUnlockedThisDeviceOnly
//cgo:var secLib.attrSynchronizable kSecAttrSynchronizable
//cgo:var secLib.attrSynchronizableAny kSecAttrSynchronizableAny
//cgo:var secLib.attrAccessible kSecAttrAccessible
//cgo:var secLib.attrAccessibleWhenUnlocked kSecAttrAccessibleWhenUnlocked
//cgo:var secLib.attrAccessibleAfterFirstUnlock kSecAttrAccessibleAfterFirstUnlock
//cgo:var secLib.useDataProtectionKeychain kSecUseDataProtectionKeychain
//cgo:var secLib.attrAccessGroup kSecAttrAccessGroup
//cgo:var secLib.attrAccessControl kSecAttrAccessControl
//cgo:var secLib.useAuthenticationContext kSecUseAuthenticationContext
//cgo:var secLib.codeInfoTeamIdentifier kSecCodeInfoTeamIdentifier
//cgo:func secLib.SecKeychainItemModifyAttributesAndData SecKeychainItemModifyAttributesAndData
//cgo:func secLib.SecKeychainItemDelete SecKeychainItemDelete
//cgo:func secLib.KeychainCopyDefault SecKeychainCopyDefault
//cgo:func secLib.ItemImport SecItemImport
//cgo:func secLib.KeyCreateRandomKey SecKeyCreateRandomKey
//cgo:func secLib.KeyCreateWithData SecKeyCreateWithData
//cgo:func secLib.KeyIsAlgorithmSupported SecKeyIsAlgorithmSupported
//cgo:func secLib.ItemCopyMatching SecItemCopyMatching
//cgo:func secLib.ItemAdd SecItemAdd
//cgo:func secLib.ItemUpdate SecItemUpdate
//cgo:func secLib.ItemDelete SecItemDelete
//cgo:func secLib.AccessControlCreateWithFlags SecAccessControlCreateWithFlags
//cgo:func secLib.CopyErrorMessageString SecCopyErrorMessageString
//cgo:func secLib.CodeCopySelf SecCodeCopySelf
//cgo:func secLib.CodeCheckValidity SecCodeCheckValidity
//cgo:func secLib.CodeCopySigningInformation SecCodeCopySigningInformation
//cgo:func secLib.KeyCopyAttributes SecKeyCopyAttributes
//cgo:func secLib.KeyCopyPublicKey SecKeyCopyPublicKey
//cgo:func secLib.KeyCopyExternalRepresentation SecKeyCopyExternalRepresentation
//cgo:func secLib.KeyCreateSignature SecKeyCreateSignature
//cgo:func secLib.KeyCopyKeyExchangeResult SecKeyCopyKeyExchangeResult
//cgo:func secLib.IdentityCopyPrivateKey SecIdentityCopyPrivateKey
//cgo:func secLib.IdentityCopyCertificate SecIdentityCopyCertificate
//cgo:func secLib.CertificateCopyData SecCertificateCopyData
//cgo:func secLib.CertificateCreateWithData SecCertificateCreateWithData
//cgo:func secLib.PolicyCreateBasicX509 SecPolicyCreateBasicX509
//cgo:func secLib.PolicyCreateSSL SecPolicyCreateSSL
//cgo:func secLib.TrustCreateWithCertificates SecTrustCreateWithCertificates
//cgo:func secLib.TrustSetNetworkFetchAllowed SecTrustSetNetworkFetchAllowed
//cgo:func secLib.TrustSetAnchorCertificates SecTrustSetAnchorCertificates
//cgo:func secLib.TrustSetAnchorCertificatesOnly SecTrustSetAnchorCertificatesOnly
//cgo:func secLib.TrustEvaluateWithError SecTrustEvaluateWithError
//cgo:func secLib.TrustCopyCertificateChain SecTrustCopyCertificateChain
type secLib struct{ cgo.Library }

func (*secLib) classIdentity() *cfStringRef
func (*secLib) classGenericPassword() *cfStringRef
func (*secLib) matchLimitAll() *cfStringRef
func (*secLib) matchLimitOne() *cfStringRef
func (*secLib) class() *cfStringRef
func (*secLib) returnRef() *cfStringRef
func (*secLib) returnAttributes() *cfStringRef
func (*secLib) returnData() *cfStringRef
func (*secLib) matchLimit() *cfStringRef
func (*secLib) attrAccount() *cfStringRef
func (*secLib) attrService() *cfStringRef
func (*secLib) attrLabel() *cfStringRef
func (*secLib) attrGeneric() *cfStringRef
func (*secLib) valueData() *cfStringRef
func (*secLib) attrTokenID() *cfStringRef
func (*secLib) attrApplicationLabel() *cfStringRef
func (*secLib) attrKeySizeInBits() *cfStringRef
func (*secLib) valueRef() *cfStringRef
func (*secLib) codeInfoCdHashes() *cfStringRef
func (*secLib) codeInfoDigestAlgorithms() *cfStringRef
func (*secLib) keyAlgorithmECDSASignatureDigestX962SHA256() *SecKeyAlgorithm
func (*secLib) keyAlgorithmECDSASignatureDigestX962SHA384() *SecKeyAlgorithm
func (*secLib) keyAlgorithmECDSASignatureDigestX962SHA512() *SecKeyAlgorithm
func (*secLib) keyAlgorithmECDHKeyExchangeStandard() *SecKeyAlgorithm
func (*secLib) attrAccessibleAfterFirstUnlockThisDeviceOnly() *cfStringRef
func (*secLib) attrAccessibleWhenPasscodeSetThisDeviceOnly() *cfStringRef
func (*secLib) classCertificate() *cfStringRef
func (*secLib) classKey() *cfStringRef
func (*secLib) attrKeyType() *cfStringRef
func (*secLib) attrKeyClass() *cfStringRef
func (*secLib) attrKeyClassPrivate() *cfStringRef
func (*secLib) attrKeyClassPublic() *cfStringRef
func (*secLib) attrKeyTypeECSECPrimeRandom() *cfStringRef
func (*secLib) attrTokenIDSecureEnclave() *cfStringRef
func (*secLib) attrIsPermanent() *cfStringRef
func (*secLib) privateKeyAttrs() *cfStringRef
func (*secLib) attrAccessibleWhenUnlockedThisDeviceOnly() *cfStringRef
func (*secLib) attrSynchronizable() *cfStringRef
func (*secLib) attrSynchronizableAny() *cfStringRef
func (*secLib) attrAccessible() *cfStringRef
func (*secLib) attrAccessibleWhenUnlocked() *cfStringRef
func (*secLib) attrAccessibleAfterFirstUnlock() *cfStringRef
func (*secLib) useDataProtectionKeychain() *cfStringRef
func (*secLib) attrAccessGroup() *cfStringRef
func (*secLib) attrAccessControl() *cfStringRef
func (*secLib) useAuthenticationContext() *cfStringRef
func (*secLib) codeInfoTeamIdentifier() *cfStringRef

func (*secLib) SecKeychainItemModifyAttributesAndData(item SecKeychainItemRef, attributes unsafe.Pointer, length uint32, data *byte) OSStatus
func (*secLib) SecKeychainItemDelete(item SecKeychainItemRef) OSStatus
func (*secLib) KeychainCopyDefault(keychain *uintptr) OSStatus
func (*secLib) ItemImport(data cfDataRef, name cfStringRef, format *uint32, itemType *uint32, flags uint32, keyParams unsafe.Pointer, keychain uintptr, out *cfArrayRef) OSStatus
func (*secLib) KeyCreateRandomKey(parameters cfDictionaryRef, errOut *cfErrorRef) SecKeyRef
func (*secLib) KeyCreateWithData(data cfDataRef, parameters cfDictionaryRef, errOut *cfErrorRef) SecKeyRef
func (*secLib) KeyIsAlgorithmSupported(key SecKeyRef, operation cfIndex, algorithm SecKeyAlgorithm) bool
func (*secLib) ItemCopyMatching(query cfDictionaryRef, res *cfTypeRef) OSStatus
func (*secLib) ItemAdd(attributes cfDictionaryRef, result *cfTypeRef) OSStatus
func (*secLib) ItemUpdate(query cfDictionaryRef, attributes cfDictionaryRef) OSStatus
func (*secLib) ItemDelete(query cfDictionaryRef) OSStatus
func (*secLib) AccessControlCreateWithFlags(allocator cfAllocatorRef, protection cfTypeRef, flags uint64, err *cfErrorRef) SecAccessControlRef
func (*secLib) CopyErrorMessageString(s OSStatus, reserved uintptr) cfStringRef
func (*secLib) CodeCopySelf(flags uint32, code *SecCodeRef) OSStatus
func (*secLib) CodeCheckValidity(code SecCodeRef, flags uint32, requirement cfTypeRef) OSStatus
func (*secLib) CodeCopySigningInformation(code SecStaticCodeRef, flags uint32, information *cfDictionaryRef) OSStatus
func (*secLib) KeyCopyAttributes(key SecKeyRef) cfDictionaryRef
func (*secLib) KeyCopyPublicKey(key SecKeyRef) SecKeyRef
func (*secLib) KeyCopyExternalRepresentation(key SecKeyRef, errOut *cfErrorRef) cfDataRef
func (*secLib) KeyCreateSignature(key SecKeyRef, algorithm SecKeyAlgorithm, signedData cfDataRef, errOut *cfErrorRef) cfDataRef
func (*secLib) KeyCopyKeyExchangeResult(privateKey SecKeyRef, algorithm SecKeyAlgorithm, publicKey SecKeyRef, parameters cfDictionaryRef, errOut *cfErrorRef) cfDataRef
func (*secLib) IdentityCopyPrivateKey(identity SecIdentityRef, privateKey *SecKeyRef) OSStatus
func (*secLib) IdentityCopyCertificate(identity SecIdentityRef, certificate *SecCertificateRef) OSStatus
func (*secLib) CertificateCopyData(certificate SecCertificateRef) cfDataRef
func (*secLib) CertificateCreateWithData(allocator cfAllocatorRef, data cfDataRef) SecCertificateRef
func (*secLib) PolicyCreateBasicX509() SecPolicyRef
func (*secLib) PolicyCreateSSL(server uint8, hostname cfStringRef) SecPolicyRef
func (*secLib) TrustCreateWithCertificates(certificates cfArrayRef, policies cfArrayRef, trust *SecTrustRef) OSStatus
func (*secLib) TrustSetNetworkFetchAllowed(trust SecTrustRef, allowed uint8) OSStatus
func (*secLib) TrustSetAnchorCertificates(trust SecTrustRef, anchorCertificates cfArrayRef) OSStatus
func (*secLib) TrustSetAnchorCertificatesOnly(trust SecTrustRef, anchorOnly uint8) OSStatus
func (*secLib) TrustEvaluateWithError(trust SecTrustRef, errOut *cfErrorRef) bool
func (*secLib) TrustCopyCertificateChain(trust SecTrustRef) cfArrayRef

// The ML-DSA, ML-KEM and Curve25519 symbols only exist on newer releases.
// cgo.Open fails if any bound symbol is missing, so each optional feature is
// its own library type and is skipped when it does not load.

//cgo:dynload mldsaLib
//cgo:var mldsaLib.attrKeyTypeMLDSA kSecAttrKeyTypeMLDSA
//cgo:var mldsaLib.attrKeySizeMLDSA65 kSecAttrKeySizeMLDSA65
//cgo:var mldsaLib.attrKeySizeMLDSA87 kSecAttrKeySizeMLDSA87
//cgo:var mldsaLib.keyAlgorithmMLDSASignatureMessage kSecKeyAlgorithmMLDSASignatureMessage
type mldsaLib struct{ cgo.Library }

func (*mldsaLib) attrKeyTypeMLDSA() *cfStringRef
func (*mldsaLib) attrKeySizeMLDSA65() *cfStringRef
func (*mldsaLib) attrKeySizeMLDSA87() *cfStringRef
func (*mldsaLib) keyAlgorithmMLDSASignatureMessage() *SecKeyAlgorithm

//cgo:dynload mldsaContextLib
//cgo:var mldsaContextLib.keySignatureParameterContext kSecKeySignatureParameterContext
//cgo:func mldsaContextLib.keyCreateMLDSASignature SecKeyCreateMLDSASignature
type mldsaContextLib struct{ cgo.Library }

func (*mldsaContextLib) keySignatureParameterContext() *cfStringRef
func (*mldsaContextLib) keyCreateMLDSASignature(key SecKeyRef, algorithm SecKeyAlgorithm, signedData cfDataRef, parameters cfDictionaryRef, errOut *cfErrorRef) cfDataRef

//cgo:dynload mlkemLib
//cgo:var mlkemLib.attrKeyTypeMLKEM kSecAttrKeyTypeMLKEM
//cgo:var mlkemLib.attrKeySizeMLKEM768 kSecAttrKeySizeMLKEM768
//cgo:var mlkemLib.attrKeySizeMLKEM1024 kSecAttrKeySizeMLKEM1024
//cgo:var mlkemLib.keyAlgorithmKEMMLKEM kSecKeyAlgorithmKEMMLKEM
//cgo:func mlkemLib.keyCreateDecapsulatedKey SecKeyCreateDecapsulatedKey
type mlkemLib struct{ cgo.Library }

func (*mlkemLib) attrKeyTypeMLKEM() *cfStringRef
func (*mlkemLib) attrKeySizeMLKEM768() *cfStringRef
func (*mlkemLib) attrKeySizeMLKEM1024() *cfStringRef
func (*mlkemLib) keyAlgorithmKEMMLKEM() *SecKeyAlgorithm
func (*mlkemLib) keyCreateDecapsulatedKey(key SecKeyRef, algorithm SecKeyAlgorithm, ciphertext cfDataRef, errOut *cfErrorRef) cfDataRef

//cgo:dynload ed25519Lib
//cgo:var ed25519Lib.attrKeyTypeEd25519 kSecAttrKeyTypeEd25519
//cgo:var ed25519Lib.keyAlgorithmEdDSASignatureMessageCurve25519SHA512 kSecKeyAlgorithmEdDSASignatureMessageCurve25519SHA512
type ed25519Lib struct{ cgo.Library }

func (*ed25519Lib) attrKeyTypeEd25519() *cfStringRef
func (*ed25519Lib) keyAlgorithmEdDSASignatureMessageCurve25519SHA512() *SecKeyAlgorithm

//cgo:dynload x25519Lib
//cgo:var x25519Lib.attrKeyTypeX25519 kSecAttrKeyTypeX25519
type x25519Lib struct{ cgo.Library }

func (*x25519Lib) attrKeyTypeX25519() *cfStringRef

func load() (*Framework, error) {
	lib, err := cgo.Open[secLib](securityPath)
	if err != nil {
		return nil, err
	}
	core, err := cf.Get()
	if err != nil {
		return nil, err
	}
	s := &Framework{
		CoreFoundation: core,

		CodeSignatureHashSHA1:            1,
		CodeSignatureHashSHA256:          2,
		CodeSignatureHashSHA256Truncated: 3,
		CodeSignatureHashSHA384:          4,
		CodeSignatureHashSHA512:          5,

		ClassIdentity:            cf.StringRef(*lib.classIdentity()),
		ClassGenericPassword:     cf.StringRef(*lib.classGenericPassword()),
		MatchLimitAll:            cf.StringRef(*lib.matchLimitAll()),
		MatchLimitOne:            cf.StringRef(*lib.matchLimitOne()),
		Class:                    cf.StringRef(*lib.class()),
		ReturnRef:                cf.StringRef(*lib.returnRef()),
		ReturnAttributes:         cf.StringRef(*lib.returnAttributes()),
		ReturnData:               cf.StringRef(*lib.returnData()),
		MatchLimit:               cf.StringRef(*lib.matchLimit()),
		AttrAccount:              cf.StringRef(*lib.attrAccount()),
		AttrService:              cf.StringRef(*lib.attrService()),
		AttrLabel:                cf.StringRef(*lib.attrLabel()),
		AttrGeneric:              cf.StringRef(*lib.attrGeneric()),
		ValueData:                cf.StringRef(*lib.valueData()),
		AttrTokenID:              cf.StringRef(*lib.attrTokenID()),
		AttrApplicationLabel:     cf.StringRef(*lib.attrApplicationLabel()),
		AttrKeySizeInBits:        cf.StringRef(*lib.attrKeySizeInBits()),
		ValueRef:                 cf.StringRef(*lib.valueRef()),
		CodeInfoCdHashes:         cf.StringRef(*lib.codeInfoCdHashes()),
		CodeInfoDigestAlgorithms: cf.StringRef(*lib.codeInfoDigestAlgorithms()),
		KeyAlgorithmECDSASignatureDigestX962SHA256:   *lib.keyAlgorithmECDSASignatureDigestX962SHA256(),
		KeyAlgorithmECDSASignatureDigestX962SHA384:   *lib.keyAlgorithmECDSASignatureDigestX962SHA384(),
		KeyAlgorithmECDSASignatureDigestX962SHA512:   *lib.keyAlgorithmECDSASignatureDigestX962SHA512(),
		KeyAlgorithmECDHKeyExchangeStandard:          *lib.keyAlgorithmECDHKeyExchangeStandard(),
		AttrAccessibleAfterFirstUnlockThisDeviceOnly: cf.StringRef(*lib.attrAccessibleAfterFirstUnlockThisDeviceOnly()),
		AttrAccessibleWhenPasscodeSetThisDeviceOnly:  cf.StringRef(*lib.attrAccessibleWhenPasscodeSetThisDeviceOnly()),
		ClassCertificate:                         cf.StringRef(*lib.classCertificate()),
		ClassKey:                                 cf.StringRef(*lib.classKey()),
		AttrKeyType:                              cf.StringRef(*lib.attrKeyType()),
		AttrKeyClass:                             cf.StringRef(*lib.attrKeyClass()),
		AttrKeyClassPrivate:                      cf.StringRef(*lib.attrKeyClassPrivate()),
		AttrKeyClassPublic:                       cf.StringRef(*lib.attrKeyClassPublic()),
		AttrKeyTypeECSECPrimeRandom:              cf.StringRef(*lib.attrKeyTypeECSECPrimeRandom()),
		AttrTokenIDSecureEnclave:                 cf.StringRef(*lib.attrTokenIDSecureEnclave()),
		AttrIsPermanent:                          cf.StringRef(*lib.attrIsPermanent()),
		PrivateKeyAttrs:                          cf.StringRef(*lib.privateKeyAttrs()),
		AttrAccessibleWhenUnlockedThisDeviceOnly: cf.StringRef(*lib.attrAccessibleWhenUnlockedThisDeviceOnly()),
		AttrSynchronizable:                       cf.StringRef(*lib.attrSynchronizable()),
		AttrSynchronizableAny:                    cf.StringRef(*lib.attrSynchronizableAny()),
		AttrAccessible:                           cf.StringRef(*lib.attrAccessible()),
		AttrAccessibleWhenUnlocked:               cf.StringRef(*lib.attrAccessibleWhenUnlocked()),
		AttrAccessibleAfterFirstUnlock:           cf.StringRef(*lib.attrAccessibleAfterFirstUnlock()),
		UseDataProtectionKeychain:                cf.StringRef(*lib.useDataProtectionKeychain()),
		AttrAccessGroup:                          cf.StringRef(*lib.attrAccessGroup()),
		AttrAccessControl:                        cf.StringRef(*lib.attrAccessControl()),
		UseAuthenticationContext:                 cf.StringRef(*lib.useAuthenticationContext()),
		CodeInfoTeamIdentifier:                   cf.StringRef(*lib.codeInfoTeamIdentifier()),

		SecKeychainItemModifyAttributesAndData: lib.SecKeychainItemModifyAttributesAndData,
		SecKeychainItemDelete:                  lib.SecKeychainItemDelete,
		KeychainCopyDefault:                    lib.KeychainCopyDefault,
		ItemImport: func(data cf.DataRef, name cf.StringRef, format *uint32, itemType *uint32, flags uint32, keyParams unsafe.Pointer, keychain uintptr, out *cf.ArrayRef) OSStatus {
			return lib.ItemImport(cfDataRef(data), cfStringRef(name), format, itemType, flags, keyParams, keychain, (*cfArrayRef)(unsafe.Pointer(out)))
		},
		KeyCreateRandomKey: func(parameters cf.DictionaryRef, errOut *cf.ErrorRef) SecKeyRef {
			return lib.KeyCreateRandomKey(cfDictionaryRef(parameters), (*cfErrorRef)(unsafe.Pointer(errOut)))
		},
		KeyCreateWithData: func(data cf.DataRef, parameters cf.DictionaryRef, errOut *cf.ErrorRef) SecKeyRef {
			return lib.KeyCreateWithData(cfDataRef(data), cfDictionaryRef(parameters), (*cfErrorRef)(unsafe.Pointer(errOut)))
		},
		KeyIsAlgorithmSupported: func(key SecKeyRef, operation cf.Index, algorithm SecKeyAlgorithm) bool {
			return lib.KeyIsAlgorithmSupported(key, cfIndex(operation), algorithm)
		},
		ItemCopyMatching: func(query cf.DictionaryRef, res *cf.TypeRef) OSStatus {
			return lib.ItemCopyMatching(cfDictionaryRef(query), (*cfTypeRef)(unsafe.Pointer(res)))
		},
		ItemAdd: func(attributes cf.DictionaryRef, result *cf.TypeRef) OSStatus {
			return lib.ItemAdd(cfDictionaryRef(attributes), (*cfTypeRef)(unsafe.Pointer(result)))
		},
		ItemUpdate: func(query cf.DictionaryRef, attributes cf.DictionaryRef) OSStatus {
			return lib.ItemUpdate(cfDictionaryRef(query), cfDictionaryRef(attributes))
		},
		ItemDelete: func(query cf.DictionaryRef) OSStatus { return lib.ItemDelete(cfDictionaryRef(query)) },
		AccessControlCreateWithFlags: func(allocator cf.AllocatorRef, protection cf.TypeRef, flags uint64, p_err *cf.ErrorRef) SecAccessControlRef {
			return lib.AccessControlCreateWithFlags(cfAllocatorRef(allocator), cfTypeRef(protection), flags, (*cfErrorRef)(unsafe.Pointer(p_err)))
		},
		CopyErrorMessageString: func(p_s OSStatus, reserved uintptr) cf.StringRef {
			return cf.StringRef(lib.CopyErrorMessageString(p_s, reserved))
		},
		CodeCopySelf: lib.CodeCopySelf,
		CodeCheckValidity: func(code SecCodeRef, flags uint32, requirement cf.TypeRef) OSStatus {
			return lib.CodeCheckValidity(code, flags, cfTypeRef(requirement))
		},
		CodeCopySigningInformation: func(code SecStaticCodeRef, flags uint32, information *cf.DictionaryRef) OSStatus {
			return lib.CodeCopySigningInformation(code, flags, (*cfDictionaryRef)(unsafe.Pointer(information)))
		},
		KeyCopyAttributes: func(key SecKeyRef) cf.DictionaryRef { return cf.DictionaryRef(lib.KeyCopyAttributes(key)) },
		KeyCopyPublicKey:  lib.KeyCopyPublicKey,
		KeyCopyExternalRepresentation: func(key SecKeyRef, errOut *cf.ErrorRef) cf.DataRef {
			return cf.DataRef(lib.KeyCopyExternalRepresentation(key, (*cfErrorRef)(unsafe.Pointer(errOut))))
		},
		KeyCreateSignature: func(key SecKeyRef, algorithm SecKeyAlgorithm, signedData cf.DataRef, errOut *cf.ErrorRef) cf.DataRef {
			return cf.DataRef(lib.KeyCreateSignature(key, algorithm, cfDataRef(signedData), (*cfErrorRef)(unsafe.Pointer(errOut))))
		},
		KeyCopyKeyExchangeResult: func(privateKey SecKeyRef, algorithm SecKeyAlgorithm, publicKey SecKeyRef, parameters cf.DictionaryRef, errOut *cf.ErrorRef) cf.DataRef {
			return cf.DataRef(lib.KeyCopyKeyExchangeResult(privateKey, algorithm, publicKey, cfDictionaryRef(parameters), (*cfErrorRef)(unsafe.Pointer(errOut))))
		},
		IdentityCopyPrivateKey:  lib.IdentityCopyPrivateKey,
		IdentityCopyCertificate: lib.IdentityCopyCertificate,
		CertificateCopyData: func(certificate SecCertificateRef) cf.DataRef {
			return cf.DataRef(lib.CertificateCopyData(certificate))
		},
		CertificateCreateWithData: func(allocator cf.AllocatorRef, data cf.DataRef) SecCertificateRef {
			return lib.CertificateCreateWithData(cfAllocatorRef(allocator), cfDataRef(data))
		},
		PolicyCreateBasicX509: lib.PolicyCreateBasicX509,
		PolicyCreateSSL: func(server uint8, hostname cf.StringRef) SecPolicyRef {
			return lib.PolicyCreateSSL(server, cfStringRef(hostname))
		},
		TrustCreateWithCertificates: func(certificates cf.ArrayRef, policies cf.ArrayRef, trust *SecTrustRef) OSStatus {
			return lib.TrustCreateWithCertificates(cfArrayRef(certificates), cfArrayRef(policies), trust)
		},
		TrustSetNetworkFetchAllowed: lib.TrustSetNetworkFetchAllowed,
		TrustSetAnchorCertificates: func(trust SecTrustRef, anchorCertificates cf.ArrayRef) OSStatus {
			return lib.TrustSetAnchorCertificates(trust, cfArrayRef(anchorCertificates))
		},
		TrustSetAnchorCertificatesOnly: lib.TrustSetAnchorCertificatesOnly,
		TrustEvaluateWithError: func(trust SecTrustRef, errOut *cf.ErrorRef) bool {
			return lib.TrustEvaluateWithError(trust, (*cfErrorRef)(unsafe.Pointer(errOut)))
		},
		TrustCopyCertificateChain: func(trust SecTrustRef) cf.ArrayRef { return cf.ArrayRef(lib.TrustCopyCertificateChain(trust)) },
	}

	if l, err := cgo.Open[mldsaLib](securityPath); err == nil {
		s.AttrKeyTypeMLDSA = cf.StringRef(*l.attrKeyTypeMLDSA())
		s.AttrKeySizeMLDSA65 = cf.StringRef(*l.attrKeySizeMLDSA65())
		s.AttrKeySizeMLDSA87 = cf.StringRef(*l.attrKeySizeMLDSA87())
		s.KeyAlgorithmMLDSASignatureMessage = *l.keyAlgorithmMLDSASignatureMessage()
	}
	if l, err := cgo.Open[mldsaContextLib](securityPath); err == nil {
		s.KeySignatureParameterContext = cf.StringRef(*l.keySignatureParameterContext())
		s.KeyCreateMLDSASignature = func(key SecKeyRef, algorithm SecKeyAlgorithm, signedData cf.DataRef, parameters cf.DictionaryRef, errOut *cf.ErrorRef) cf.DataRef {
			return cf.DataRef(l.keyCreateMLDSASignature(key, algorithm, cfDataRef(signedData), cfDictionaryRef(parameters), (*cfErrorRef)(unsafe.Pointer(errOut))))
		}
	}
	if l, err := cgo.Open[mlkemLib](securityPath); err == nil {
		s.AttrKeyTypeMLKEM = cf.StringRef(*l.attrKeyTypeMLKEM())
		s.AttrKeySizeMLKEM768 = cf.StringRef(*l.attrKeySizeMLKEM768())
		s.AttrKeySizeMLKEM1024 = cf.StringRef(*l.attrKeySizeMLKEM1024())
		s.KeyAlgorithmKEMMLKEM = *l.keyAlgorithmKEMMLKEM()
		s.KeyCreateDecapsulatedKey = func(key SecKeyRef, algorithm SecKeyAlgorithm, ciphertext cf.DataRef, errOut *cf.ErrorRef) cf.DataRef {
			return cf.DataRef(l.keyCreateDecapsulatedKey(key, algorithm, cfDataRef(ciphertext), (*cfErrorRef)(unsafe.Pointer(errOut))))
		}
	}
	if l, err := cgo.Open[ed25519Lib](securityPath); err == nil {
		s.AttrKeyTypeEd25519 = cf.StringRef(*l.attrKeyTypeEd25519())
		s.KeyAlgorithmEdDSASignatureMessageCurve25519SHA512 = *l.keyAlgorithmEdDSASignatureMessageCurve25519SHA512()
	}
	if l, err := cgo.Open[x25519Lib](securityPath); err == nil {
		s.AttrKeyTypeX25519 = cf.StringRef(*l.attrKeyTypeX25519())
	}

	return s, nil
}
