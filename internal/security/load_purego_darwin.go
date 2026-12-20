//go:build darwin && !(goexperiment.cgobindings && cgobindings)

package security

import (
	"unsafe"

	"github.com/ebitengine/purego"
	cf "lds.li/keychain/internal/corefoundation"
)

func constsym(handle uintptr, name string) (uintptr, error) {
	sym, err := purego.Dlsym(handle, name)
	if err != nil {
		return 0, err
	}
	return uintptr(valOf(sym)), nil
}
func dlopen(path string, mode int) (uintptr, error) { return purego.Dlopen(path, mode) }
func registerFunc[T any](handle uintptr, name string) (T, error) {
	var ptr T
	sym, err := purego.Dlsym(handle, name)
	if err != nil {
		return ptr, err
	}
	purego.RegisterFunc(&ptr, sym)
	return ptr, nil
}
func valOf(v uintptr) unsafe.Pointer { return **(**unsafe.Pointer)(unsafe.Pointer(&v)) }

func load() (*Framework, error) {
	handle, err := dlopen("/System/Library/Frameworks/Security.framework/Security", purego.RTLD_LAZY|purego.RTLD_GLOBAL)
	if err != nil {
		return nil, err
	}

	core, err := cf.Get()
	if err != nil {
		return nil, err
	}
	s := &Framework{CoreFoundation: core}

	// Constants
	var val uintptr
	if val, err = constsym(handle, "kSecClassIdentity"); err == nil {
		s.ClassIdentity = cf.StringRef(val)
	} else {
		return nil, err
	}
	if val, err = constsym(handle, "kSecClassGenericPassword"); err == nil {
		s.ClassGenericPassword = cf.StringRef(val)
	} else {
		return nil, err
	}
	if val, err = constsym(handle, "kSecMatchLimitAll"); err == nil {
		s.MatchLimitAll = cf.StringRef(val)
	} else {
		return nil, err
	}
	if val, err = constsym(handle, "kSecMatchLimitOne"); err == nil {
		s.MatchLimitOne = cf.StringRef(val)
	} else {
		return nil, err
	}
	if val, err = constsym(handle, "kSecClass"); err == nil {
		s.Class = cf.StringRef(val)
	} else {
		return nil, err
	}
	if val, err = constsym(handle, "kSecReturnRef"); err == nil {
		s.ReturnRef = cf.StringRef(val)
	} else {
		return nil, err
	}
	if val, err = constsym(handle, "kSecReturnAttributes"); err == nil {
		s.ReturnAttributes = cf.StringRef(val)
	} else {
		return nil, err
	}
	if val, err = constsym(handle, "kSecReturnData"); err == nil {
		s.ReturnData = cf.StringRef(val)
	} else {
		return nil, err
	}
	if val, err = constsym(handle, "kSecMatchLimit"); err == nil {
		s.MatchLimit = cf.StringRef(val)
	} else {
		return nil, err
	}
	if val, err = constsym(handle, "kSecAttrAccount"); err == nil {
		s.AttrAccount = cf.StringRef(val)
	} else {
		return nil, err
	}
	if val, err = constsym(handle, "kSecAttrService"); err == nil {
		s.AttrService = cf.StringRef(val)
	} else {
		return nil, err
	}
	if val, err = constsym(handle, "kSecAttrLabel"); err == nil {
		s.AttrLabel = cf.StringRef(val)
	} else {
		return nil, err
	}
	if val, err = constsym(handle, "kSecAttrGeneric"); err == nil {
		s.AttrGeneric = cf.StringRef(val)
	} else {
		return nil, err
	}
	if val, err = constsym(handle, "kSecValueData"); err == nil {
		s.ValueData = cf.StringRef(val)
	} else {
		return nil, err
	}
	if val, err = constsym(handle, "kSecAttrTokenID"); err == nil {
		s.AttrTokenID = cf.StringRef(val)
	} else {
		return nil, err
	}
	if val, err = constsym(handle, "kSecAttrApplicationLabel"); err == nil {
		s.AttrApplicationLabel = cf.StringRef(val)
	} else {
		return nil, err
	}
	if val, err = constsym(handle, "kSecAttrKeySizeInBits"); err == nil {
		s.AttrKeySizeInBits = cf.StringRef(val)
	} else {
		return nil, err
	}
	if val, err = constsym(handle, "kSecValueRef"); err == nil {
		s.ValueRef = cf.StringRef(val)
	} else {
		return nil, err
	}
	if val, err = constsym(handle, "kSecCodeInfoCdHashes"); err == nil {
		s.CodeInfoCdHashes = cf.StringRef(val)
	} else {
		return nil, err
	}
	if val, err = constsym(handle, "kSecCodeInfoDigestAlgorithms"); err == nil {
		s.CodeInfoDigestAlgorithms = cf.StringRef(val)
	} else {
		return nil, err
	}
	for _, item := range []struct {
		name string
		dest *cf.StringRef
	}{
		{"kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly", &s.AttrAccessibleAfterFirstUnlockThisDeviceOnly},
		{"kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly", &s.AttrAccessibleWhenPasscodeSetThisDeviceOnly},
		{"kSecClassCertificate", &s.ClassCertificate},
		{"kSecClassKey", &s.ClassKey},
		{"kSecAttrKeyType", &s.AttrKeyType},
		{"kSecAttrKeyClass", &s.AttrKeyClass},
		{"kSecAttrKeyClassPrivate", &s.AttrKeyClassPrivate},
		{"kSecAttrKeyClassPublic", &s.AttrKeyClassPublic},
		{"kSecAttrKeyTypeECSECPrimeRandom", &s.AttrKeyTypeECSECPrimeRandom},
		{"kSecAttrTokenIDSecureEnclave", &s.AttrTokenIDSecureEnclave},
		{"kSecAttrIsPermanent", &s.AttrIsPermanent},
		{"kSecPrivateKeyAttrs", &s.PrivateKeyAttrs},
		{"kSecAttrAccessibleWhenUnlockedThisDeviceOnly", &s.AttrAccessibleWhenUnlockedThisDeviceOnly},
		{"kSecAttrSynchronizable", &s.AttrSynchronizable},
		{"kSecAttrSynchronizableAny", &s.AttrSynchronizableAny},
		{"kSecAttrAccessible", &s.AttrAccessible},
		{"kSecAttrAccessibleWhenUnlocked", &s.AttrAccessibleWhenUnlocked},
		{"kSecAttrAccessibleAfterFirstUnlock", &s.AttrAccessibleAfterFirstUnlock},
		{"kSecUseDataProtectionKeychain", &s.UseDataProtectionKeychain},
		{"kSecAttrAccessGroup", &s.AttrAccessGroup},
		{"kSecAttrAccessControl", &s.AttrAccessControl},
		{"kSecUseAuthenticationContext", &s.UseAuthenticationContext},
		{"kSecCodeInfoTeamIdentifier", &s.CodeInfoTeamIdentifier},
	} {
		if *item.dest, err = loadCFString(handle, item.name); err != nil {
			return nil, err
		}
	}

	s.CodeSignatureHashSHA1 = 1
	s.CodeSignatureHashSHA256 = 2
	s.CodeSignatureHashSHA256Truncated = 3
	s.CodeSignatureHashSHA384 = 4
	s.CodeSignatureHashSHA512 = 5

	if val, err = constsym(handle, "kSecKeyAlgorithmECDSASignatureDigestX962SHA256"); err == nil {
		s.KeyAlgorithmECDSASignatureDigestX962SHA256 = SecKeyAlgorithm(val)
	} else {
		return nil, err
	}
	if val, err = constsym(handle, "kSecKeyAlgorithmECDSASignatureDigestX962SHA384"); err == nil {
		s.KeyAlgorithmECDSASignatureDigestX962SHA384 = SecKeyAlgorithm(val)
	} else {
		return nil, err
	}
	if val, err = constsym(handle, "kSecKeyAlgorithmECDSASignatureDigestX962SHA512"); err == nil {
		s.KeyAlgorithmECDSASignatureDigestX962SHA512 = SecKeyAlgorithm(val)
	} else {
		return nil, err
	}
	if val, err = constsym(handle, "kSecKeyAlgorithmECDHKeyExchangeStandard"); err == nil {
		s.KeyAlgorithmECDHKeyExchangeStandard = SecKeyAlgorithm(val)
	} else {
		return nil, err
	}

	// Functions
	if s.SecKeychainItemModifyAttributesAndData, err = registerFunc[func(item SecKeychainItemRef, attributes unsafe.Pointer, length uint32, data *byte) OSStatus](handle, "SecKeychainItemModifyAttributesAndData"); err != nil {
		return nil, err
	}
	if s.SecKeychainItemDelete, err = registerFunc[func(item SecKeychainItemRef) OSStatus](handle, "SecKeychainItemDelete"); err != nil {
		return nil, err
	}
	if s.KeychainCopyDefault, err = registerFunc[func(keychain *uintptr) OSStatus](handle, "SecKeychainCopyDefault"); err != nil {
		return nil, err
	}
	if s.ItemImport, err = registerFunc[func(data cf.DataRef, name cf.StringRef, format, itemType *uint32, flags uint32, keyParams unsafe.Pointer, keychain uintptr, out *cf.ArrayRef) OSStatus](handle, "SecItemImport"); err != nil {
		return nil, err
	}
	if s.KeyCreateRandomKey, err = registerFunc[func(cf.DictionaryRef, *cf.ErrorRef) SecKeyRef](handle, "SecKeyCreateRandomKey"); err != nil {
		return nil, err
	}
	if s.KeyCreateWithData, err = registerFunc[func(cf.DataRef, cf.DictionaryRef, *cf.ErrorRef) SecKeyRef](handle, "SecKeyCreateWithData"); err != nil {
		return nil, err
	}
	if s.KeyIsAlgorithmSupported, err = registerFunc[func(SecKeyRef, cf.Index, SecKeyAlgorithm) bool](handle, "SecKeyIsAlgorithmSupported"); err != nil {
		return nil, err
	}
	if s.ItemCopyMatching, err = registerFunc[func(query cf.DictionaryRef, res *cf.TypeRef) OSStatus](handle, "SecItemCopyMatching"); err != nil {
		return nil, err
	}
	if s.ItemAdd, err = registerFunc[func(attributes cf.DictionaryRef, result *cf.TypeRef) OSStatus](handle, "SecItemAdd"); err != nil {
		return nil, err
	}
	if s.ItemUpdate, err = registerFunc[func(query cf.DictionaryRef, attributes cf.DictionaryRef) OSStatus](handle, "SecItemUpdate"); err != nil {
		return nil, err
	}
	if s.ItemDelete, err = registerFunc[func(query cf.DictionaryRef) OSStatus](handle, "SecItemDelete"); err != nil {
		return nil, err
	}
	if s.AccessControlCreateWithFlags, err = registerFunc[func(allocator cf.AllocatorRef, protection cf.TypeRef, flags uint64, err *cf.ErrorRef) SecAccessControlRef](handle, "SecAccessControlCreateWithFlags"); err != nil {
		return nil, err
	}
	if s.CopyErrorMessageString, err = registerFunc[func(s OSStatus, reserved uintptr) cf.StringRef](handle, "SecCopyErrorMessageString"); err != nil {
		return nil, err
	}
	if s.CodeCopySelf, err = registerFunc[func(flags uint32, code *SecCodeRef) OSStatus](handle, "SecCodeCopySelf"); err != nil {
		return nil, err
	}
	if s.CodeCheckValidity, err = registerFunc[func(code SecCodeRef, flags uint32, requirement cf.TypeRef) OSStatus](handle, "SecCodeCheckValidity"); err != nil {
		return nil, err
	}
	if s.CodeCopySigningInformation, err = registerFunc[func(code SecStaticCodeRef, flags uint32, information *cf.DictionaryRef) OSStatus](handle, "SecCodeCopySigningInformation"); err != nil {
		return nil, err
	}
	if s.KeyCopyAttributes, err = registerFunc[func(key SecKeyRef) cf.DictionaryRef](handle, "SecKeyCopyAttributes"); err != nil {
		return nil, err
	}
	if s.KeyCopyPublicKey, err = registerFunc[func(key SecKeyRef) SecKeyRef](handle, "SecKeyCopyPublicKey"); err != nil {
		return nil, err
	}
	if s.KeyCopyExternalRepresentation, err = registerFunc[func(key SecKeyRef, errOut *cf.ErrorRef) cf.DataRef](handle, "SecKeyCopyExternalRepresentation"); err != nil {
		return nil, err
	}
	if s.KeyCreateSignature, err = registerFunc[func(key SecKeyRef, algorithm SecKeyAlgorithm, signedData cf.DataRef, errOut *cf.ErrorRef) cf.DataRef](handle, "SecKeyCreateSignature"); err != nil {
		return nil, err
	}
	if s.KeyCopyKeyExchangeResult, err = registerFunc[func(privateKey SecKeyRef, algorithm SecKeyAlgorithm, publicKey SecKeyRef, parameters cf.DictionaryRef, errOut *cf.ErrorRef) cf.DataRef](handle, "SecKeyCopyKeyExchangeResult"); err != nil {
		return nil, err
	}
	if s.IdentityCopyPrivateKey, err = registerFunc[func(identity SecIdentityRef, privateKey *SecKeyRef) OSStatus](handle, "SecIdentityCopyPrivateKey"); err != nil {
		return nil, err
	}
	if s.IdentityCopyCertificate, err = registerFunc[func(identity SecIdentityRef, certificate *SecCertificateRef) OSStatus](handle, "SecIdentityCopyCertificate"); err != nil {
		return nil, err
	}
	if s.CertificateCopyData, err = registerFunc[func(certificate SecCertificateRef) cf.DataRef](handle, "SecCertificateCopyData"); err != nil {
		return nil, err
	}
	if s.CertificateCreateWithData, err = registerFunc[func(allocator cf.AllocatorRef, data cf.DataRef) SecCertificateRef](handle, "SecCertificateCreateWithData"); err != nil {
		return nil, err
	}
	if s.PolicyCreateBasicX509, err = registerFunc[func() SecPolicyRef](handle, "SecPolicyCreateBasicX509"); err != nil {
		return nil, err
	}
	if s.PolicyCreateSSL, err = registerFunc[func(server uint8, hostname cf.StringRef) SecPolicyRef](handle, "SecPolicyCreateSSL"); err != nil {
		return nil, err
	}
	if s.TrustCreateWithCertificates, err = registerFunc[func(certificates cf.ArrayRef, policies cf.ArrayRef, trust *SecTrustRef) OSStatus](handle, "SecTrustCreateWithCertificates"); err != nil {
		return nil, err
	}
	if s.TrustSetNetworkFetchAllowed, err = registerFunc[func(trust SecTrustRef, allowed uint8) OSStatus](handle, "SecTrustSetNetworkFetchAllowed"); err != nil {
		return nil, err
	}
	if s.TrustSetAnchorCertificates, err = registerFunc[func(trust SecTrustRef, anchorCertificates cf.ArrayRef) OSStatus](handle, "SecTrustSetAnchorCertificates"); err != nil {
		return nil, err
	}
	if s.TrustSetAnchorCertificatesOnly, err = registerFunc[func(trust SecTrustRef, anchorOnly uint8) OSStatus](handle, "SecTrustSetAnchorCertificatesOnly"); err != nil {
		return nil, err
	}
	if s.TrustEvaluateWithError, err = registerFunc[func(trust SecTrustRef, errOut *cf.ErrorRef) bool](handle, "SecTrustEvaluateWithError"); err != nil {
		return nil, err
	}
	if s.TrustCopyCertificateChain, err = registerFunc[func(trust SecTrustRef) cf.ArrayRef](handle, "SecTrustCopyCertificateChain"); err != nil {
		return nil, err
	}

	loadOptionalMLDSASymbols(
		s,
		func(name string) (uintptr, error) { return constsym(handle, name) },
		func() (uintptr, error) { return purego.Dlsym(handle, "SecKeyCreateMLDSASignature") },
		func(symbol uintptr) (MLDSASignatureFunc, error) {
			var fn MLDSASignatureFunc
			purego.RegisterFunc(&fn, symbol)
			return fn, nil
		},
	)

	loadOptionalMLKEMSymbols(
		s,
		func(name string) (uintptr, error) { return constsym(handle, name) },
		func() (uintptr, error) { return purego.Dlsym(handle, "SecKeyCreateDecapsulatedKey") },
		func(symbol uintptr) (DecapsulateFunc, error) {
			var fn DecapsulateFunc
			purego.RegisterFunc(&fn, symbol)
			return fn, nil
		},
	)

	loadOptionalCurve25519Symbols(s, func(name string) (uintptr, error) { return constsym(handle, name) })

	return s, nil
}

func loadCFString(handle uintptr, name string) (cf.StringRef, error) {
	val, err := constsym(handle, name)
	if err != nil {
		return 0, err
	}
	return cf.StringRef(val), nil
}
