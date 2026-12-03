//go:build darwin

package security

import (
	"errors"
	"testing"

	cf "lds.li/keychain/internal/corefoundation"
)

func TestOptionalMLKEMSymbolsCanBeMissingIndependently(t *testing.T) {
	decapsulate := func(SecKeyRef, SecKeyAlgorithm, cf.DataRef, *cf.ErrorRef) cf.DataRef { return 0 }
	missing := errors.New("symbol unavailable")
	f := &Framework{AttrLabel: 77}
	values := map[string]uintptr{
		"kSecAttrKeyTypeMLKEM":     101,
		"kSecAttrKeySizeMLKEM768":  102,
		"kSecKeyAlgorithmKEMMLKEM": 103,
	}
	loadOptionalMLKEMSymbols(
		f,
		func(name string) (uintptr, error) {
			if v, ok := values[name]; ok {
				return v, nil
			}
			return 0, missing
		},
		func() (uintptr, error) { return 104, nil },
		func(uintptr) (DecapsulateFunc, error) { return decapsulate, nil },
	)
	if !f.SupportsMLKEM(768) {
		t.Fatal("ML-KEM-768 availability was lost with ML-KEM-1024 absent")
	}
	if f.SupportsMLKEM(1024) || f.SupportsMLKEM(512) {
		t.Fatal("reported a parameter set available without its size constant")
	}
	withoutFunction := *f
	withoutFunction.KeyCreateDecapsulatedKey = nil
	if withoutFunction.SupportsMLKEM(768) {
		t.Fatal("reported ML-KEM available without the decapsulation function")
	}
	if f.AttrLabel != 77 {
		t.Fatal("optional loader changed unrelated framework fields")
	}

	older := &Framework{AttrLabel: 88}
	loadOptionalMLKEMSymbols(
		older,
		func(string) (uintptr, error) { return 0, missing },
		func() (uintptr, error) { return 0, missing },
		func(uintptr) (DecapsulateFunc, error) { return nil, missing },
	)
	if older.AttrLabel != 88 || older.SupportsMLKEM(768) || older.SupportsMLKEM(1024) {
		t.Fatal("missing optional symbols corrupted the base framework or appeared supported")
	}
	if (*Framework)(nil).SupportsMLKEM(768) {
		t.Fatal("nil framework reported support")
	}
}
