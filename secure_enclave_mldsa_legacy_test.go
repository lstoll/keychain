//go:build darwin && !go1.27

package keychain

import (
	"errors"
	"testing"
)

func TestSecureEnclaveMLDSAUnsupportedWithoutStdlib(t *testing.T) {
	requireSecureEnclave(t)
	options := SecureEnclaveKeyOptions{Algorithm: SecureEnclaveMLDSA65, AccessControl: &AccessControl{Protection: AccessibleAfterFirstUnlockThisDeviceOnly}}
	if _, err := CreateSecureEnclaveKey(options); !errors.Is(err, ErrUnsupportedAlgorithm) {
		t.Fatalf("unsupported algorithm: %v", err)
	}
}
