//go:build darwin

package keychain

import (
	"crypto"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hpke"
	"errors"
	"runtime"
	"testing"
)

func TestCheckEd25519Options(t *testing.T) {
	for _, opts := range []crypto.SignerOpts{nil, crypto.Hash(0), &ed25519.Options{}} {
		if err := checkEd25519Options(opts); err != nil {
			t.Errorf("rejected %#v: %v", opts, err)
		}
	}
	for _, opts := range []crypto.SignerOpts{crypto.SHA512, &ed25519.Options{Hash: crypto.SHA512}, &ed25519.Options{Context: "ctx"}} {
		if err := checkEd25519Options(opts); !errors.Is(err, ErrUnsupportedAlgorithm) {
			t.Errorf("accepted %#v: %v", opts, err)
		}
	}
}

func TestSecureEnclaveEd25519(t *testing.T) {
	requireSecureEnclave(t)
	key, err := CreateSecureEnclaveKey(SecureEnclaveKeyOptions{
		Algorithm:     SecureEnclaveEd25519,
		AccessControl: &AccessControl{Protection: AccessibleAfterFirstUnlockThisDeviceOnly},
	})
	if errors.Is(err, ErrUnsupportedAlgorithm) {
		t.Skipf("Ed25519 unavailable: %v", err)
	}
	if err != nil {
		t.Fatal(err)
	}
	if key.Algorithm() != SecureEnclaveEd25519 {
		t.Fatalf("algorithm %v", key.Algorithm())
	}
	pub, ok := key.Public().(ed25519.PublicKey)
	if !ok {
		t.Fatalf("public key type %T", key.Public())
	}
	pub[0] ^= 0xff
	if pub.Equal(key.Public()) {
		t.Fatal("Public aliases the key's own value")
	}
	verifyEnclaveEd25519(t, key)
	if _, err := key.Sign(nil, make([]byte, 64), crypto.SHA512); err == nil {
		t.Fatal("accepted Ed25519ph")
	}

	loaded, err := LoadSecureEnclaveKey(key.DataRepresentation(), SecureEnclaveLoadOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if loaded.Algorithm() != SecureEnclaveEd25519 || !key.Public().(ed25519.PublicKey).Equal(loaded.Public()) {
		t.Fatal("key changed on reload")
	}
	copied := *loaded
	loaded = nil
	runtime.GC()
	verifyEnclaveEd25519(t, &copied)

	if _, err := LoadSecureEnclaveECDHKey(key.DataRepresentation(), SecureEnclaveLoadOptions{}); err == nil {
		t.Fatal("ECDH loader accepted an Ed25519 key")
	}
}

func verifyEnclaveEd25519(t *testing.T, key *SecureEnclaveKey) {
	t.Helper()
	message := []byte("Secure Enclave Ed25519 test")
	pub := key.Public().(ed25519.PublicKey)
	for _, opts := range []crypto.SignerOpts{nil, crypto.Hash(0), &ed25519.Options{}} {
		signature, err := key.Sign(nil, message, opts)
		if err != nil {
			t.Fatal(err)
		}
		if !ed25519.Verify(pub, message, signature) {
			t.Fatalf("invalid signature with opts %#v", opts)
		}
		signature[0] ^= 1
		if ed25519.Verify(pub, message, signature) {
			t.Fatal("accepted corrupted signature")
		}
	}
}

func TestSecureEnclaveX25519(t *testing.T) {
	requireSecureEnclave(t)
	key, err := CreateSecureEnclaveECDHKey(SecureEnclaveECDHKeyOptions{
		Curve:         ecdh.X25519(),
		AccessControl: &AccessControl{Protection: AccessibleAfterFirstUnlockThisDeviceOnly},
	})
	if errors.Is(err, ErrUnsupportedAlgorithm) {
		t.Skipf("X25519 unavailable: %v", err)
	}
	if err != nil {
		t.Fatal(err)
	}
	if key.Curve() != ecdh.X25519() {
		t.Fatalf("curve %v", key.Curve())
	}
	verifyEnclaveECDH(t, key)

	// A low-order peer gives an all-zero secret, which crypto/ecdh rejects.
	lowOrder, err := ecdh.X25519().NewPublicKey(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	if shared, err := key.ECDH(lowOrder); err == nil {
		t.Fatalf("accepted low-order peer: %x", shared)
	}

	loaded, err := LoadSecureEnclaveECDHKey(key.DataRepresentation(), SecureEnclaveLoadOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if loaded.Curve() != ecdh.X25519() || !loaded.PublicKey().Equal(key.PublicKey()) {
		t.Fatal("key changed on reload")
	}
	copied := *loaded
	loaded = nil
	runtime.GC()
	verifyEnclaveECDH(t, &copied)

	if _, err := LoadSecureEnclaveKey(key.DataRepresentation(), SecureEnclaveLoadOptions{}); err == nil {
		t.Fatal("signing-key loader accepted an X25519 key")
	}

	// MLKEM768-X25519 (X-Wing) with both halves in hardware.
	kem, err := CreateSecureEnclaveDecapsulationKey(SecureEnclaveKEMKeyOptions{
		AccessControl: &AccessControl{Protection: AccessibleAfterFirstUnlockThisDeviceOnly},
	})
	if errors.Is(err, ErrUnsupportedAlgorithm) {
		t.Skipf("ML-KEM unavailable: %v", err)
	}
	if err != nil {
		t.Fatal(err)
	}
	private, err := hpke.NewHybridPrivateKey(kem, key)
	if err != nil {
		t.Fatal(err)
	}
	if private.KEM().ID() != hpke.MLKEM768X25519().ID() {
		t.Fatalf("KEM %#x", private.KEM().ID())
	}
	hpkeRoundTrip(t, private)
}
