//go:build darwin

package keychain

import (
	"bytes"
	"crypto/ecdh"
	"crypto/hpke"
	"crypto/rand"
	"runtime"
	"testing"
)

func TestSecureEnclaveECDHKeyValidation(t *testing.T) {
	var zero *SecureEnclaveECDHKey
	if zero.PublicKey() != nil || zero.DataRepresentation() != nil || zero.Curve() != nil {
		t.Fatal("nil key returned values")
	}
	peer, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := zero.ECDH(peer.PublicKey()); err == nil {
		t.Fatal("nil key performed ECDH")
	}
	if _, err := new(SecureEnclaveECDHKey).ECDH(peer.PublicKey()); err == nil {
		t.Fatal("zero key performed ECDH")
	}
	if _, err := LoadSecureEnclaveECDHKey(nil, SecureEnclaveLoadOptions{}); err == nil {
		t.Fatal("accepted empty representation")
	}
	// There is no default curve.
	if _, err := CreateSecureEnclaveECDHKey(SecureEnclaveECDHKeyOptions{}); err == nil {
		t.Fatal("accepted unset curve")
	}
	for _, curve := range []ecdh.Curve{ecdh.P521()} {
		if _, err := CreateSecureEnclaveECDHKey(SecureEnclaveECDHKeyOptions{Curve: curve}); err == nil {
			t.Fatalf("accepted curve %v", curve)
		}
	}
}

func TestSecureEnclaveECDHP384(t *testing.T) {
	requireSecureEnclave(t)
	key, err := CreateSecureEnclaveECDHKey(SecureEnclaveECDHKeyOptions{
		Curve:         ecdh.P384(),
		AccessControl: &AccessControl{Protection: AccessibleAfterFirstUnlockThisDeviceOnly},
	})
	requireSecureEnclaveAlgorithm(t, err, "P-384")
	if err != nil {
		t.Fatal(err)
	}
	if key.Curve() != ecdh.P384() {
		t.Fatalf("curve %v", key.Curve())
	}
	verifyEnclaveECDH(t, key)
	p256, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := key.ECDH(p256.PublicKey()); err == nil {
		t.Fatal("accepted P-256 peer for P-384 key")
	}
	loaded, err := LoadSecureEnclaveECDHKey(key.DataRepresentation(), SecureEnclaveLoadOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if loaded.Curve() != ecdh.P384() || !loaded.PublicKey().Equal(key.PublicKey()) {
		t.Fatal("key changed on reload")
	}
	verifyEnclaveECDH(t, loaded)

	// MLKEM1024-P384 with both halves in hardware.
	kem, err := CreateSecureEnclaveDecapsulationKey(SecureEnclaveKEMKeyOptions{
		Algorithm:     SecureEnclaveMLKEM1024,
		AccessControl: &AccessControl{Protection: AccessibleAfterFirstUnlockThisDeviceOnly},
	})
	requireSecureEnclaveAlgorithm(t, err, "ML-KEM")
	if err != nil {
		t.Fatal(err)
	}
	private, err := hpke.NewHybridPrivateKey(kem, key)
	if err != nil {
		t.Fatal(err)
	}
	if private.KEM().ID() != hpke.MLKEM1024P384().ID() {
		t.Fatalf("KEM %#x", private.KEM().ID())
	}
	hpkeRoundTrip(t, private)
}

func TestSecureEnclaveECDH(t *testing.T) {
	requireSecureEnclave(t)
	key, err := CreateSecureEnclaveECDHKey(SecureEnclaveECDHKeyOptions{
		Curve:         ecdh.P256(),
		AccessControl: &AccessControl{Protection: AccessibleAfterFirstUnlockThisDeviceOnly},
	})
	if err != nil {
		t.Fatal(err)
	}
	verifyEnclaveECDH(t, key)

	// Wrong curves and nil peers are rejected before the native call.
	x25519, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p384, err := ecdh.P384().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for _, remote := range []*ecdh.PublicKey{nil, x25519.PublicKey(), p384.PublicKey()} {
		if _, err := key.ECDH(remote); err == nil {
			t.Fatalf("accepted peer %v", remote)
		}
	}

	blob := key.DataRepresentation()
	loaded, err := LoadSecureEnclaveECDHKey(blob, SecureEnclaveLoadOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if !loaded.PublicKey().Equal(key.PublicKey()) {
		t.Fatal("key changed on reload")
	}
	blob[0] ^= 0xff
	if bytes.Equal(blob, key.DataRepresentation()) {
		t.Fatal("representation aliases internal data")
	}
	copied := *loaded
	loaded = nil
	runtime.GC()
	verifyEnclaveECDH(t, &copied)

	// The ECDH loader rejects ML-KEM keys.
	kem, err := CreateSecureEnclaveDecapsulationKey(SecureEnclaveKEMKeyOptions{Algorithm: SecureEnclaveMLKEM768})
	requireSecureEnclaveAlgorithm(t, err, "ML-KEM")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := LoadSecureEnclaveECDHKey(kem.DataRepresentation(), SecureEnclaveLoadOptions{}); err == nil {
		t.Fatal("ECDH loader accepted an ML-KEM key")
	}
}

func verifyEnclaveECDH(t *testing.T, key *SecureEnclaveECDHKey) {
	t.Helper()
	// The Secure Enclave and crypto/ecdh agree on the shared secret.
	peer, err := key.Curve().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	got, err := key.ECDH(peer.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	want, err := peer.ECDH(key.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("shared secret mismatch:\n got %x\nwant %x", got, want)
	}

	private, err := hpke.NewDHKEMPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	if private.KEM().ID() != hpke.DHKEM(key.Curve()).ID() {
		t.Fatalf("KEM %#x", private.KEM().ID())
	}
	hpkeRoundTrip(t, private)
}

// TestSecureEnclaveHybridHPKE runs MLKEM768-P256 with both halves in hardware.
func TestSecureEnclaveHybridHPKE(t *testing.T) {
	requireSecureEnclave(t)
	kem, err := CreateSecureEnclaveDecapsulationKey(SecureEnclaveKEMKeyOptions{
		Algorithm:     SecureEnclaveMLKEM768,
		AccessControl: &AccessControl{Protection: AccessibleAfterFirstUnlockThisDeviceOnly},
	})
	requireSecureEnclaveAlgorithm(t, err, "ML-KEM")
	if err != nil {
		t.Fatal(err)
	}
	dh, err := CreateSecureEnclaveECDHKey(SecureEnclaveECDHKeyOptions{
		Curve:         ecdh.P256(),
		AccessControl: &AccessControl{Protection: AccessibleAfterFirstUnlockThisDeviceOnly},
	})
	if err != nil {
		t.Fatal(err)
	}
	private, err := hpke.NewHybridPrivateKey(kem, dh)
	if err != nil {
		t.Fatal(err)
	}
	if private.KEM().ID() != hpke.MLKEM768P256().ID() {
		t.Fatalf("KEM %#x", private.KEM().ID())
	}
	hpkeRoundTrip(t, private)
}

func hpkeRoundTrip(t *testing.T, private hpke.PrivateKey) {
	t.Helper()
	message := []byte("hello from the Secure Enclave")
	sealed, err := hpke.Seal(private.PublicKey(), hpke.HKDFSHA256(), hpke.AES256GCM(), []byte("info"), message)
	if err != nil {
		t.Fatal(err)
	}
	opened, err := hpke.Open(private, hpke.HKDFSHA256(), hpke.AES256GCM(), []byte("info"), sealed)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(opened, message) {
		t.Fatal("HPKE plaintext mismatch")
	}
}
