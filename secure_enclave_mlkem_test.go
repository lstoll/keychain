//go:build darwin

package keychain

import (
	"bytes"
	"crypto/hpke"
	"crypto/mlkem"
	"errors"
	"runtime"
	"testing"
)

func TestSecureEnclaveDecapsulationKeyValidation(t *testing.T) {
	var zero *SecureEnclaveDecapsulationKey
	if zero.Encapsulator() != nil || zero.DataRepresentation() != nil || zero.Algorithm() != SecureEnclaveMLKEM768 {
		t.Fatal("nil key returned values")
	}
	if _, err := zero.Decapsulate(make([]byte, mlkem.CiphertextSize768)); err == nil {
		t.Fatal("nil key decapsulated")
	}
	if _, err := new(SecureEnclaveDecapsulationKey).Decapsulate(make([]byte, mlkem.CiphertextSize768)); err == nil {
		t.Fatal("zero key decapsulated")
	}
	if _, err := CreateSecureEnclaveDecapsulationKey(SecureEnclaveKEMKeyOptions{Algorithm: 99}); err == nil {
		t.Fatal("accepted unknown algorithm")
	}
	if _, err := LoadSecureEnclaveDecapsulationKey(nil, SecureEnclaveLoadOptions{}); err == nil {
		t.Fatal("accepted empty representation")
	}
	for algorithm, want := range map[SecureEnclaveKEMAlgorithm]string{
		SecureEnclaveMLKEM768:  "ML-KEM-768",
		SecureEnclaveMLKEM1024: "ML-KEM-1024",
		7:                      "SecureEnclaveKEMAlgorithm(7)",
	} {
		if got := algorithm.String(); got != want {
			t.Errorf("%d: got %q, want %q", int(algorithm), got, want)
		}
	}
}

func TestSecureEnclaveMLKEM(t *testing.T) {
	requireSecureEnclave(t)
	for _, algorithm := range []SecureEnclaveKEMAlgorithm{SecureEnclaveMLKEM768, SecureEnclaveMLKEM1024} {
		t.Run(algorithm.String(), func(t *testing.T) {
			key, err := CreateSecureEnclaveDecapsulationKey(SecureEnclaveKEMKeyOptions{
				Algorithm:     algorithm,
				AccessControl: &AccessControl{Protection: AccessibleAfterFirstUnlockThisDeviceOnly},
			})
			if errors.Is(err, ErrUnsupportedAlgorithm) {
				t.Skipf("ML-KEM unavailable: %v", err)
			}
			if err != nil {
				t.Fatal(err)
			}
			if key.Algorithm() != algorithm {
				t.Fatalf("algorithm: %v", key.Algorithm())
			}
			switch algorithm {
			case SecureEnclaveMLKEM768:
				if _, ok := key.Encapsulator().(*mlkem.EncapsulationKey768); !ok {
					t.Fatalf("encapsulator type %T", key.Encapsulator())
				}
			case SecureEnclaveMLKEM1024:
				if _, ok := key.Encapsulator().(*mlkem.EncapsulationKey1024); !ok {
					t.Fatalf("encapsulator type %T", key.Encapsulator())
				}
			}
			verifyEnclaveMLKEM(t, key)

			// Wrong lengths are rejected before the native call.
			for _, n := range []int{0, algorithm.ciphertextSize() - 1, algorithm.ciphertextSize() + 1} {
				if _, err := key.Decapsulate(make([]byte, n)); err == nil {
					t.Fatalf("accepted %d-byte ciphertext", n)
				}
			}
			// ML-KEM implicit rejection: a tampered ciphertext yields a different key.
			shared, ciphertext := key.Encapsulator().Encapsulate()
			ciphertext[0] ^= 1
			if got, err := key.Decapsulate(ciphertext); err == nil && bytes.Equal(got, shared) {
				t.Fatal("tampered ciphertext produced the original shared key")
			}

			blob := key.DataRepresentation()
			loaded, err := LoadSecureEnclaveDecapsulationKey(blob, SecureEnclaveLoadOptions{})
			if err != nil {
				t.Fatal(err)
			}
			if loaded.Algorithm() != algorithm || !bytes.Equal(loaded.Encapsulator().Bytes(), key.Encapsulator().Bytes()) {
				t.Fatal("key changed on reload")
			}
			// A ciphertext for the original decapsulates with the reloaded key.
			shared, ciphertext = key.Encapsulator().Encapsulate()
			if got, err := loaded.Decapsulate(ciphertext); err != nil || !bytes.Equal(got, shared) {
				t.Fatalf("reloaded key: %x %v", got, err)
			}
			blob[0] ^= 0xff
			if bytes.Equal(blob, key.DataRepresentation()) {
				t.Fatal("representation aliases internal data")
			}
			copied := *loaded
			loaded = nil
			runtime.GC()
			verifyEnclaveMLKEM(t, &copied)

			// Each loader rejects the other key family.
			if _, err := LoadSecureEnclaveKey(key.DataRepresentation(), SecureEnclaveLoadOptions{}); err == nil {
				t.Fatal("signing-key loader accepted an ML-KEM key")
			}
		})
	}
	signer, err := CreateSecureEnclaveKey(SecureEnclaveKeyOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := LoadSecureEnclaveDecapsulationKey(signer.DataRepresentation(), SecureEnclaveLoadOptions{}); err == nil {
		t.Fatal("decapsulation-key loader accepted a P-256 key")
	}
}

func verifyEnclaveMLKEM(t *testing.T, key *SecureEnclaveDecapsulationKey) {
	t.Helper()
	shared, ciphertext := key.Encapsulator().Encapsulate()
	got, err := key.Decapsulate(ciphertext)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, shared) {
		t.Fatal("shared key mismatch")
	}

	// Round trip through crypto/hpke using the hardware key as the recipient.
	private, err := hpke.NewMLKEMPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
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
