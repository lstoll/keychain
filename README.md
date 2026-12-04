# keychain
[![Go Reference](https://pkg.go.dev/badge/lds.li/keychain.svg)](https://pkg.go.dev/lds.li/keychain?GOOS=darwin)

Go access to the macOS Keychain and Secure Enclave, using
[purego](https://github.com/ebitengine/purego) to support easy using in
cross-compiled binaries.

## Passwords

`PasswordStore` stores passwords under a service:

```go
store, err := keychain.NewPasswordStore(keychain.PasswordStoreOptions{
    Service: "example.com/my-tool",
})
// Handle err.
err = store.Set("alice", []byte("password"))
// Handle err.
password, err := store.Get("alice")
// Handle err.
```

By default it uses the file-backed keychain, which works from ad-hoc binaries.
Changing the binary will cause a user prompt to grant permissions, unless the
binary is signed with a valid ID. Use `Backend: keychain.BackendDataProtection`
for protection classes, authentication constraints, access groups, or iCloud
synchronization. This will require the binaries to be signed by a valid
developer ID.

## Cache

`Cache` stores replaceable secrets, such as OAuth2 tokens, in the file keychain.
By default, it records `BinaryIdentity()` with each entry. When the identity
changes, it deletes the stale entry without reading its secret and reports a
miss, avoiding the usual access prompt after a rebuild.

Use a dedicated service, `Cache` treats every item in the service as a cache
entry.

```go
c, err := keychain.NewCache(keychain.CacheOptions{Service: "com.example.mytool.cache"})
// Handle err.
tok, ok, err := c.Get("oauth2-token")
// Handle err.
if !ok {
    // Obtain a fresh token, then cache it.
    err = c.Put("oauth2-token", newTokenJSON, "mytool OAuth2 token")
    // Handle err.
}
```

## Secure Enclave keys

Create a signing key without adding a keychain item:

```go
key, err := keychain.CreateSecureEnclaveKey(keychain.SecureEnclaveKeyOptions{
    Algorithm: keychain.SecureEnclaveMLDSA65,
    AccessControl: &keychain.AccessControl{
        Protection: keychain.AccessibleWhenUnlockedThisDeviceOnly,
        Flags:      keychain.AccessControlUserPresence,
    },
})
// Handle err.
blob := key.DataRepresentation() // Save in protected storage.
loaded, err := keychain.LoadSecureEnclaveKey(blob, keychain.SecureEnclaveLoadOptions{})
// Handle err. Both key and loaded implement crypto.Signer.
```

`Algorithm` is required, and there is no automatic fallback. ML-DSA-65 and
ML-DSA-87 need Go 1.27 and macOS Tahoe (26) or later; `keychain.SecureEnclaveP384`
is the interim choice where they are unavailable. Apple documents only P-256
for the Secure Enclave, but current hardware also supports P-384 and Ed25519.
An unavailable algorithm fails with an error wrapping `ErrUnsupportedAlgorithm`,
so callers can pick another one explicitly:

```go
key, err := keychain.CreateSecureEnclaveKey(keychain.SecureEnclaveKeyOptions{Algorithm: keychain.SecureEnclaveMLDSA65})
if errors.Is(err, keychain.ErrUnsupportedAlgorithm) {
    key, err = keychain.CreateSecureEnclaveKey(keychain.SecureEnclaveKeyOptions{Algorithm: keychain.SecureEnclaveP384})
}
```

`SecureEnclaveP256` and `SecureEnclaveEd25519` are deprecated: the NSA advisory
of December 2026 suggests 256-bit elliptic curves, including Curve25519, may be
significantly weaker than expected. They remain for hardware without the
alternatives.

The returned representation is an opaque blob, that is bound to the machine it
was created on. It can not be used on any other hardware. This is useful for
DPoP signing keys, where the blob can be cached alongside the respective
access/refresh token.

ML-KEM-768 and ML-KEM-1024 decapsulation keys are also supported on macOS Tahoe
(26) and later. They implement `crypto.Decapsulator`, so they work with
`crypto/hpke`:

```go
key, err := keychain.CreateSecureEnclaveDecapsulationKey(keychain.SecureEnclaveKEMKeyOptions{
    Algorithm: keychain.SecureEnclaveMLKEM1024,
})
// Handle err.
priv, err := hpke.NewMLKEMPrivateKey(key)
// Handle err. Senders encrypt to priv.PublicKey(); hpke.Open decapsulates in the Secure Enclave.
```

Encapsulation uses only the public key (`key.Encapsulator()`, a
`crypto/mlkem` key), so it does not need the Secure Enclave.
`LoadSecureEnclaveDecapsulationKey` restores a key from its
`DataRepresentation`.

`CreateSecureEnclaveECDHKey` makes a P-384, P-256 or X25519 key-agreement key
implementing `ecdh.KeyExchanger`, for `hpke.NewDHKEMPrivateKey`; the curve is
required. Combined with an ML-KEM key, both halves of the MLKEM1024-P384,
MLKEM768-P256 or MLKEM768-X25519 (X-Wing) hybrid stay in the Secure Enclave.
P-256 and X25519 are deprecated on their own, but remain appropriate as the
classical half of a hybrid, whose security rests on ML-KEM:

```go
priv, err := hpke.NewHybridPrivateKey(kemKey, ecdhKey)
```

## Identities

`ListIdentities` and `GetIdentity` find existing certificate/private-key pairs,
including CryptoTokenKit identities. `Identity.Signer` returns a
`crypto.Signer`, `Identity.CertificateChain` builds a chain with SecTrust.
`sc_auth create-ctk-identity` can be used to create hardware-backed identities.

