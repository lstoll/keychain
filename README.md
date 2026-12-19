# keychain
[![Go Reference](https://pkg.go.dev/badge/lds.li/keychain.svg)](https://pkg.go.dev/lds.li/keychain?GOOS=darwin)

Go access to the macOS Keychain and Secure Enclave, using
[purego](https://github.com/ebitengine/purego) so cross-compiled binaries work
without cgo.

## Passwords

`PasswordStore` stores passwords under a service name:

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

By default it uses the file-backed keychain, which works from ad-hoc signed
binaries. Rebuilding the binary will trigger a user prompt to grant access
unless the binary is signed with a Developer ID. Use
`Backend: keychain.BackendDataProtection` if you need protection classes,
authentication constraints, access groups, or iCloud sync. This requires
signing the binary with a Developer ID.

## Cache

`Cache` stores replaceable secrets, such as OAuth2 tokens, in the file-backed
keychain. By default, it records `BinaryIdentity()` with each entry. When the
binary changes, `Cache` deletes the stale entry without reading its secret and
reports a miss, avoiding the usual keychain access prompt after a rebuild.

Use a dedicated service name, as `Cache` treats every item under that service
as a cache entry.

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

Secure Enclave keys are created without adding a keychain item. Instead,
`DataRepresentation()` returns an opaque blob bound to the machine it was
created on. It cannot be used on any other hardware, which makes it a good fit
for things like DPoP signing keys cached alongside an access or refresh token.

### Signing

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

`Algorithm` is required and there is no automatic fallback. ML-DSA-65 and
ML-DSA-87 need Go 1.27 and macOS Tahoe (26) or later, with
`keychain.SecureEnclaveP384` as the interim choice where they are unavailable.
Apple only documents P-256 for the Secure Enclave, though current hardware also
supports P-384 and Ed25519. If an algorithm isn't available, creation fails with
an error wrapping `ErrUnsupportedAlgorithm` so you can fall back explicitly:

```go
key, err := keychain.CreateSecureEnclaveKey(keychain.SecureEnclaveKeyOptions{Algorithm: keychain.SecureEnclaveMLDSA65})
if errors.Is(err, keychain.ErrUnsupportedAlgorithm) {
    key, err = keychain.CreateSecureEnclaveKey(keychain.SecureEnclaveKeyOptions{Algorithm: keychain.SecureEnclaveP384})
}
```

`SecureEnclaveP256` and `SecureEnclaveEd25519` are deprecated: the December 2026
NSA advisory suggests 256-bit elliptic curves, including Curve25519, may be
significantly weaker than expected. They remain available for hardware that
doesn't support the alternatives.

### Key encapsulation and ECDH

ML-KEM-768 and ML-KEM-1024 decapsulation keys are supported on macOS Tahoe (26)
and later. They implement `crypto.Decapsulator` and work directly with
`crypto/hpke`:

```go
key, err := keychain.CreateSecureEnclaveDecapsulationKey(keychain.SecureEnclaveKEMKeyOptions{
    Algorithm: keychain.SecureEnclaveMLKEM1024,
})
// Handle err.
priv, err := hpke.NewMLKEMPrivateKey(key)
// Handle err. Senders encrypt to priv.PublicKey(); hpke.Open decapsulates in the Secure Enclave.
```

Encapsulation only needs the public key (`key.Encapsulator()`, a `crypto/mlkem`
key), so it runs in software without touching the Secure Enclave. Use
`LoadSecureEnclaveDecapsulationKey` to restore a key from its
`DataRepresentation()`.

`CreateSecureEnclaveECDHKey` creates a P-384, P-256, or X25519 key-agreement
key implementing `ecdh.KeyExchanger` for `hpke.NewDHKEMPrivateKey` (the curve
is required). Paired with an ML-KEM key, both halves of an MLKEM1024-P384,
MLKEM768-P256, or MLKEM768-X25519 (X-Wing) hybrid stay in the Secure Enclave:

```go
priv, err := hpke.NewHybridPrivateKey(kemKey, ecdhKey)
```

P-256 and X25519 are deprecated on their own, but they are still fine as the
classical half of a hybrid since the hybrid's security rests on ML-KEM.

## Identities

`ListIdentities` and `GetIdentity` find existing certificate and private-key
pairs, including CryptoTokenKit identities. `Identity.Signer` returns a
`crypto.Signer`, and `Identity.CertificateChain` builds a certificate chain
with SecTrust. You can use `sc_auth create-ctk-identity` to create
hardware-backed identities.

## Experimental cgo bindings

Go 1.28 has an experimental way to call C without a C toolchain
([golang/go#81450](https://github.com/golang/go/issues/81450)). Building with
it replaces purego with `//cgo:` binding pragmas:

```sh
GOEXPERIMENT=cgobindings CGO_ENABLED=bindings go build ./...
```

`CGO_ENABLED=1` with `GOEXPERIMENT=cgobindings` also selects the bindings.
Builds without the experiment, including older Go releases, keep using purego.
