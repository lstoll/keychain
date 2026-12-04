//go:build darwin

package keychain

import (
	"errors"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
)

// requireIntegration skips unless KEYCHAIN_INTEGRATION=1. Integration tests
// touch this machine's real keychain or Secure Enclave without needing a human.
func requireIntegration(t *testing.T) {
	t.Helper()
	if os.Getenv("KEYCHAIN_INTEGRATION") != "1" {
		t.Skip("KEYCHAIN_INTEGRATION is not set to 1")
	}
}

// requireInteractive skips unless KEYCHAIN_INTERACTIVE=1. Interactive tests
// show prompts that need a human.
func requireInteractive(t *testing.T) {
	t.Helper()
	if os.Getenv("KEYCHAIN_INTERACTIVE") != "1" {
		t.Skip("KEYCHAIN_INTERACTIVE is not set to 1")
	}
}

var (
	seProbeOnce sync.Once
	seProbeErr  error
)

// requireSecureEnclave requires integration tests and a usable Secure Enclave.
// A probe failure is fatal where a Secure Enclave is expected (Apple silicon,
// not a VM) and a skip otherwise.
func requireSecureEnclave(t *testing.T) {
	t.Helper()
	requireIntegration(t)
	seProbeOnce.Do(func() {
		_, seProbeErr = CreateSecureEnclaveKey(SecureEnclaveKeyOptions{Algorithm: SecureEnclaveP256})
	})
	if seProbeErr == nil {
		return
	}
	if secureEnclaveExpected() {
		t.Fatalf("Secure Enclave expected but unavailable: %v", seProbeErr)
	}
	t.Skipf("Secure Enclave unavailable: %v", seProbeErr)
}

// requireSecureEnclaveAlgorithm handles an ErrUnsupportedAlgorithm from
// creating a key with an optional or undocumented algorithm (ML-DSA, ML-KEM,
// P-384, Ed25519, X25519). It skips where the algorithm may legitimately be
// missing, but fails where it has been verified to work, so an OS update that
// drops one is caught rather than silently skipped. Other errors are left for
// the caller.
func requireSecureEnclaveAlgorithm(t *testing.T, err error, name string) {
	t.Helper()
	if !errors.Is(err, ErrUnsupportedAlgorithm) {
		return
	}
	if secureEnclaveAlgorithmsExpected() {
		t.Fatalf("%s expected on this Mac but unavailable (set KEYCHAIN_SE_FEATURES_OPTIONAL=1 to skip): %v", name, err)
	}
	t.Skipf("%s unavailable: %v", name, err)
}

// secureEnclaveAlgorithmsExpected reports whether every optional algorithm
// should be present: Apple silicon outside a VM, on macOS 27 or later, where
// they have all been verified.
func secureEnclaveAlgorithmsExpected() bool {
	if os.Getenv("KEYCHAIN_SE_FEATURES_OPTIONAL") == "1" || !secureEnclaveExpected() {
		return false
	}
	out, err := exec.Command("sysctl", "-n", "kern.osproductversion").Output()
	if err != nil {
		return false
	}
	major, _, _ := strings.Cut(strings.TrimSpace(string(out)), ".")
	n, err := strconv.Atoi(major)
	return err == nil && n >= 27
}

func secureEnclaveExpected() bool {
	return runtime.GOARCH == "arm64" && !isVM()
}

func isVM() bool {
	out, err := exec.Command("sysctl", "-n", "kern.hv_vmm_present").Output()
	if err != nil {
		return false
	}
	return strings.TrimSpace(string(out)) == "1"
}
