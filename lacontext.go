//go:build darwin

package keychain

import (
	"fmt"
	"runtime"
	"sync"

	"lds.li/keychain/internal/corefoundation"
)

// AuthPolicy is an LAPolicy value.
//
// https://developer.apple.com/documentation/localauthentication/lapolicy
type AuthPolicy int64

const (
	// AuthPolicyDeviceOwnerAuthentication is LAPolicyDeviceOwnerAuthentication
	// (Touch ID, with device passcode fallback).
	AuthPolicyDeviceOwnerAuthentication AuthPolicy = 2
)

const (
	laErrorAuthenticationFailed int64 = -1
	laErrorUserCancel           int64 = -2
	laErrorSystemCancel         int64 = -4
	laErrorAppCancel            int64 = -9
	laErrorNotInteractive       int64 = -1004
)

// AuthContext wraps an LAContext. Use EvaluatePolicy to request authentication,
// or pass it to a store or key to authenticate under that item's access rules.
//
// https://developer.apple.com/documentation/localauthentication/lacontext
type AuthContext struct {
	id    objcID
	owner *authContextState
}

type authContextState struct {
	id      objcID
	cleanup runtime.Cleanup
}

var (
	laOnce              sync.Once
	laErr               error
	maxTouchIDReuseSecs float64
)

// The Objective-C calls are implemented once with purego and once with the
// experimental cgo bindings (GOEXPERIMENT=cgobindings); see
// lacontext_purego_darwin.go and lacontext_cgobindings_darwin.go. Each
// provides objcID and:
//
//	loadLocalAuthentication() (maxTouchIDReuse float64, err error)
//	laContextAlloc() objcID
//	objcInit(id objcID) objcID
//	objcRelease(id objcID)
//	laSetLocalizedReason(id objcID, reason corefoundation.StringRef)
//	laSetTouchIDReuseDuration(id objcID, seconds float64)
//	laEvaluatePolicy(id objcID, policy int64, reason corefoundation.StringRef, reply func(success uint8, nsErr objcID)) (release func())
//	nsErrorCode(nsErr objcID) int64
//	nsErrorDescription(nsErr objcID) string

func initLocalAuthentication() error {
	laOnce.Do(func() {
		maxTouchIDReuseSecs, laErr = loadLocalAuthentication()
		if laErr == nil && maxTouchIDReuseSecs == 0 {
			maxTouchIDReuseSecs = 300 // documented maximum: 5 minutes
		}
	})
	return laErr
}

// NewAuthContext allocates an LAContext. Reuse it across related operations
// to allow Security.framework to reuse successful authentication.
func NewAuthContext() (*AuthContext, error) {
	if err := initLocalAuthentication(); err != nil {
		return nil, err
	}
	id := laContextAlloc()
	if id == 0 {
		return nil, fmt.Errorf("LAContext alloc failed")
	}
	id = objcInit(id)
	if id == 0 {
		return nil, fmt.Errorf("LAContext init failed")
	}
	owner := &authContextState{id: id}
	owner.cleanup = runtime.AddCleanup(owner, objcRelease, id)
	return &AuthContext{id: id, owner: owner}, nil
}

// SetLocalizedReason sets the prompt shown if Keychain needs user presence.
func (c *AuthContext) SetLocalizedReason(reason string) error {
	defer runtime.KeepAlive(c)
	if c == nil || c.id == 0 {
		return fmt.Errorf("nil AuthContext")
	}
	cf, err := corefoundation.Get()
	if err != nil {
		return err
	}
	s, err := cf.CreateString(reason)
	if err != nil {
		return err
	}
	defer cf.Release(corefoundation.TypeRef(s))
	laSetLocalizedReason(c.id, s)
	return nil
}

// SetTouchIDReuseDuration sets touchIDAuthenticationAllowableReuseDuration.
// This reuses a recent Mac unlock with Touch ID, not a previous evaluation.
func (c *AuthContext) SetTouchIDReuseDuration(seconds float64) error {
	defer runtime.KeepAlive(c)
	if c == nil || c.id == 0 {
		return fmt.Errorf("nil AuthContext")
	}
	laSetTouchIDReuseDuration(c.id, seconds)
	return nil
}

// SetMaximumTouchIDReuseDuration sets the duration to
// LATouchIDAuthenticationMaximumAllowableReuseDuration (5 minutes).
func (c *AuthContext) SetMaximumTouchIDReuseDuration() error {
	if err := initLocalAuthentication(); err != nil {
		return err
	}
	return c.SetTouchIDReuseDuration(maxTouchIDReuseSecs)
}

// MaximumTouchIDReuseDuration returns LATouchIDAuthenticationMaximumAllowableReuseDuration.
func MaximumTouchIDReuseDuration() (float64, error) {
	if err := initLocalAuthentication(); err != nil {
		return 0, err
	}
	return maxTouchIDReuseSecs, nil
}

// EvaluatePolicy runs LAContext evaluatePolicy:localizedReason:reply: and
// waits for the reply. Policy DeviceOwnerAuthentication is Touch ID with
// passcode fallback.
func (c *AuthContext) EvaluatePolicy(policy AuthPolicy, reason string) error {
	defer runtime.KeepAlive(c)
	if c == nil || c.id == 0 {
		return fmt.Errorf("nil AuthContext")
	}
	if reason == "" {
		return fmt.Errorf("EvaluatePolicy requires a localized reason")
	}
	cf, err := corefoundation.Get()
	if err != nil {
		return err
	}
	s, err := cf.CreateString(reason)
	if err != nil {
		return err
	}
	defer cf.Release(corefoundation.TypeRef(s))

	done := make(chan error, 1)
	release := laEvaluatePolicy(c.id, int64(policy), s, func(success uint8, nsErr objcID) {
		if success != 0 {
			done <- nil
			return
		}
		done <- laReplyError(nsErr)
	})
	defer release()
	return <-done
}

func laReplyError(nsErr objcID) error {
	if nsErr == 0 {
		return &Error{code: ErrorCodeAuthFailed, message: "LocalAuthentication failed"}
	}
	code := nsErrorCode(nsErr)
	msg := "LocalAuthentication failed"
	if desc := nsErrorDescription(nsErr); desc != "" {
		msg = desc
	}
	errCode := ErrorCodeUnknown
	switch code {
	case laErrorAuthenticationFailed:
		errCode = ErrorCodeAuthFailed
	case laErrorUserCancel, laErrorSystemCancel, laErrorAppCancel:
		errCode = ErrorCodeUserCanceled
	case laErrorNotInteractive:
		errCode = ErrorCodeInteractionNotAllowed
	}
	return &Error{code: errCode, message: msg, domain: "com.apple.LocalAuthentication", status: code}
}
