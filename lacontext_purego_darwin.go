//go:build darwin && !(goexperiment.cgobindings && cgobindings)

package keychain

import (
	"fmt"
	"unsafe"

	"github.com/ebitengine/purego"
	"github.com/ebitengine/purego/objc"
	"lds.li/keychain/internal/corefoundation"
)

type objcID = objc.ID

var (
	selAlloc           = objc.RegisterName("alloc")
	selInit            = objc.RegisterName("init")
	selRelease         = objc.RegisterName("release")
	selSetReason       = objc.RegisterName("setLocalizedReason:")
	selSetTouchIDReuse = objc.RegisterName("setTouchIDAuthenticationAllowableReuseDuration:")
	selEvaluatePolicy  = objc.RegisterName("evaluatePolicy:localizedReason:reply:")
	selCode            = objc.RegisterName("code")
	selLocalizedDesc   = objc.RegisterName("localizedDescription")
	selUTF8String      = objc.RegisterName("UTF8String")
	selSetNoInteract   = objc.RegisterName("setInteractionNotAllowed:")
	laClass            objc.Class
)

func loadLocalAuthentication() (float64, error) {
	handle, err := purego.Dlopen("/System/Library/Frameworks/LocalAuthentication.framework/LocalAuthentication", purego.RTLD_LAZY|purego.RTLD_GLOBAL)
	if err != nil {
		return 0, err
	}
	laClass = objc.GetClass("LAContext")
	if laClass == 0 {
		return 0, fmt.Errorf("LAContext class not found")
	}
	var maxReuse float64
	if ptr, err := purego.Dlsym(handle, "LATouchIDAuthenticationMaximumAllowableReuseDuration"); err == nil && ptr != 0 {
		maxReuse = *tPtr[float64](ptr)
	}
	return maxReuse, nil
}

func laContextAlloc() objcID    { return objc.ID(laClass).Send(selAlloc) }
func objcInit(id objcID) objcID { return id.Send(selInit) }
func objcRelease(id objcID)     { id.Send(selRelease) }

func laSetLocalizedReason(id objcID, reason corefoundation.StringRef) {
	objc.Send[objc.ID](id, selSetReason, objc.ID(reason))
}

func laSetTouchIDReuseDuration(id objcID, seconds float64) {
	objc.Send[struct{}](id, selSetTouchIDReuse, seconds)
}

// laSetInteractionNotAllowed sets interactionNotAllowed, which makes evaluation
// fail instead of prompting. Tests use it to exercise the reply block.
func laSetInteractionNotAllowed(id objcID, notAllowed bool) {
	objc.Send[struct{}](id, selSetNoInteract, notAllowed)
}

func laEvaluatePolicy(id objcID, policy int64, reason corefoundation.StringRef, reply func(success uint8, nsErr objcID)) (release func()) {
	block := objc.NewBlock(func(_ objc.Block, success uint8, nsErr objc.ID) { reply(success, nsErr) })
	objc.Send[struct{}](id, selEvaluatePolicy, policy, objc.ID(reason), block)
	return block.Release
}

func nsErrorCode(nsErr objcID) int64 { return objc.Send[int64](nsErr, selCode) }

func nsErrorDescription(nsErr objcID) string {
	desc := objc.Send[objc.ID](nsErr, selLocalizedDesc)
	if desc == 0 {
		return ""
	}
	return objc.Send[string](desc, selUTF8String)
}

// tPtr converts a symbol address to a typed pointer without a uintptr to
// unsafe.Pointer conversion that vet flags.
func tPtr[T any](v uintptr) *T { return *(**T)(unsafe.Pointer(&v)) }
