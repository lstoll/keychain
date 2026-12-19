//go:build darwin && goexperiment.cgobindings && cgobindings

package keychain

import "C"

import (
	"fmt"
	"runtime/cgo"
	"structs"
	"sync"
	"unsafe"

	"lds.li/keychain/internal/corefoundation"
)

// This file calls the Objective-C runtime through the experimental cgo
// bindings (GOEXPERIMENT=cgobindings). objc_msgSend must be called with the
// signature of the method it dispatches to, so it is bound once per
// signature.

type objcID uintptr

type objcSEL uintptr

//cgo:func objcGetClass objc_getClass "/usr/lib/libobjc.A.dylib"
//cgo:func selRegisterName sel_registerName "/usr/lib/libobjc.A.dylib"
//cgo:func msgSendID objc_msgSend "/usr/lib/libobjc.A.dylib"
//cgo:func msgSendSetID objc_msgSend "/usr/lib/libobjc.A.dylib"
//cgo:func msgSendSetFloat64 objc_msgSend "/usr/lib/libobjc.A.dylib"
//cgo:func msgSendSetBool objc_msgSend "/usr/lib/libobjc.A.dylib"
//cgo:func msgSendInt64 objc_msgSend "/usr/lib/libobjc.A.dylib"
//cgo:func msgSendCString objc_msgSend "/usr/lib/libobjc.A.dylib"
//cgo:func msgSendEvaluatePolicy objc_msgSend "/usr/lib/libobjc.A.dylib"
//cgo:func blockCopy _Block_copy "/usr/lib/libSystem.B.dylib"
//cgo:func blockRelease _Block_release "/usr/lib/libSystem.B.dylib"
//cgo:var nsConcreteStackBlock _NSConcreteStackBlock "/usr/lib/libSystem.B.dylib"
//cgo:func cMalloc malloc libc
//cgo:func cFree free libc
//cgo:func cStrlen strlen libc

func objcGetClass(name *byte) objcID
func selRegisterName(name *byte) objcSEL
func msgSendID(id objcID, sel objcSEL) objcID
func msgSendSetID(id objcID, sel objcSEL, arg objcID)
func msgSendSetFloat64(id objcID, sel objcSEL, arg float64)
func msgSendSetBool(id objcID, sel objcSEL, arg bool)
func msgSendInt64(id objcID, sel objcSEL) int64
func msgSendCString(id objcID, sel objcSEL) *byte
func msgSendEvaluatePolicy(id objcID, sel objcSEL, policy int64, reason objcID, reply unsafe.Pointer)
func blockCopy(block unsafe.Pointer) unsafe.Pointer
func blockRelease(block unsafe.Pointer)
func cMalloc(size uintptr) unsafe.Pointer
func cFree(p unsafe.Pointer)
func cStrlen(s *byte) uintptr

var nsConcreteStackBlock [32]uintptr

// laLib loads LocalAuthentication.framework, which registers LAContext with
// the Objective-C runtime.
//
//cgo:dynload laLib
//cgo:var laLib.maxTouchIDReuse LATouchIDAuthenticationMaximumAllowableReuseDuration
type laLib struct{ cgo.Library }

func (*laLib) maxTouchIDReuse() *float64

var (
	laClass            objcID
	selAlloc           objcSEL
	selInit            objcSEL
	selRelease         objcSEL
	selSetReason       objcSEL
	selSetTouchIDReuse objcSEL
	selEvaluatePolicy  objcSEL
	selCode            objcSEL
	selLocalizedDesc   objcSEL
	selUTF8String      objcSEL
	selSetNoInteract   objcSEL
)

func registerSel(name string) objcSEL {
	b := append([]byte(name), 0)
	return selRegisterName(&b[0])
}

func loadLocalAuthentication() (float64, error) {
	lib, err := cgo.Open[laLib]("/System/Library/Frameworks/LocalAuthentication.framework/LocalAuthentication")
	if err != nil {
		return 0, err
	}
	name := []byte("LAContext\x00")
	laClass = objcGetClass(&name[0])
	if laClass == 0 {
		return 0, fmt.Errorf("LAContext class not found")
	}
	selAlloc = registerSel("alloc")
	selInit = registerSel("init")
	selRelease = registerSel("release")
	selSetReason = registerSel("setLocalizedReason:")
	selSetTouchIDReuse = registerSel("setTouchIDAuthenticationAllowableReuseDuration:")
	selEvaluatePolicy = registerSel("evaluatePolicy:localizedReason:reply:")
	selCode = registerSel("code")
	selLocalizedDesc = registerSel("localizedDescription")
	selUTF8String = registerSel("UTF8String")
	selSetNoInteract = registerSel("setInteractionNotAllowed:")
	return *lib.maxTouchIDReuse(), nil
}

func laContextAlloc() objcID    { return msgSendID(laClass, selAlloc) }
func objcInit(id objcID) objcID { return msgSendID(id, selInit) }
func objcRelease(id objcID)     { msgSendID(id, selRelease) }

func laSetLocalizedReason(id objcID, reason corefoundation.StringRef) {
	msgSendSetID(id, selSetReason, objcID(reason))
}

func laSetTouchIDReuseDuration(id objcID, seconds float64) {
	msgSendSetFloat64(id, selSetTouchIDReuse, seconds)
}

// laSetInteractionNotAllowed sets interactionNotAllowed, which makes evaluation
// fail instead of prompting. Tests use it to exercise the reply block.
func laSetInteractionNotAllowed(id objcID, notAllowed bool) {
	msgSendSetBool(id, selSetNoInteract, notAllowed)
}

func laEvaluatePolicy(id objcID, policy int64, reason corefoundation.StringRef, reply func(success uint8, nsErr objcID)) (release func()) {
	block := newReplyBlock(reply)
	msgSendEvaluatePolicy(id, selEvaluatePolicy, policy, objcID(reason), block)
	return func() { blockRelease(block) }
}

func nsErrorCode(nsErr objcID) int64 { return msgSendInt64(nsErr, selCode) }

func nsErrorDescription(nsErr objcID) string {
	desc := msgSendID(nsErr, selLocalizedDesc)
	if desc == 0 {
		return ""
	}
	s := msgSendCString(desc, selUTF8String)
	if s == nil {
		return ""
	}
	return string(unsafe.Slice(s, cStrlen(s)))
}

// The reply handler is an Objective-C block, laid out as described in
// https://clang.llvm.org/docs/Block-ABI-Apple.html. newReplyBlock builds a
// stack-style block in C memory and copies it to the heap with _Block_copy,
// so the Objective-C runtime owns its lifetime. The Go function is kept in a
// cgo.Handle captured by the block, and deleted by the dispose helper when
// the last reference is released.

const blockHasCopyDispose = 1 << 25

type blockFn *[0]byte

type blockDescriptor struct {
	_        structs.HostLayout
	reserved uintptr
	size     uintptr
	copy     blockFn
	dispose  blockFn
}

type replyBlock struct {
	_          structs.HostLayout
	isa        unsafe.Pointer
	flags      int32
	reserved   int32
	invoke     blockFn
	descriptor *blockDescriptor
	handle     uintptr // cgo.Handle of the func(success uint8, nsErr objcID)
}

var replyBlockDescriptor = sync.OnceValue(func() *blockDescriptor {
	d := (*blockDescriptor)(cMalloc(unsafe.Sizeof(blockDescriptor{})))
	*d = blockDescriptor{
		size:    unsafe.Sizeof(replyBlock{}),
		copy:    blockFn(C.keychainReplyBlockCopy),
		dispose: blockFn(C.keychainReplyBlockDispose),
	}
	return d
})

func newReplyBlock(fn func(success uint8, nsErr objcID)) unsafe.Pointer {
	stack := (*replyBlock)(cMalloc(unsafe.Sizeof(replyBlock{})))
	*stack = replyBlock{
		isa:        unsafe.Pointer(&nsConcreteStackBlock),
		flags:      blockHasCopyDispose,
		invoke:     blockFn(C.keychainReplyBlockInvoke),
		descriptor: replyBlockDescriptor(),
		handle:     uintptr(cgo.NewHandle(fn)),
	}
	heap := blockCopy(unsafe.Pointer(stack))
	cFree(unsafe.Pointer(stack))
	return heap
}

//export keychainReplyBlockInvoke
func keychainReplyBlockInvoke(block unsafe.Pointer, success uint8, nsErr uintptr) {
	fn := cgo.Handle((*replyBlock)(block).handle).Value().(func(uint8, objcID))
	fn(success, objcID(nsErr))
}

// keychainReplyBlockCopy is called by _Block_copy after it copies the block,
// including its handle, to the heap. The stack block is freed without being
// disposed, so the heap block takes over the handle as is.
//
//export keychainReplyBlockCopy
func keychainReplyBlockCopy(dst, src unsafe.Pointer) {}

//export keychainReplyBlockDispose
func keychainReplyBlockDispose(block unsafe.Pointer) {
	cgo.Handle((*replyBlock)(block).handle).Delete()
}
