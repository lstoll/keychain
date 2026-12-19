//go:build darwin && !(goexperiment.cgobindings && cgobindings)

package corefoundation

import (
	"unsafe"

	"github.com/ebitengine/purego"
)

func constsym(handle uintptr, name string) (uintptr, error) {
	sym, err := purego.Dlsym(handle, name)
	if err != nil {
		return 0, err
	}
	return uintptr(valOf(sym)), nil
}
func dlopen(path string, mode int) (uintptr, error) { return purego.Dlopen(path, mode) }
func registerFunc[T any](handle uintptr, name string) (T, error) {
	var ptr T
	sym, err := purego.Dlsym(handle, name)
	if err != nil {
		return ptr, err
	}
	purego.RegisterFunc(&ptr, sym)
	return ptr, nil
}
func valOf(v uintptr) unsafe.Pointer { return **(**unsafe.Pointer)(unsafe.Pointer(&v)) }

func load() (*Framework, error) {
	handle, err := dlopen("/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation", purego.RTLD_LAZY|purego.RTLD_GLOBAL)
	if err != nil {
		return nil, err
	}

	c := &Framework{}

	// Constants
	if kCFBooleanTrue, err := constsym(handle, "kCFBooleanTrue"); err == nil {
		c.BooleanTrue = BooleanRef(kCFBooleanTrue)
	} else {
		return nil, err
	}
	if kCFBooleanFalse, err := constsym(handle, "kCFBooleanFalse"); err == nil {
		c.BooleanFalse = BooleanRef(kCFBooleanFalse)
	} else {
		return nil, err
	}
	if kCFTypeDictionaryKeyCallBacks, err := purego.Dlsym(handle, "kCFTypeDictionaryKeyCallBacks"); err == nil {
		c.TypeDictionaryKeyCallBacks = kCFTypeDictionaryKeyCallBacks
	} else {
		return nil, err
	}
	if kCFTypeDictionaryValueCallBacks, err := purego.Dlsym(handle, "kCFTypeDictionaryValueCallBacks"); err == nil {
		c.TypeDictionaryValueCallBacks = kCFTypeDictionaryValueCallBacks
	} else {
		return nil, err
	}
	c.StringEncodingUTF8 = 0x08000100
	c.NumberIntType = 9

	// Functions
	if c.NumberCreate, err = registerFunc[func(AllocatorRef, NumberType, unsafe.Pointer) NumberRef](handle, "CFNumberCreate"); err != nil {
		return nil, err
	}
	if c.Release, err = registerFunc[func(cf TypeRef)](handle, "CFRelease"); err != nil {
		return nil, err
	}
	if c.Retain, err = registerFunc[func(cf TypeRef) TypeRef](handle, "CFRetain"); err != nil {
		return nil, err
	}
	if c.DictionaryCreate, err = registerFunc[func(allocator AllocatorRef, keys *unsafe.Pointer, values *unsafe.Pointer, numValues Index, keyCallBacks *DictionaryKeyCallBacks, valueCallBacks *DictionaryValueCallBacks) DictionaryRef](handle, "CFDictionaryCreate"); err != nil {
		return nil, err
	}
	if c.StringCreateWithBytes, err = registerFunc[func(alloc AllocatorRef, bytes *byte, numBytes Index, encoding StringEncoding, externalRepresentation bool) StringRef](handle, "CFStringCreateWithBytes"); err != nil {
		return nil, err
	}
	if c.StringGetBytes, err = registerFunc[func(s StringRef, range_ Range, encoding StringEncoding, lossByte byte, external bool, buffer *byte, maxBufLen Index, usedBufLen *Index) Index](handle, "CFStringGetBytes"); err != nil {
		return nil, err
	}
	if c.ArrayGetCount, err = registerFunc[func(a ArrayRef) Index](handle, "CFArrayGetCount"); err != nil {
		return nil, err
	}
	if c.ArrayGetValues, err = registerFunc[func(a ArrayRef, rnge Range, res *unsafe.Pointer)](handle, "CFArrayGetValues"); err != nil {
		return nil, err
	}
	if c.StringGetCString, err = registerFunc[func(s StringRef, buffer []byte, bufferSize Index, encoding StringEncoding) bool](handle, "CFStringGetCString"); err != nil {
		return nil, err
	}
	if c.StringGetLength, err = registerFunc[func(theString StringRef) Index](handle, "CFStringGetLength"); err != nil {
		return nil, err
	}
	if c.StringGetMaximumSizeForEncoding, err = registerFunc[func(numChars Index, encoding StringEncoding) Index](handle, "CFStringGetMaximumSizeForEncoding"); err != nil {
		return nil, err
	}
	if c.DataCreate, err = registerFunc[func(allocator AllocatorRef, bytes *byte, length Index) DataRef](handle, "CFDataCreate"); err != nil {
		return nil, err
	}
	if c.DataGetLength, err = registerFunc[func(theData DataRef) Index](handle, "CFDataGetLength"); err != nil {
		return nil, err
	}
	if c.DataGetBytePtr, err = registerFunc[func(theData DataRef) *byte](handle, "CFDataGetBytePtr"); err != nil {
		return nil, err
	}
	if c.DataGetBytes, err = registerFunc[func(theData DataRef, range_ Range, buffer *byte)](handle, "CFDataGetBytes"); err != nil {
		return nil, err
	}
	if c.DictionaryGetCount, err = registerFunc[func(theDict DictionaryRef) Index](handle, "CFDictionaryGetCount"); err != nil {
		return nil, err
	}
	if c.DictionaryGetKeysAndValues, err = registerFunc[func(theDict DictionaryRef, keys *unsafe.Pointer, values *unsafe.Pointer)](handle, "CFDictionaryGetKeysAndValues"); err != nil {
		return nil, err
	}
	if c.DictionaryGetValue, err = registerFunc[func(theDict DictionaryRef, key TypeRef) TypeRef](handle, "CFDictionaryGetValue"); err != nil {
		return nil, err
	}
	if c.GetTypeID, err = registerFunc[func(cf TypeRef) TypeID](handle, "CFGetTypeID"); err != nil {
		return nil, err
	}
	if c.StringGetTypeID, err = registerFunc[func() TypeID](handle, "CFStringGetTypeID"); err != nil {
		return nil, err
	}
	if c.DataGetTypeID, err = registerFunc[func() TypeID](handle, "CFDataGetTypeID"); err != nil {
		return nil, err
	}
	if c.NumberGetTypeID, err = registerFunc[func() TypeID](handle, "CFNumberGetTypeID"); err != nil {
		return nil, err
	}
	if c.ArrayGetTypeID, err = registerFunc[func() TypeID](handle, "CFArrayGetTypeID"); err != nil {
		return nil, err
	}
	if c.NumberGetValue, err = registerFunc[func(number NumberRef, theType NumberType, valuePtr unsafe.Pointer) bool](handle, "CFNumberGetValue"); err != nil {
		return nil, err
	}
	if kCFTypeArrayCallBacks, err := purego.Dlsym(handle, "kCFTypeArrayCallBacks"); err == nil {
		c.TypeArrayCallBacks = kCFTypeArrayCallBacks
	} else {
		return nil, err
	}
	if c.ArrayCreate, err = registerFunc[func(allocator AllocatorRef, values *unsafe.Pointer, numValues Index, callBacks uintptr) ArrayRef](handle, "CFArrayCreate"); err != nil {
		return nil, err
	}
	if c.ErrorCopyDescription, err = registerFunc[func(err ErrorRef) StringRef](handle, "CFErrorCopyDescription"); err != nil {
		return nil, err
	}
	if c.ErrorGetDomain, err = registerFunc[func(err ErrorRef) StringRef](handle, "CFErrorGetDomain"); err != nil {
		return nil, err
	}
	if c.ErrorGetCode, err = registerFunc[func(err ErrorRef) Index](handle, "CFErrorGetCode"); err != nil {
		return nil, err
	}

	return c, nil
}
