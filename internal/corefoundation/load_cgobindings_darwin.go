//go:build darwin && goexperiment.cgobindings && cgobindings

package corefoundation

import "C"

import (
	"runtime/cgo"
	"unsafe"
)

// cfLib binds CoreFoundation with the experimental cgo bindings
// (GOEXPERIMENT=cgobindings), so no C toolchain or purego is needed.
//
//cgo:dynload cfLib
//cgo:var cfLib.booleanTrue kCFBooleanTrue
//cgo:var cfLib.booleanFalse kCFBooleanFalse
//cgo:var cfLib.typeDictionaryKeyCallBacks kCFTypeDictionaryKeyCallBacks
//cgo:var cfLib.typeDictionaryValueCallBacks kCFTypeDictionaryValueCallBacks
//cgo:var cfLib.typeArrayCallBacks kCFTypeArrayCallBacks
//cgo:func cfLib.NumberCreate CFNumberCreate
//cgo:func cfLib.Release CFRelease
//cgo:func cfLib.Retain CFRetain
//cgo:func cfLib.DictionaryCreate CFDictionaryCreate
//cgo:func cfLib.StringCreateWithBytes CFStringCreateWithBytes
//cgo:func cfLib.StringGetBytes CFStringGetBytes
//cgo:func cfLib.ArrayGetCount CFArrayGetCount
//cgo:func cfLib.ArrayGetValues CFArrayGetValues
//cgo:func cfLib.stringGetCString CFStringGetCString
//cgo:func cfLib.StringGetLength CFStringGetLength
//cgo:func cfLib.StringGetMaximumSizeForEncoding CFStringGetMaximumSizeForEncoding
//cgo:func cfLib.DataCreate CFDataCreate
//cgo:func cfLib.DataGetLength CFDataGetLength
//cgo:func cfLib.DataGetBytePtr CFDataGetBytePtr
//cgo:func cfLib.DataGetBytes CFDataGetBytes
//cgo:func cfLib.DictionaryGetCount CFDictionaryGetCount
//cgo:func cfLib.DictionaryGetKeysAndValues CFDictionaryGetKeysAndValues
//cgo:func cfLib.DictionaryGetValue CFDictionaryGetValue
//cgo:func cfLib.GetTypeID CFGetTypeID
//cgo:func cfLib.StringGetTypeID CFStringGetTypeID
//cgo:func cfLib.DataGetTypeID CFDataGetTypeID
//cgo:func cfLib.NumberGetTypeID CFNumberGetTypeID
//cgo:func cfLib.ArrayGetTypeID CFArrayGetTypeID
//cgo:func cfLib.NumberGetValue CFNumberGetValue
//cgo:func cfLib.ArrayCreate CFArrayCreate
//cgo:func cfLib.ErrorCopyDescription CFErrorCopyDescription
//cgo:func cfLib.ErrorGetDomain CFErrorGetDomain
//cgo:func cfLib.ErrorGetCode CFErrorGetCode
type cfLib struct{ cgo.Library }

func (*cfLib) booleanTrue() *BooleanRef
func (*cfLib) booleanFalse() *BooleanRef
func (*cfLib) typeDictionaryKeyCallBacks() *DictionaryKeyCallBacks
func (*cfLib) typeDictionaryValueCallBacks() *DictionaryValueCallBacks
func (*cfLib) typeArrayCallBacks() *byte

func (*cfLib) NumberCreate(allocator AllocatorRef, numberType NumberType, value unsafe.Pointer) NumberRef
func (*cfLib) Release(cf TypeRef)
func (*cfLib) Retain(cf TypeRef) TypeRef
func (*cfLib) DictionaryCreate(allocator AllocatorRef, keys *unsafe.Pointer, values *unsafe.Pointer, numValues Index, keyCallBacks *DictionaryKeyCallBacks, valueCallBacks *DictionaryValueCallBacks) DictionaryRef
func (*cfLib) StringCreateWithBytes(alloc AllocatorRef, bytes *byte, numBytes Index, encoding StringEncoding, externalRepresentation bool) StringRef
func (*cfLib) StringGetBytes(s StringRef, range_ Range, encoding StringEncoding, lossByte byte, isExternalRepresentation bool, buffer *byte, maxBufLen Index, usedBufLen *Index) Index
func (*cfLib) ArrayGetCount(a ArrayRef) Index
func (*cfLib) ArrayGetValues(a ArrayRef, rnge Range, res *unsafe.Pointer)
func (*cfLib) stringGetCString(s StringRef, buffer *byte, bufferSize Index, encoding StringEncoding) bool
func (*cfLib) StringGetLength(theString StringRef) Index
func (*cfLib) StringGetMaximumSizeForEncoding(numChars Index, encoding StringEncoding) Index
func (*cfLib) DataCreate(allocator AllocatorRef, bytes *byte, length Index) DataRef
func (*cfLib) DataGetLength(theData DataRef) Index
func (*cfLib) DataGetBytePtr(theData DataRef) *byte
func (*cfLib) DataGetBytes(theData DataRef, range_ Range, buffer *byte)
func (*cfLib) DictionaryGetCount(theDict DictionaryRef) Index
func (*cfLib) DictionaryGetKeysAndValues(theDict DictionaryRef, keys *unsafe.Pointer, values *unsafe.Pointer)
func (*cfLib) DictionaryGetValue(theDict DictionaryRef, key TypeRef) TypeRef
func (*cfLib) GetTypeID(cf TypeRef) TypeID
func (*cfLib) StringGetTypeID() TypeID
func (*cfLib) DataGetTypeID() TypeID
func (*cfLib) NumberGetTypeID() TypeID
func (*cfLib) ArrayGetTypeID() TypeID
func (*cfLib) NumberGetValue(number NumberRef, theType NumberType, valuePtr unsafe.Pointer) bool
func (*cfLib) ArrayCreate(allocator AllocatorRef, values *unsafe.Pointer, numValues Index, callBacks uintptr) ArrayRef
func (*cfLib) ErrorCopyDescription(err ErrorRef) StringRef
func (*cfLib) ErrorGetDomain(err ErrorRef) StringRef
func (*cfLib) ErrorGetCode(err ErrorRef) Index

func load() (*Framework, error) {
	lib, err := cgo.Open[cfLib]("/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation")
	if err != nil {
		return nil, err
	}
	return &Framework{
		BooleanTrue:                  *lib.booleanTrue(),
		BooleanFalse:                 *lib.booleanFalse(),
		TypeDictionaryKeyCallBacks:   uintptr(unsafe.Pointer(lib.typeDictionaryKeyCallBacks())),
		TypeDictionaryValueCallBacks: uintptr(unsafe.Pointer(lib.typeDictionaryValueCallBacks())),
		TypeArrayCallBacks:           uintptr(unsafe.Pointer(lib.typeArrayCallBacks())),
		StringEncodingUTF8:           0x08000100,
		NumberIntType:                9,

		NumberCreate:          lib.NumberCreate,
		Release:               lib.Release,
		Retain:                lib.Retain,
		DictionaryCreate:      lib.DictionaryCreate,
		StringCreateWithBytes: lib.StringCreateWithBytes,
		StringGetBytes:        lib.StringGetBytes,
		ArrayGetCount:         lib.ArrayGetCount,
		ArrayGetValues:        lib.ArrayGetValues,
		StringGetCString: func(s StringRef, buffer []byte, bufferSize Index, encoding StringEncoding) bool {
			return lib.stringGetCString(s, unsafe.SliceData(buffer), bufferSize, encoding)
		},
		StringGetLength:                 lib.StringGetLength,
		StringGetMaximumSizeForEncoding: lib.StringGetMaximumSizeForEncoding,
		DataCreate:                      lib.DataCreate,
		DataGetLength:                   lib.DataGetLength,
		DataGetBytePtr:                  lib.DataGetBytePtr,
		DataGetBytes:                    lib.DataGetBytes,
		DictionaryGetCount:              lib.DictionaryGetCount,
		DictionaryGetKeysAndValues:      lib.DictionaryGetKeysAndValues,
		DictionaryGetValue:              lib.DictionaryGetValue,
		GetTypeID:                       lib.GetTypeID,
		StringGetTypeID:                 lib.StringGetTypeID,
		DataGetTypeID:                   lib.DataGetTypeID,
		NumberGetTypeID:                 lib.NumberGetTypeID,
		ArrayGetTypeID:                  lib.ArrayGetTypeID,
		NumberGetValue:                  lib.NumberGetValue,
		ArrayCreate:                     lib.ArrayCreate,
		ErrorCopyDescription:            lib.ErrorCopyDescription,
		ErrorGetDomain:                  lib.ErrorGetDomain,
		ErrorGetCode:                    lib.ErrorGetCode,
	}, nil
}
