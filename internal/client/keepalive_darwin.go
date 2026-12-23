package client

import (
	"sync"

	"github.com/ebitengine/purego"
)

func init() {
	load := sync.OnceValue(loadScreenLockReader)
	macSessionState = func() (bool, bool) { return load()() }
}

// CGSessionCopyCurrentDictionary is also usable by the CLI without an
// AppKit event loop. When unavailable, retain timed checks and wake detection.
func loadScreenLockReader() func() (bool, bool) {
	unknown := func() (bool, bool) { return false, false }
	cg, err := purego.Dlopen("/System/Library/Frameworks/CoreGraphics.framework/CoreGraphics", purego.RTLD_LAZY)
	if err != nil {
		return unknown
	}
	cf, err := purego.Dlopen("/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation", purego.RTLD_LAZY)
	if err != nil {
		return unknown
	}
	var session func() uintptr
	var release func(uintptr)
	var makeString func(uintptr, string, uint32) uintptr
	var lookup func(uintptr, uintptr) uintptr
	var boolValue func(uintptr) bool
	var typeID func(uintptr) uintptr
	var boolType func() uintptr
	for _, symbol := range []struct {
		lib  uintptr
		name string
		fn   any
	}{
		{cg, "CGSessionCopyCurrentDictionary", &session},
		{cf, "CFRelease", &release},
		{cf, "CFStringCreateWithCString", &makeString},
		{cf, "CFDictionaryGetValue", &lookup},
		{cf, "CFBooleanGetValue", &boolValue},
		{cf, "CFGetTypeID", &typeID},
		{cf, "CFBooleanGetTypeID", &boolType},
	} {
		addr, err := purego.Dlsym(symbol.lib, symbol.name)
		if err != nil {
			return unknown
		}
		purego.RegisterFunc(symbol.fn, addr)
	}
	key := makeString(0, "CGSSessionScreenIsLocked", 0x08000100)
	if key == 0 {
		return unknown
	}
	return func() (bool, bool) {
		dict := session()
		if dict == 0 {
			return false, false
		}
		defer release(dict)
		value := lookup(dict, key)
		if value == 0 {
			return false, true
		}
		if typeID(value) != boolType() {
			return false, false
		}
		return boolValue(value), true
	}
}
