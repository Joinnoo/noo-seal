//go:build darwin

package keychain

/*
#cgo LDFLAGS: -framework Security -framework CoreFoundation
#include <stdlib.h>
#include <Security/Security.h>

static CFStringRef cfstr(const char *s) { return CFStringCreateWithCString(NULL, s, kCFStringEncodingUTF8); }

static CFMutableDictionaryRef query(const char *service, const char *account) {
	CFMutableDictionaryRef q = CFDictionaryCreateMutable(NULL, 0, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
	CFStringRef s = cfstr(service), a = cfstr(account);
	CFDictionarySetValue(q, kSecClass, kSecClassGenericPassword);
	CFDictionarySetValue(q, kSecAttrService, s);
	CFDictionarySetValue(q, kSecAttrAccount, a);
	CFRelease(s); CFRelease(a);
	return q;
}

static OSStatus kc_get(const char *service, const char *account, void **out, long *len) {
	CFMutableDictionaryRef q = query(service, account);
	CFDictionarySetValue(q, kSecReturnData, kCFBooleanTrue);
	CFDictionarySetValue(q, kSecMatchLimit, kSecMatchLimitOne);
	CFTypeRef r = NULL;
	OSStatus st = SecItemCopyMatching(q, &r);
	CFRelease(q);
	if (st != errSecSuccess) return st;
	CFDataRef d = (CFDataRef)r;
	*len = CFDataGetLength(d);
	*out = malloc(*len);
	CFDataGetBytes(d, CFRangeMake(0, *len), (UInt8 *)*out);
	CFRelease(r);
	return st;
}

static OSStatus kc_set(const char *service, const char *account, const void *data, long len) {
	CFDataRef d = CFDataCreate(NULL, (const UInt8 *)data, len);
	CFMutableDictionaryRef q = query(service, account);
	CFMutableDictionaryRef u = CFDictionaryCreateMutable(NULL, 0, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
	CFDictionarySetValue(u, kSecValueData, d);
	OSStatus st = SecItemUpdate(q, u);
	if (st == errSecItemNotFound) {
		CFDictionarySetValue(q, kSecValueData, d);
		// Only while this Mac is unlocked, and never to another Mac (no iCloud Keychain, no backup restore elsewhere).
		CFDictionarySetValue(q, kSecAttrAccessible, kSecAttrAccessibleWhenUnlockedThisDeviceOnly);
		CFStringRef label = cfstr("noo-seal: a Noo agent's key");
		CFDictionarySetValue(q, kSecAttrLabel, label);
		CFRelease(label);
		st = SecItemAdd(q, NULL);
	}
	CFRelease(u); CFRelease(q); CFRelease(d);
	return st;
}

static OSStatus kc_delete(const char *service, const char *account) {
	CFMutableDictionaryRef q = query(service, account);
	OSStatus st = SecItemDelete(q);
	CFRelease(q);
	return st;
}
*/
import "C"

import (
	"fmt"
	"unsafe"
)

// macOS: the login keychain, through Security.framework, so the item's access list names this signed binary: another
// program asking for it gets the system's prompt.
type macKeychain struct{}

func OS() (Store, error) { return macKeychain{}, nil }

func (macKeychain) Name() string { return "macOS Keychain" }

func status(st C.OSStatus) error {
	switch st {
	case C.errSecSuccess:
		return nil
	case C.errSecItemNotFound:
		return ErrNotFound
	case C.errSecUserCanceled, C.errSecAuthFailed:
		return fmt.Errorf("the keychain refused (OSStatus %d): unlock it and allow noo-seal", int(st))
	}
	return fmt.Errorf("keychain error (OSStatus %d)", int(st))
}

func (macKeychain) Get(account string) ([]byte, error) {
	s, a := C.CString(Service), C.CString(account)
	defer C.free(unsafe.Pointer(s))
	defer C.free(unsafe.Pointer(a))
	var out unsafe.Pointer
	var n C.long
	if err := status(C.kc_get(s, a, &out, &n)); err != nil {
		return nil, err
	}
	defer C.free(out)
	return C.GoBytes(out, C.int(n)), nil
}

func (macKeychain) Set(account string, secret []byte) error {
	if len(secret) > MaxSecret || len(secret) == 0 {
		return fmt.Errorf("keychain: %d bytes", len(secret))
	}
	s, a := C.CString(Service), C.CString(account)
	defer C.free(unsafe.Pointer(s))
	defer C.free(unsafe.Pointer(a))
	p := C.CBytes(secret)
	defer C.free(p)
	return status(C.kc_set(s, a, p, C.long(len(secret))))
}

func (macKeychain) Delete(account string) error {
	s, a := C.CString(Service), C.CString(account)
	defer C.free(unsafe.Pointer(s))
	defer C.free(unsafe.Pointer(a))
	return status(C.kc_delete(s, a))
}
