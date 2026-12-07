//go:build windows

package keychain

import (
	"errors"
	"fmt"
	"syscall"
	"unsafe"
)

// Windows: the Credential Manager (generic credentials, this user only), through advapi32 with no cgo.

var (
	advapi32   = syscall.NewLazyDLL("advapi32.dll")
	credRead   = advapi32.NewProc("CredReadW")
	credWrite  = advapi32.NewProc("CredWriteW")
	credDelete = advapi32.NewProc("CredDeleteW")
	credFree   = advapi32.NewProc("CredFree")
)

const (
	credTypeGeneric         = 1
	credPersistLocalMachine = 2 // this user, this computer: not roamed with the profile
	errorNotFound           = syscall.Errno(1168)
)

type credential struct {
	Flags              uint32
	Type               uint32
	TargetName         *uint16
	Comment            *uint16
	LastWritten        syscall.Filetime
	CredentialBlobSize uint32
	CredentialBlob     *byte
	Persist            uint32
	AttributeCount     uint32
	Attributes         uintptr
	TargetAlias        *uint16
	UserName           *uint16
}

type winCred struct{}

func OS() (Store, error) { return winCred{}, nil }

func (winCred) Name() string { return "Windows Credential Manager" }

func target(account string) *uint16 {
	p, _ := syscall.UTF16PtrFromString(Service + ":" + account)
	return p
}

func (winCred) Get(account string) ([]byte, error) {
	var c *credential
	r, _, err := credRead.Call(uintptr(unsafe.Pointer(target(account))), credTypeGeneric, 0, uintptr(unsafe.Pointer(&c)))
	if r == 0 {
		if errors.Is(err, errorNotFound) {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("Credential Manager: %v", err)
	}
	defer credFree.Call(uintptr(unsafe.Pointer(c)))
	return append([]byte(nil), unsafe.Slice(c.CredentialBlob, c.CredentialBlobSize)...), nil
}

func (winCred) Set(account string, secret []byte) error {
	if len(secret) > MaxSecret || len(secret) == 0 {
		return fmt.Errorf("keychain: %d bytes", len(secret))
	}
	user, _ := syscall.UTF16PtrFromString(account)
	c := credential{Type: credTypeGeneric, TargetName: target(account), CredentialBlobSize: uint32(len(secret)),
		CredentialBlob: &secret[0], Persist: credPersistLocalMachine, UserName: user}
	if r, _, err := credWrite.Call(uintptr(unsafe.Pointer(&c)), 0); r == 0 {
		return fmt.Errorf("Credential Manager: %v", err)
	}
	return nil
}

func (winCred) Delete(account string) error {
	r, _, err := credDelete.Call(uintptr(unsafe.Pointer(target(account))), credTypeGeneric, 0)
	if r == 0 {
		if errors.Is(err, errorNotFound) {
			return ErrNotFound
		}
		return fmt.Errorf("Credential Manager: %v", err)
	}
	return nil
}
