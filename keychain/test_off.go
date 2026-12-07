//go:build !testkeychain

package keychain

func testStore() Store { return nil }
