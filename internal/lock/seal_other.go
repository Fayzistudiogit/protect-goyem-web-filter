//go:build !windows

package lock

// On non-Windows builds (development only) sealing is a no-op.
func seal(b []byte) ([]byte, error)   { return append([]byte(nil), b...), nil }
func unseal(b []byte) ([]byte, error) { return append([]byte(nil), b...), nil }
