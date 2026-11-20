//go:build !windows

package identity

import "errors"

func protectKey(raw []byte) ([]byte, error) { return append([]byte{}, raw...), nil }
func unprotectKey(raw []byte) ([]byte, error) {
	if len(raw) != 32 {
		return nil, errors.New("invalid identity key")
	}
	return append([]byte{}, raw...), nil
}
