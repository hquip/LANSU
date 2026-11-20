//go:build windows

package identity

import (
	"errors"
	"golang.org/x/sys/windows"
	"unsafe"
)

func protectKey(raw []byte) ([]byte, error)   { return dpapi(raw, true) }
func unprotectKey(raw []byte) ([]byte, error) { return dpapi(raw, false) }
func dpapi(raw []byte, protect bool) ([]byte, error) {
	if len(raw) == 0 {
		return nil, errors.New("empty protected key")
	}
	input := windows.DataBlob{Size: uint32(len(raw)), Data: &raw[0]}
	var output windows.DataBlob
	var err error
	if protect {
		err = windows.CryptProtectData(&input, nil, nil, 0, nil, 1, &output)
	} else {
		err = windows.CryptUnprotectData(&input, nil, nil, 0, nil, 1, &output)
	}
	if err != nil {
		return nil, err
	}
	defer windows.LocalFree(windows.Handle(unsafe.Pointer(output.Data)))
	result := append([]byte{}, unsafe.Slice(output.Data, int(output.Size))...)
	if !protect && len(result) != 32 {
		return nil, errors.New("invalid protected key")
	}
	return result, nil
}
