// Package output protects the analysis input when creating result files.
package output

import (
	"errors"
	"fmt"
	"os"
)

var ErrInputOverwrite = errors.New("输出文件不能与输入文件相同")

type Input struct {
	info os.FileInfo
}

// Protect captures the input identity once for a multi-file export.
func Protect(path string) (*Input, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("检查输入文件: %w", err)
	}
	return &Input{info: info}, nil
}

// Create exclusively creates a new result, or opens an existing one without
// truncating and checks its actual identity before clearing it. This also
// catches hard links and symlinks changed before the file is opened.
func Create(input, path string, perm os.FileMode) (*os.File, error) {
	guard, err := Protect(input)
	if err != nil {
		return nil, err
	}
	return guard.Create(path, perm)
}

func (input *Input) Create(path string, perm os.FileMode) (*os.File, error) {
	// Most directory dumps create new files. Exclusive creation proves that
	// these cannot alias the existing input, avoiding a stat for every class.
	if f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, perm); err == nil {
		return f, nil
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE, perm)
	if err != nil {
		return nil, err
	}
	outInfo, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, err
	}
	if os.SameFile(input.info, outInfo) {
		f.Close()
		return nil, fmt.Errorf("%w: %s", ErrInputOverwrite, path)
	}
	// Pipes and other devices have no file contents to truncate.
	if outInfo.Mode().IsRegular() && outInfo.Size() != 0 {
		if err := f.Truncate(0); err != nil {
			f.Close()
			return nil, err
		}
	}
	return f, nil
}

func WriteFile(input, path string, data []byte, perm os.FileMode) error {
	guard, err := Protect(input)
	if err != nil {
		return err
	}
	return guard.WriteFile(path, data, perm)
}

func (input *Input) WriteFile(path string, data []byte, perm os.FileMode) error {
	f, err := input.Create(path, perm)
	if err != nil {
		return err
	}
	_, writeErr := f.Write(data)
	return errors.Join(writeErr, f.Close())
}
