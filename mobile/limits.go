package mobile

import (
	"archive/zip"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
)

const MaxDecodedBytes = 512 << 20

func validateInput(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return err
	}
	var head [4]byte
	if _, err = io.ReadFull(f, head[:]); err != nil {
		return err
	}
	if string(head[:]) == "dex\n" {
		if info.Size() > 256<<20 {
			return errors.New("DEX exceeds 256 MiB")
		}
		return nil
	}
	archive, err := zip.NewReader(f, info.Size())
	if err != nil {
		return err
	}
	if len(archive.File) > 100000 {
		return errors.New("APK has too many ZIP entries")
	}
	var total uint64
	for _, entry := range archive.File {
		name := strings.ToLower(entry.Name)
		if !strings.HasSuffix(name, ".dex") && name != "androidmanifest.xml" {
			continue
		}
		cap := uint64(256 << 20)
		if name == "androidmanifest.xml" {
			cap = 16 << 20
		}
		if entry.UncompressedSize64 > cap || entry.UncompressedSize64 > MaxDecodedBytes-total {
			return fmt.Errorf("APK decoded data exceeds resource limits: %s", entry.Name)
		}
		total += entry.UncompressedSize64
	}
	return nil
}
