package apk

import (
	"bytes"
	"compress/flate"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"sync"
)

var le = binary.LittleEndian

// ZIP 结构签名
var (
	sigCD        = []byte{'P', 'K', 0x01, 0x02} // central directory header
	sigLH        = []byte{'P', 'K', 0x03, 0x04} // local file header
	sigEOCD      = []byte{'P', 'K', 0x05, 0x06} // end of central directory
	sigEOCD64Loc = []byte{'P', 'K', 0x06, 0x07}
	sigEOCD64    = []byte{'P', 'K', 0x06, 0x06}
)

// Entry 是一个 ZIP 条目。
type Entry struct {
	Name           string
	CompressedSize uint64
	UncompSize     uint64
	LocalHeaderOff uint64
	Method         uint16
}

// Archive 是一个已映射的 APK/ZIP。
type Archive struct {
	m    *MappedFile
	Path string
}

// Open 映射 APK 文件。
func Open(path string) (*Archive, error) {
	m, err := OpenMapped(path)
	if err != nil {
		return nil, err
	}
	return &Archive{m: m, Path: path}, nil
}

// Close 释放映射。
func (a *Archive) Close() error { return a.m.Close() }

// Data 返回整个文件的只读视图。
func (a *Archive) Data() []byte { return a.m.Data }

// findEOCD 从文件尾部反查 EOCD 记录。
func findEOCD(buf []byte) int {
	// A signature can occur inside the comment. Only accept a complete record
	// whose declared comment reaches the actual end of the archive.
	start := len(buf) - (22 + 65535)
	if start < 0 {
		start = 0
	}
	for p := len(buf) - 22; p >= start; p-- {
		if bytes.Equal(buf[p:p+4], sigEOCD) && p+22+int(le.Uint16(buf[p+20:])) == len(buf) {
			return p
		}
	}
	return -1
}

// DexEntries returns every top-level DEX in central-directory order.
func (a *Archive) DexEntries() ([]Entry, error) {
	all, err := a.AllEntries()
	if err != nil {
		return nil, err
	}
	entries := make([]Entry, 0, 8)
	seen := make(map[string]bool)
	for _, e := range all {
		if isTopLevelDex(e.Name) && !seen[e.Name] {
			entries = append(entries, e)
			seen[e.Name] = true
		}
	}
	return entries, nil
}

// AllEntries returns the complete central directory or an explicit format error.
func (a *Archive) AllEntries() ([]Entry, error) {
	buf := a.m.Data
	eocd := findEOCD(buf)
	if eocd < 0 {
		return nil, errors.New("apk: 找不到完整 EOCD")
	}
	cdSize := uint64(le.Uint32(buf[eocd+12:]))
	cdOff := uint64(le.Uint32(buf[eocd+16:]))
	total := uint64(le.Uint16(buf[eocd+10:]))
	if cdOff == 0xFFFFFFFF || cdSize == 0xFFFFFFFF || total == 0xFFFF {
		o, size, count, ok := findZip64(buf, eocd)
		if !ok {
			return nil, errors.New("apk: ZIP64 EOCD 缺失或损坏")
		}
		cdOff, cdSize, total = o, size, count
	}
	n := uint64(len(buf))
	if cdOff > n || cdSize > n-cdOff || cdOff+cdSize > uint64(eocd) {
		return nil, errors.New("apk: 中央目录越界")
	}
	if total > cdSize/46 {
		return nil, errors.New("apk: 中央目录条目数越界")
	}
	cdEnd := cdOff + cdSize
	out := make([]Entry, 0, total)
	p := cdOff
	for i := uint64(0); i < total; i++ {
		if p > cdEnd || cdEnd-p < 46 || !bytes.Equal(buf[p:p+4], sigCD) {
			return nil, fmt.Errorf("apk: 中央目录条目截断或签名错误 offset=%d", p)
		}
		nameLen := uint64(le.Uint16(buf[p+28:]))
		extraLen := uint64(le.Uint16(buf[p+30:]))
		commentLen := uint64(le.Uint16(buf[p+32:]))
		e, ok := parseCDEntry(buf, p, cdEnd)
		if !ok {
			return nil, fmt.Errorf("apk: 中央目录条目损坏 offset=%d", p)
		}
		out = append(out, e)
		p += 46 + nameLen + extraLen + commentLen
	}
	if p != cdEnd {
		// ZIP permits one optional digital-signature record after the file
		// headers. Other trailing bytes mean the count or directory is wrong.
		if cdEnd-p < 6 || le.Uint32(buf[p:]) != 0x05054b50 || uint64(le.Uint16(buf[p+4:])) != cdEnd-p-6 {
			return nil, errors.New("apk: 中央目录条目数或尾部长度不符")
		}
	}
	return out, nil
}

func parseCDEntry(buf []byte, hdr, cdEnd uint64) (Entry, bool) {
	if hdr > cdEnd || cdEnd > uint64(len(buf)) || cdEnd-hdr < 46 {
		return Entry{}, false
	}
	nameLen := uint64(le.Uint16(buf[hdr+28:]))
	extraLen := uint64(le.Uint16(buf[hdr+30:]))
	commentLen := uint64(le.Uint16(buf[hdr+32:]))
	nameStart := hdr + 46
	nameEnd := nameStart + nameLen
	if nameLen+extraLen+commentLen > cdEnd-nameStart {
		return Entry{}, false
	}
	e := Entry{
		Name:           string(buf[nameStart:nameEnd]),
		Method:         le.Uint16(buf[hdr+10:]),
		CompressedSize: uint64(le.Uint32(buf[hdr+20:])),
		UncompSize:     uint64(le.Uint32(buf[hdr+24:])),
		LocalHeaderOff: uint64(le.Uint32(buf[hdr+42:])),
	}
	// ZIP64 扩展字段：0xFFFFFFFF 表示真实值在 extra 里
	if e.UncompSize == 0xFFFFFFFF || e.CompressedSize == 0xFFFFFFFF || e.LocalHeaderOff == 0xFFFFFFFF {
		parseZip64Extra(buf[nameEnd:nameEnd+extraLen], &e)
		if e.UncompSize == 0xFFFFFFFF || e.CompressedSize == 0xFFFFFFFF || e.LocalHeaderOff == 0xFFFFFFFF {
			return Entry{}, false
		}
	}
	return e, true
}

func parseZip64Extra(extra []byte, e *Entry) {
	p := 0
	for p+4 <= len(extra) {
		id := le.Uint16(extra[p:])
		sz := int(le.Uint16(extra[p+2:]))
		p += 4
		if p+sz > len(extra) {
			return
		}
		if id == 0x0001 {
			q := p
			if e.UncompSize == 0xFFFFFFFF && q+8 <= p+sz {
				e.UncompSize = le.Uint64(extra[q:])
				q += 8
			}
			if e.CompressedSize == 0xFFFFFFFF && q+8 <= p+sz {
				e.CompressedSize = le.Uint64(extra[q:])
				q += 8
			}
			if e.LocalHeaderOff == 0xFFFFFFFF && q+8 <= p+sz {
				e.LocalHeaderOff = le.Uint64(extra[q:])
			}
			return
		}
		p += sz
	}
}

func findZip64(buf []byte, eocd int) (cdOff, cdSize, total uint64, ok bool) {
	// ZIP64 EOCD locator 紧邻 EOCD 之前，固定 20 字节
	loc := eocd - 20
	if loc < 0 || !bytes.Equal(buf[loc:loc+4], sigEOCD64Loc) {
		return 0, 0, 0, false
	}
	z64 := le.Uint64(buf[loc+8:])
	if z64 > uint64(loc) || uint64(loc)-z64 < 56 || !bytes.Equal(buf[z64:z64+4], sigEOCD64) {
		return 0, 0, 0, false
	}
	recordSize := le.Uint64(buf[z64+4:])
	if recordSize < 44 || recordSize > uint64(loc)-z64-12 {
		return 0, 0, 0, false
	}
	total = le.Uint64(buf[z64+32:])
	cdSize = le.Uint64(buf[z64+40:])
	cdOff = le.Uint64(buf[z64+48:])
	return cdOff, cdSize, total, true
}

func isTopLevelDex(name string) bool {
	if len(name) < 5 || name[len(name)-4:] != ".dex" {
		return false
	}
	for i := 0; i < len(name); i++ {
		if name[i] == '/' {
			return false
		}
	}
	return true
}

// ---------- 解压 ----------

// flate.Reader 池：避免每个 DEX 都重新分配 huffman 表
var flateReaderPool = sync.Pool{
	New: func() any { return flate.NewReader(bytes.NewReader(nil)) },
}

// Read 解压一个条目。返回的切片对 STORED 条目是原地零拷贝视图。
func (a *Archive) Read(e Entry) ([]byte, error) {
	buf := a.m.Data
	off := e.LocalHeaderOff
	if off > uint64(len(buf)) || uint64(len(buf))-off < 30 {
		return nil, errors.New("apk: local header 越界")
	}
	if !bytes.Equal(buf[off:off+4], sigLH) {
		return nil, errors.New("apk: local header 签名错误")
	}
	nameLen := uint64(le.Uint16(buf[off+26:]))
	extraLen := uint64(le.Uint16(buf[off+28:]))
	dataOff := off + 30 + nameLen + extraLen
	if dataOff > uint64(len(buf)) || e.CompressedSize > uint64(len(buf))-dataOff {
		return nil, errors.New("apk: 压缩数据越界")
	}
	end := dataOff + e.CompressedSize
	comp := buf[dataOff:end]

	switch e.Method {
	case 0: // STORED：零拷贝，直接返回映射视图
		if e.UncompSize != e.CompressedSize {
			return nil, errors.New("apk: 未压缩长度与存储数据长度不符")
		}
		return comp, nil
	case 8: // DEFLATE
		return inflateRaw(comp, e.UncompSize)
	}
	return nil, fmt.Errorf("apk: 不支持的压缩方法 %d", e.Method)
}

// inflateRaw 解压 raw deflate 流，并核对声明长度。限制初次预分配，
// 避免很短的畸形流仅凭伪造长度就分配数 GB；大条目按实际数据增长。
func inflateRaw(comp []byte, uncompSize uint64) ([]byte, error) {
	if uncompSize > 256<<20 {
		return nil, errors.New("apk: decoded entry exceeds 256 MiB")
	}
	// ZIP64 sizes can exceed int64. No Go byte slice can represent them.
	if uncompSize > uint64(^uint(0)>>1) {
		return nil, errors.New("apk: 解压长度超出可表示范围")
	}
	fr := flateReaderPool.Get().(io.ReadCloser)
	defer flateReaderPool.Put(fr)
	if r, ok := fr.(flate.Resetter); ok {
		if err := r.Reset(bytes.NewReader(comp), nil); err != nil {
			return nil, err
		}
	}
	const maxPrealloc = 32 << 20
	initialSize := uncompSize
	if initialSize > maxPrealloc {
		initialSize = maxPrealloc
	}
	out := make([]byte, initialSize)
	if _, err := io.ReadFull(fr, out); err != nil {
		return nil, fmt.Errorf("apk: 解压长度与声明不符: %w", err)
	}
	if uncompSize > initialSize {
		sb := bytes.NewBuffer(out)
		remaining := uncompSize - initialSize
		if _, err := io.CopyN(sb, fr, int64(remaining)); err != nil {
			return nil, fmt.Errorf("apk: 解压长度与声明不符: %w", err)
		}
		out = sb.Bytes()
	}
	var extra [1]byte
	if n, err := fr.Read(extra[:]); n != 0 || (err != nil && err != io.EOF) {
		return nil, errors.New("apk: 解压长度与声明不符")
	}
	return out, nil
}

// ReadByName 按名字读取条目内容。
func (a *Archive) ReadByName(name string) ([]byte, error) {
	entries, err := a.AllEntries()
	if err != nil {
		return nil, err
	}
	for _, e := range entries {
		if e.Name == name {
			return a.Read(e)
		}
	}
	return nil, fmt.Errorf("apk: 条目不存在 %s", name)
}
