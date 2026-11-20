package dex

// ULEB128 / SLEB128 读写。
//
// DEX 的 LEB128 最多五字节。畸形或截断编码必须报错，不能读入相邻结构
// 或依赖调用方补 padding。旧接口通过 ParseError 保持调用方式兼容。

// ReadULEB128 返回值与消耗的字节数。
func ReadULEB128(data []byte, pos int) (uint32, int) {
	v, n, err := ReadULEB128Checked(data, pos)
	if err != nil {
		panic(err)
	}
	return v, n
}

// ReadULEB128Checked decodes a 32-bit value without panicking on invalid input.
func ReadULEB128Checked(data []byte, pos int) (uint32, int, error) {
	if pos < 0 || pos >= len(data) {
		return 0, 0, malformed(pos, "truncated ULEB128")
	}
	var value uint32
	for i := 0; i < 5; i++ {
		if i >= len(data)-pos {
			return 0, 0, malformed(pos, "truncated ULEB128")
		}
		b := data[pos+i]
		if i == 4 && b > 0x0f {
			return 0, 0, malformed(pos, "ULEB128 exceeds 32 bits")
		}
		value |= uint32(b&0x7f) << uint(i*7)
		if b&0x80 == 0 {
			return value, i + 1, nil
		}
	}
	return 0, 0, malformed(pos, "unterminated ULEB128")
}

// ULEB128Len 只求长度，不解码值。用于跳过字段。
func ULEB128Len(data []byte, pos int) int {
	_, n := ReadULEB128(data, pos)
	return n
}

// ReadULEB128P1 读取 uleb128p1（值为 uleb128 - 1，用于可空索引）。
func ReadULEB128P1(data []byte, pos int) (int32, int) {
	v, n := ReadULEB128(data, pos)
	return int32(v) - 1, n
}

// ReadSLEB128 读取有符号 LEB128。
func ReadSLEB128(data []byte, pos int) (int32, int) {
	v, n, err := ReadSLEB128Checked(data, pos)
	if err != nil {
		panic(err)
	}
	return v, n
}

// ReadSLEB128Checked decodes a signed 32-bit value with bounded reads.
func ReadSLEB128Checked(data []byte, pos int) (int32, int, error) {
	if pos < 0 || pos >= len(data) {
		return 0, 0, malformed(pos, "truncated SLEB128")
	}
	var result int32
	for i := 0; i < 5; i++ {
		if i >= len(data)-pos {
			return 0, 0, malformed(pos, "truncated SLEB128")
		}
		b := data[pos+i]
		if i == 4 && (b&0x80 != 0 || (b&0x78 != 0 && b&0x78 != 0x78)) {
			return 0, 0, malformed(pos, "SLEB128 exceeds 32 bits")
		}
		shift := uint(i * 7)
		result |= int32(b&0x7f) << shift
		if b&0x80 == 0 {
			if shift+7 < 32 && b&0x40 != 0 {
				result |= -1 << (shift + 7)
			}
			return result, i + 1, nil
		}
	}
	return 0, 0, malformed(pos, "unterminated SLEB128")
}

// AppendULEB128 把值以 uleb128 追加到 dst。
func AppendULEB128(dst []byte, value uint32) []byte {
	for value > 0x7f {
		dst = append(dst, byte(value&0x7f)|0x80)
		value >>= 7
	}
	return append(dst, byte(value))
}

// ULEB128Size 返回编码后的字节数。
func ULEB128Size(value uint32) int {
	n := 1
	for value > 0x7f {
		value >>= 7
		n++
	}
	return n
}

// AppendSLEB128 把有符号值以 sleb128 追加到 dst。
func AppendSLEB128(dst []byte, value int32) []byte {
	for {
		b := byte(value & 0x7f)
		value >>= 7
		if (value == 0 && b&0x40 == 0) || (value == -1 && b&0x40 != 0) {
			return append(dst, b)
		}
		dst = append(dst, b|0x80)
	}
}

// AppendULEB128P1 追加 uleb128p1。
func AppendULEB128P1(dst []byte, value int32) []byte {
	return AppendULEB128(dst, uint32(value+1))
}
