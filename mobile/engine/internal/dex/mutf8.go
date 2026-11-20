package dex

import (
	"unicode/utf16"
	"unicode/utf8"
)

// DecodeMUTF8 解码 DEX 使用的 Modified UTF-8。
//
// 与标准 UTF-8 的区别：
//   - U+0000 编码为 0xC0 0x80（避免嵌入 NUL）
//   - 补充平面字符编码为 CESU-8（两个 3 字节代理项）而非 4 字节序列
//   - 孤立 UTF-16 代理项用 WTF-8 保留；遍历结果时应使用 DecodeStringRune
//
// 快路径：绝大多数 DEX 字符串是纯 ASCII，直接零拷贝转换。
func DecodeMUTF8(b []byte) string {
	ascii := true
	for _, c := range b {
		if c >= 0x80 {
			ascii = false
			break
		}
	}
	if ascii {
		return string(b)
	}
	return decodeMUTF8Slow(b)
}

func decodeMUTF8Slow(b []byte) string {
	out := make([]byte, 0, len(b)+8)
	var buf [4]byte
	i := 0
	n := len(b)
	for i < n {
		c := b[i]
		switch {
		case c < 0x80:
			out = append(out, c)
			i++
		case c&0xE0 == 0xC0:
			if i+1 >= n {
				k := utf8.EncodeRune(buf[:], utf8.RuneError)
				out = append(out, buf[:k]...)
				i = n
				break
			}
			r := rune(c&0x1F)<<6 | rune(b[i+1]&0x3F)
			k := utf8.EncodeRune(buf[:], r)
			out = append(out, buf[:k]...)
			i += 2
		case c&0xF0 == 0xE0:
			if i+2 >= n {
				i = n
				break
			}
			r := rune(c&0x0F)<<12 | rune(b[i+1]&0x3F)<<6 | rune(b[i+2]&0x3F)
			// CESU-8：高代理项后面必须跟低代理项
			if utf16.IsSurrogate(r) && i+5 < n && b[i+3]&0xF0 == 0xE0 {
				r2 := rune(b[i+3]&0x0F)<<12 | rune(b[i+4]&0x3F)<<6 | rune(b[i+5]&0x3F)
				if combined := utf16.DecodeRune(r, r2); combined != utf8.RuneError {
					k := utf8.EncodeRune(buf[:], combined)
					out = append(out, buf[:k]...)
					i += 6
					continue
				}
			}
			if utf16.IsSurrogate(r) {
				// Go 的 utf8.EncodeRune 会把孤立代理项改成 U+FFFD。
				// 原始三字节也正是 WTF-8 编码，保留它以免损坏 Java String。
				out = append(out, b[i:i+3]...)
			} else {
				k := utf8.EncodeRune(buf[:], r)
				out = append(out, buf[:k]...)
			}
			i += 3
		default:
			// 非法前导字节，按 Latin-1 兜底以免丢数据
			k := utf8.EncodeRune(buf[:], rune(c))
			out = append(out, buf[:k]...)
			i++
		}
	}
	return string(out)
}

// DecodeStringRune 读取 DecodeMUTF8 返回的字符串中的一个码点。
// 普通 Unicode 使用标准 UTF-8；孤立 UTF-16 代理项使用 WTF-8 三字节，
// 以便搜索与 Java 字面量输出保留原代码单元。
func DecodeStringRune(s string) (rune, int) {
	if len(s) >= 3 && s[0] == 0xed && s[1]&0xe0 == 0xa0 && s[2]&0xc0 == 0x80 {
		return rune(s[0]&0x0f)<<12 | rune(s[1]&0x3f)<<6 | rune(s[2]&0x3f), 3
	}
	return utf8.DecodeRuneInString(s)
}

// EncodeMUTF8 把 Go 字符串编码为 Modified UTF-8。
func EncodeMUTF8(s string) []byte {
	out := make([]byte, 0, len(s)+4)
	var buf [3]byte
	for len(s) > 0 {
		r, n := DecodeStringRune(s)
		s = s[n:]
		switch {
		case r == 0:
			out = append(out, 0xC0, 0x80)
		case r < 0x80:
			out = append(out, byte(r))
		case r < 0x800:
			out = append(out, byte(0xC0|r>>6), byte(0x80|r&0x3F))
		case r < 0x10000:
			out = append(out, byte(0xE0|r>>12), byte(0x80|(r>>6)&0x3F), byte(0x80|r&0x3F))
		default:
			// 补充平面：拆成代理对，各编 3 字节（CESU-8）
			r1, r2 := utf16.EncodeRune(r)
			for _, sr := range [2]rune{r1, r2} {
				buf[0] = byte(0xE0 | sr>>12)
				buf[1] = byte(0x80 | (sr>>6)&0x3F)
				buf[2] = byte(0x80 | sr&0x3F)
				out = append(out, buf[:]...)
			}
		}
	}
	return out
}

// MUTF8Size 返回编码后的字节长度（不含结尾 NUL）。
func MUTF8Size(s string) int {
	n := 0
	for len(s) > 0 {
		r, size := DecodeStringRune(s)
		s = s[size:]
		switch {
		case r == 0:
			n += 2
		case r < 0x80:
			n++
		case r < 0x800:
			n += 2
		case r < 0x10000:
			n += 3
		default:
			n += 6
		}
	}
	return n
}

// MUTF8RuneCount 返回 UTF-16 代码单元数量，即 string_data_item 的 utf16_size 字段。
func MUTF8RuneCount(s string) int {
	n := 0
	for len(s) > 0 {
		r, size := DecodeStringRune(s)
		s = s[size:]
		if r >= 0x10000 {
			n += 2
		} else {
			n++
		}
	}
	return n
}
