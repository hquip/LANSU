// Package wxcdp ports e0e1-wx's WeChat mini-program DevTools CDP bridge to Go.
//
// After the wxhook Frida agent patches the CDP filter + enables debug, the
// WeChat WMPF runtime connects its remote-debug WebSocket back to
// 127.0.0.1:9421 speaking a protobuf-framed protocol (WARemoteDebug_*). This
// package terminates that connection (the "debug server"), unwraps the embedded
// Chrome DevTools Protocol (CDP) JSON, and re-serves it as a plain CDP
// WebSocket (the "proxy server") that Chrome's bundled DevTools frontend can
// attach to — giving a full F12 DevTools window for the mini-program.
//
// proto.go is a dependency-free hand-rolled codec for the two message types the
// bridge needs (the schema is tiny and stable):
//
//	WARemoteDebug_DebugMessage { seq#1 u32, after#2 u32, category#3 str,
//	                             data#4 bytes, compressAlgo#5 u32, originalSize#6 u32 }
//	WARemoteDebug_ChromeDevtools{ opId#1 u64, payload#2 str, jscontextId#3 str }
package wxcdp

import (
	"bytes"
	"compress/zlib"
	"encoding/binary"
	"io"
)

const compressZlib = 1 // CompressAlgo.Zlib bit

func putUvarint(b *bytes.Buffer, x uint64) {
	var tmp [binary.MaxVarintLen64]byte
	n := binary.PutUvarint(tmp[:], x)
	b.Write(tmp[:n])
}

func fieldTag(field, wire int) uint64 { return uint64(field)<<3 | uint64(wire) }

// debugMessage is the WARemoteDebug_DebugMessage outer frame.
type debugMessage struct {
	Seq          uint32
	After        uint32
	Category     string
	Data         []byte
	CompressAlgo uint32
	OriginalSize uint32
}

func (m *debugMessage) encode() []byte {
	var b bytes.Buffer
	if m.Seq != 0 {
		putUvarint(&b, fieldTag(1, 0))
		putUvarint(&b, uint64(m.Seq))
	}
	if m.After != 0 {
		putUvarint(&b, fieldTag(2, 0))
		putUvarint(&b, uint64(m.After))
	}
	if m.Category != "" {
		putUvarint(&b, fieldTag(3, 2))
		putUvarint(&b, uint64(len(m.Category)))
		b.WriteString(m.Category)
	}
	if len(m.Data) > 0 {
		putUvarint(&b, fieldTag(4, 2))
		putUvarint(&b, uint64(len(m.Data)))
		b.Write(m.Data)
	}
	if m.CompressAlgo != 0 {
		putUvarint(&b, fieldTag(5, 0))
		putUvarint(&b, uint64(m.CompressAlgo))
	}
	if m.OriginalSize != 0 {
		putUvarint(&b, fieldTag(6, 0))
		putUvarint(&b, uint64(m.OriginalSize))
	}
	return b.Bytes()
}

func decodeDebugMessage(buf []byte) *debugMessage {
	m := &debugMessage{}
	for len(buf) > 0 {
		t, n := binary.Uvarint(buf)
		if n <= 0 {
			break
		}
		buf = buf[n:]
		field, wire := int(t>>3), int(t&7)
		switch wire {
		case 0:
			v, n := binary.Uvarint(buf)
			if n <= 0 {
				return m
			}
			buf = buf[n:]
			switch field {
			case 1:
				m.Seq = uint32(v)
			case 2:
				m.After = uint32(v)
			case 5:
				m.CompressAlgo = uint32(v)
			case 6:
				m.OriginalSize = uint32(v)
			}
		case 2:
			l, n := binary.Uvarint(buf)
			if n <= 0 || int(l) > len(buf) {
				return m
			}
			buf = buf[n:]
			val := buf[:l]
			buf = buf[l:]
			switch field {
			case 3:
				m.Category = string(val)
			case 4:
				m.Data = append([]byte(nil), val...)
			}
		case 5:
			if len(buf) < 4 {
				return m
			}
			buf = buf[4:]
		case 1:
			if len(buf) < 8 {
				return m
			}
			buf = buf[8:]
		default:
			return m
		}
	}
	return m
}

// chromeDevtools is the WARemoteDebug_ChromeDevtools inner payload.
type chromeDevtools struct {
	OpID        uint64
	Payload     string
	JsContextID string
}

func (c *chromeDevtools) encode() []byte {
	var b bytes.Buffer
	if c.OpID != 0 {
		putUvarint(&b, fieldTag(1, 0))
		putUvarint(&b, c.OpID)
	}
	if c.Payload != "" {
		putUvarint(&b, fieldTag(2, 2))
		putUvarint(&b, uint64(len(c.Payload)))
		b.WriteString(c.Payload)
	}
	if c.JsContextID != "" {
		putUvarint(&b, fieldTag(3, 2))
		putUvarint(&b, uint64(len(c.JsContextID)))
		b.WriteString(c.JsContextID)
	}
	return b.Bytes()
}

func decodeChromeDevtools(buf []byte) *chromeDevtools {
	c := &chromeDevtools{}
	for len(buf) > 0 {
		t, n := binary.Uvarint(buf)
		if n <= 0 {
			break
		}
		buf = buf[n:]
		field, wire := int(t>>3), int(t&7)
		switch wire {
		case 0:
			v, n := binary.Uvarint(buf)
			if n <= 0 {
				return c
			}
			buf = buf[n:]
			if field == 1 {
				c.OpID = v
			}
		case 2:
			l, n := binary.Uvarint(buf)
			if n <= 0 || int(l) > len(buf) {
				return c
			}
			buf = buf[n:]
			val := buf[:l]
			buf = buf[l:]
			if field == 2 {
				c.Payload = string(val)
			} else if field == 3 {
				c.JsContextID = string(val)
			}
		default:
			return c
		}
	}
	return c
}

// wrapCDP wraps a CDP JSON command into a serialized DebugMessage for WeChat.
func wrapCDP(cdpJSON string, seq uint32, opID uint64) []byte {
	inner := (&chromeDevtools{OpID: opID, Payload: cdpJSON}).encode()
	dm := &debugMessage{Seq: seq, Category: "chromeDevtools", Data: inner}
	return dm.encode()
}

// unwrapCDP extracts the CDP JSON payload from a WeChat DebugMessage frame.
// Returns the message category and (for devtools categories) the CDP JSON.
func unwrapCDP(frame []byte) (category, cdpJSON string) {
	dm := decodeDebugMessage(frame)
	if dm == nil {
		return "", ""
	}
	data := dm.Data
	if dm.CompressAlgo&compressZlib != 0 && len(data) > 0 {
		if dec, err := zlibDecompress(data); err == nil {
			data = dec
		}
	}
	if dm.Category == "chromeDevtools" || dm.Category == "chromeDevtoolsResult" {
		return dm.Category, decodeChromeDevtools(data).Payload
	}
	return dm.Category, ""
}

func zlibDecompress(b []byte) ([]byte, error) {
	r, err := zlib.NewReader(bytes.NewReader(b))
	if err != nil {
		return nil, err
	}
	defer r.Close()
	return io.ReadAll(r)
}
