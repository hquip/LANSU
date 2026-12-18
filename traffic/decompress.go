package traffic

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"io"
	"strings"
	"unicode/utf8"

	"github.com/andybalholm/brotli"
	"github.com/klauspost/compress/zstd"
)

const maxDecompressedTrafficBytes int64 = 16 << 20

// parseContentEncoding extracts the normalized Content-Encoding token (e.g.
// "gzip", "deflate", "br", "zstd") from a stored HTTP response header block.
func parseContentEncoding(head string) string {
	for _, line := range strings.Split(head, "\n") {
		line = strings.TrimSpace(strings.TrimSuffix(line, "\r"))
		if line == "" {
			continue
		}
		k, v, ok := strings.Cut(line, ":")
		if !ok || !strings.EqualFold(strings.TrimSpace(k), "Content-Encoding") {
			continue
		}
		// Handle multi-token headers by picking the outermost encoding.
		parts := strings.Split(v, ",")
		for i := len(parts) - 1; i >= 0; i-- {
			enc := strings.ToLower(strings.TrimSpace(parts[i]))
			switch enc {
			case "", "identity":
				continue
			case "gzip", "x-gzip":
				return "gzip"
			case "deflate":
				return "deflate"
			case "br", "brotli":
				return "br"
			case "zstd":
				return "zstd"
			}
		}
	}
	return ""
}

// decompressHTTPBody attempts bounded decompression of a captured HTTP response
// body when its headers declare gzip/deflate/br/zstd (or when raw starts with a
// gzip magic header on a gzip-declared response). Returns ok=false if the body
// is already plain text or cannot be safely decoded, leaving callers to fall
// back to the stored raw bytes without failing the read.
func decompressHTTPBody(head string, raw []byte, maxBytes int64) (decoded []byte, enc string, ok bool) {
	if len(raw) == 0 {
		return nil, "", false
	}
	enc = parseContentEncoding(head)
	if enc == "" {
		return nil, "", false
	}
	if maxBytes <= 0 || maxBytes > maxDecompressedTrafficBytes {
		maxBytes = maxDecompressedTrafficBytes
	}

	readBounded := func(r io.Reader) ([]byte, error) {
		data, err := io.ReadAll(io.LimitReader(r, maxBytes+1))
		if int64(len(data)) > maxBytes {
			return nil, io.ErrShortBuffer
		}
		return data, err
	}

	var out []byte
	var err error
	switch enc {
	case "gzip":
		// Skip already-plain responses that kept a stale Content-Encoding header.
		if len(raw) < 2 || raw[0] != 0x1f || raw[1] != 0x8b {
			return nil, enc, false
		}
		gr, gerr := gzip.NewReader(bytes.NewReader(raw))
		if gerr != nil {
			return nil, enc, false
		}
		out, err = readBounded(gr)
		_ = gr.Close()
	case "deflate":
		zr, zerr := zlib.NewReader(bytes.NewReader(raw))
		if zerr == nil {
			out, err = readBounded(zr)
			_ = zr.Close()
		} else {
			fr := flate.NewReader(bytes.NewReader(raw))
			out, err = readBounded(fr)
			_ = fr.Close()
		}
	case "br":
		out, err = readBounded(brotli.NewReader(bytes.NewReader(raw)))
	case "zstd":
		dec, zerr := zstd.NewReader(bytes.NewReader(raw))
		if zerr != nil {
			return nil, enc, false
		}
		out, err = readBounded(dec)
		dec.Close()
	default:
		return nil, "", false
	}

	if err == nil && len(out) > 0 {
		return out, enc, true
	}
	// If the capture was truncated mid-stream, keep valid UTF-8 prefix bytes that
	// already decompressed cleanly instead of dumping unreadable raw base64.
	if len(out) > 0 && err != io.ErrShortBuffer && utf8.Valid(out) {
		return out, enc, true
	}
	return nil, enc, false
}
