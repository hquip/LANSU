package api

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"lansu/captureengine/internal/model"
	"lansu/captureengine/internal/proxy"
	"lansu/captureengine/internal/store"
)

// ---------------- Map Local / Map Remote ----------------

func (s *Server) mapRulesList(w http.ResponseWriter, r *http.Request) {
	if s.proxy == nil {
		writeJSON(w, http.StatusOK, []any{})
		return
	}
	writeJSON(w, http.StatusOK, s.proxy.MapRules().List())
}

func (s *Server) mapRulesAdd(w http.ResponseWriter, r *http.Request) {
	if s.proxy == nil {
		writeErr(w, http.StatusNotImplemented, "proxy not available")
		return
	}
	var rule proxy.MapRule
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<20)).Decode(&rule); err != nil {
		writeErr(w, http.StatusBadRequest, "bad json: "+err.Error())
		return
	}
	saved, err := s.proxy.MapRules().Add(&rule)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, saved)
}

func (s *Server) mapRulesDelete(w http.ResponseWriter, r *http.Request) {
	if s.proxy == nil {
		writeErr(w, http.StatusNotImplemented, "proxy not available")
		return
	}
	id := strings.TrimSpace(r.PathValue("id"))
	if id == "" || !s.proxy.MapRules().Delete(id) {
		writeErr(w, http.StatusNotFound, "map rule not found")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"deleted": id})
}

// ---------------- Project Snapshot Export / Import ----------------

type projectSnapshot struct {
	Version    int                        `json:"version"`
	ExportedAt time.Time                  `json:"exported_at"`
	Config     *proxy.PersistedConfig     `json:"config,omitempty"`
	HTTP       []*model.HTTPTx            `json:"http"`
	UIState    map[string]json.RawMessage `json:"ui_state,omitempty"`
}

func (s *Server) exportProjectSnapshot(w http.ResponseWriter, r *http.Request) {
	snap := projectSnapshot{
		Version:    1,
		ExportedAt: time.Now().UTC(),
		UIState:    s.exportUIState(),
	}
	if s.proxy != nil {
		cfg := s.proxy.ExportConfig()
		snap.Config = &cfg
	}
	txs, _, disk, err := s.st.QueryHTTPPage(store.HTTPQuery{Limit: 0, Offset: 0, Summary: false})
	if err != nil || !disk {
		txs = s.st.ListHTTPTx("")
	}
	snap.HTTP = txs
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="capx-snapshot-%s.capx.json"`, time.Now().Format("20060102-150405")))
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	_ = enc.Encode(snap)
}

func (s *Server) importProjectSnapshot(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(io.LimitReader(r.Body, 64<<20))
	if err != nil {
		writeErr(w, http.StatusBadRequest, "read snapshot: "+err.Error())
		return
	}
	var snap projectSnapshot
	if err := json.Unmarshal(body, &snap); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid snapshot json: "+err.Error())
		return
	}
	if s.guard != nil && !s.guard.active.Load() && hasActiveProxyConfig(snap.Config) {
		writeErr(w, http.StatusForbidden, `active mode disabled: importing live proxy mutation rules requires POST /api/policy {"allow_active":true}`)
		return
	}
	clearFlag := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("clear")))
	if clearFlag == "1" || clearFlag == "true" {
		_, _ = s.st.ClearHistoryAndNotify()
	}
	if snap.Config != nil && s.proxy != nil {
		s.proxy.ImportConfig(*snap.Config)
	}
	if len(snap.UIState) > 0 {
		_ = s.importUIState(snap.UIState)
	}
	imported := 0
	for _, tx := range snap.HTTP {
		if tx == nil || tx.Host == "" {
			continue
		}
		cp := *tx
		cp.ID = 0
		s.st.AddHTTPTx(&cp)
		imported++
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":             true,
		"imported_http":  imported,
		"config_applied": snap.Config != nil && s.proxy != nil,
	})
}

// ---------------- AES / SM4 / Base64 / Hex / URL Crypto Transform ----------------

type cryptoTransformReq struct {
	Op             string `json:"op"`              // decrypt | encrypt
	Algo           string `json:"algo"`            // aes-cbc | aes-ecb | aes-gcm | sm4-cbc | sm4-ecb | base64 | hex | url
	Input          string `json:"input"`
	Key            string `json:"key"`
	IV             string `json:"iv"`
	KeyEncoding    string `json:"key_encoding"`    // utf8 | hex | base64
	InputEncoding  string `json:"input_encoding"`  // base64 | hex | utf8
	OutputEncoding string `json:"output_encoding"` // optional: base64 | hex
}

func (s *Server) cryptoTransform(w http.ResponseWriter, r *http.Request) {
	var req cryptoTransformReq
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<20)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "bad json")
		return
	}
	op := strings.ToLower(strings.TrimSpace(req.Op))
	if op == "" {
		op = "decrypt"
	}
	algo := strings.ToLower(strings.TrimSpace(req.Algo))
	out, err := runCryptoTransform(op, algo, req.Input, req.Key, req.IV, req.KeyEncoding, req.InputEncoding, req.OutputEncoding)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "output": out})
}

func cleanCipherString(s string) string {
	s = strings.TrimSpace(s)
	if len(s) >= 2 && ((s[0] == '"' && s[len(s)-1] == '"') || (s[0] == '\'' && s[len(s)-1] == '\'')) {
		s = strings.TrimSpace(s[1 : len(s)-1])
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case ' ', '\t', '\r', '\n':
			continue
		default:
			b.WriteByte(s[i])
		}
	}
	return b.String()
}

func isPureHex(s string) bool {
	if len(s) < 16 || len(s)%2 != 0 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return true
}

func decodeBytes(s, enc string) ([]byte, error) {
	switch strings.ToLower(strings.TrimSpace(enc)) {
	case "auto":
		cleaned := cleanCipherString(s)
		trimmed := strings.TrimPrefix(strings.TrimPrefix(cleaned, "0x"), "0X")
		if isPureHex(trimmed) {
			return hex.DecodeString(trimmed)
		}
		for _, dec := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
			if b, err := dec.DecodeString(cleaned); err == nil {
				return b, nil
			}
		}
		return base64.StdEncoding.DecodeString(cleaned)
	case "hex":
		cleaned := cleanCipherString(s)
		cleaned = strings.TrimPrefix(strings.TrimPrefix(cleaned, "0x"), "0X")
		return hex.DecodeString(cleaned)
	case "base64", "b64":
		cleaned := cleanCipherString(s)
		for _, dec := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
			if b, err := dec.DecodeString(cleaned); err == nil {
				return b, nil
			}
		}
		return base64.StdEncoding.DecodeString(cleaned)
	default:
		return []byte(s), nil
	}
}

func encodeBytes(b []byte, enc string) string {
	switch strings.ToLower(strings.TrimSpace(enc)) {
	case "hex":
		return hex.EncodeToString(b)
	case "utf8":
		return string(b)
	default:
		return base64.StdEncoding.EncodeToString(b)
	}
}

func pkcs7Pad(src []byte, blockSize int) []byte {
	pad := blockSize - (len(src) % blockSize)
	return append(append([]byte(nil), src...), bytes.Repeat([]byte{byte(pad)}, pad)...)
}

func pkcs7Unpad(src []byte, blockSize int) ([]byte, error) {
	if len(src) == 0 || len(src)%blockSize != 0 {
		return nil, fmt.Errorf("invalid padded length %d", len(src))
	}
	pad := int(src[len(src)-1])
	if pad <= 0 || pad > blockSize || pad > len(src) {
		return nil, fmt.Errorf("invalid pkcs7 padding")
	}
	for _, b := range src[len(src)-pad:] {
		if int(b) != pad {
			return nil, fmt.Errorf("invalid pkcs7 padding byte")
		}
	}
	return src[:len(src)-pad], nil
}

func runCryptoTransform(op, algo, input, keyStr, ivStr, keyEnc, inEnc string, outEncOpt ...string) (string, error) {
	switch algo {
	case "base64":
		if op == "encrypt" {
			return base64.StdEncoding.EncodeToString([]byte(input)), nil
		}
		b, err := decodeBytes(input, "base64")
		return string(b), err
	case "hex":
		if op == "encrypt" {
			return hex.EncodeToString([]byte(input)), nil
		}
		b, err := hex.DecodeString(strings.TrimSpace(input))
		return string(b), err
	case "url":
		if op == "encrypt" {
			return url.QueryEscape(input), nil
		}
		return url.QueryUnescape(input)
	}

	key, err := decodeBytes(keyStr, keyEnc)
	if err != nil {
		return "", fmt.Errorf("key decode: %w", err)
	}
	iv, err := decodeBytes(ivStr, keyEnc)
	if err != nil {
		return "", fmt.Errorf("iv decode: %w", err)
	}
	var block cipher.Block
	switch {
	case strings.HasPrefix(algo, "aes-"):
		block, err = aes.NewCipher(key)
		if err != nil {
			return "", fmt.Errorf("aes key (%d bytes): %w", len(key), err)
		}
	case strings.HasPrefix(algo, "sm4-"):
		block, err = newSM4Cipher(key)
		if err != nil {
			return "", err
		}
	default:
		return "", fmt.Errorf("unsupported algo %q", algo)
	}

	bs := block.BlockSize()
	if inEnc == "" {
		inEnc = "base64"
	}
	if op == "encrypt" {
		plain := []byte(input)
		var out []byte
		switch {
		case strings.HasSuffix(algo, "-ecb"):
			padded := pkcs7Pad(plain, bs)
			out = make([]byte, len(padded))
			for i := 0; i < len(padded); i += bs {
				block.Encrypt(out[i:i+bs], padded[i:i+bs])
			}
		case strings.HasSuffix(algo, "-cbc"):
			if len(iv) != bs {
				return "", fmt.Errorf("cbc iv must be %d bytes (got %d)", bs, len(iv))
			}
			padded := pkcs7Pad(plain, bs)
			out = make([]byte, len(padded))
			cipher.NewCBCEncrypter(block, iv).CryptBlocks(out, padded)
		case algo == "aes-gcm":
			gcm, err := cipher.NewGCM(block)
			if err != nil {
				return "", err
			}
			nonce := iv
			if len(nonce) == 0 {
				nonce = make([]byte, gcm.NonceSize())
				_, _ = rand.Read(nonce)
				out = gcm.Seal(nonce, nonce, plain, nil)
			} else if len(nonce) != gcm.NonceSize() {
				return "", fmt.Errorf("gcm nonce must be %d bytes", gcm.NonceSize())
			} else {
				out = gcm.Seal(nil, nonce, plain, nil)
			}
		default:
			return "", fmt.Errorf("unsupported mode %q", algo)
		}
		outEnc := ""
		if len(outEncOpt) > 0 {
			outEnc = strings.ToLower(strings.TrimSpace(outEncOpt[0]))
		}
		if outEnc == "" || outEnc == "utf8" {
			if strings.EqualFold(strings.TrimSpace(inEnc), "hex") {
				outEnc = "hex"
			} else {
				outEnc = "base64"
			}
		}
		return encodeBytes(out, outEnc), nil
	}

	raw, err := decodeBytes(input, inEnc)
	if err != nil {
		return "", fmt.Errorf("input decode: %w", err)
	}
	switch {
	case strings.HasSuffix(algo, "-ecb"):
		if len(raw) == 0 || len(raw)%bs != 0 {
			return "", fmt.Errorf("ciphertext length %d not multiple of %d", len(raw), bs)
		}
		plain := make([]byte, len(raw))
		for i := 0; i < len(raw); i += bs {
			block.Decrypt(plain[i:i+bs], raw[i:i+bs])
		}
		unpadded, err := pkcs7Unpad(plain, bs)
		if err != nil {
			return string(plain), nil
		}
		return string(unpadded), nil
	case strings.HasSuffix(algo, "-cbc"):
		if len(iv) != bs {
			return "", fmt.Errorf("cbc iv must be %d bytes (got %d)", bs, len(iv))
		}
		if len(raw) == 0 || len(raw)%bs != 0 {
			return "", fmt.Errorf("ciphertext length %d not multiple of %d", len(raw), bs)
		}
		plain := make([]byte, len(raw))
		cipher.NewCBCDecrypter(block, iv).CryptBlocks(plain, raw)
		unpadded, err := pkcs7Unpad(plain, bs)
		if err != nil {
			return string(plain), nil
		}
		return string(unpadded), nil
	case algo == "aes-gcm":
		gcm, err := cipher.NewGCM(block)
		if err != nil {
			return "", err
		}
		ns := gcm.NonceSize()
		var nonce, ct []byte
		if len(iv) == ns {
			nonce, ct = iv, raw
		} else if len(raw) > ns {
			nonce, ct = raw[:ns], raw[ns:]
		} else {
			return "", fmt.Errorf("gcm ciphertext too short")
		}
		plain, err := gcm.Open(nil, nonce, ct, nil)
		if err != nil {
			return "", fmt.Errorf("gcm open: %w", err)
		}
		return string(plain), nil
	default:
		return "", fmt.Errorf("unsupported mode %q", algo)
	}
}

// Pure-Go SM4 (GB/T 32907-2016) block cipher (16-byte key, 16-byte block).
type sm4Cipher struct {
	rk [32]uint32
}

var sm4Sbox = [256]byte{
	0xd6, 0x90, 0xe9, 0xfe, 0xcc, 0xe1, 0x3d, 0xb7, 0x16, 0xb6, 0x14, 0xc2, 0x28, 0xfb, 0x2c, 0x05,
	0x2b, 0x67, 0x9a, 0x76, 0x2a, 0xbe, 0x04, 0xc3, 0xaa, 0x44, 0x13, 0x26, 0x49, 0x86, 0x06, 0x99,
	0x9c, 0x42, 0x50, 0xf4, 0x91, 0xef, 0x98, 0x7a, 0x33, 0x54, 0x0b, 0x43, 0xed, 0xcf, 0xac, 0x62,
	0xe4, 0xb3, 0x1c, 0xa9, 0xc9, 0x08, 0xe8, 0x95, 0x80, 0xdf, 0x94, 0xfa, 0x75, 0x8f, 0x3f, 0xa6,
	0x47, 0x07, 0xa7, 0xfc, 0xf3, 0x73, 0x17, 0xba, 0x83, 0x59, 0x3c, 0x19, 0xe6, 0x85, 0x4f, 0xa8,
	0x68, 0x6b, 0x81, 0xb2, 0x71, 0x64, 0xda, 0x8b, 0xf8, 0xeb, 0x0f, 0x4b, 0x70, 0x56, 0x9d, 0x35,
	0x1e, 0x24, 0x0e, 0x5e, 0x63, 0x58, 0xd1, 0xa2, 0x25, 0x22, 0x7c, 0x3b, 0x01, 0x21, 0x78, 0x87,
	0xd4, 0x00, 0x46, 0x57, 0x9f, 0xd3, 0x27, 0x52, 0x4c, 0x36, 0x02, 0xe7, 0xa0, 0xc4, 0xc8, 0x9e,
	0xea, 0xbf, 0x8a, 0xd2, 0x40, 0xc7, 0x38, 0xb5, 0xa3, 0xf7, 0xf2, 0xce, 0xf9, 0x61, 0x15, 0xa1,
	0xe0, 0xae, 0x5d, 0xa4, 0x9b, 0x34, 0x1a, 0x55, 0xad, 0x93, 0x32, 0x30, 0xf5, 0x8c, 0xb1, 0xe3,
	0x1d, 0xf6, 0xe2, 0x2e, 0x82, 0x66, 0xca, 0x60, 0xc0, 0x29, 0x23, 0xab, 0x0d, 0x53, 0x4e, 0x6f,
	0xd5, 0xdb, 0x37, 0x45, 0xde, 0xfd, 0x8e, 0x2f, 0x03, 0xff, 0x6a, 0x72, 0x6d, 0x6c, 0x5b, 0x51,
	0x8d, 0x1b, 0xaf, 0x92, 0xbb, 0xdd, 0xbc, 0x7f, 0x11, 0xd9, 0x5c, 0x41, 0x1f, 0x10, 0x5a, 0xd8,
	0x0a, 0xc1, 0x31, 0x88, 0xa5, 0xcd, 0x7b, 0xbd, 0x2d, 0x74, 0xd0, 0x12, 0xb8, 0xe5, 0xb4, 0xb0,
	0x89, 0x69, 0x97, 0x4a, 0x0c, 0x96, 0x77, 0x7e, 0x65, 0xb9, 0xf1, 0x09, 0xc5, 0x6e, 0xc6, 0x84,
	0x18, 0xf0, 0x7d, 0xec, 0x3a, 0xdc, 0x4d, 0x20, 0x79, 0xee, 0x5f, 0x3e, 0xd7, 0xcb, 0x39, 0x48,
}

var sm4FK = [4]uint32{0xa3b1bac6, 0x56aa3350, 0x677d9197, 0xb27022dc}
var sm4CK = [32]uint32{
	0x00070e15, 0x1c232a31, 0x383f464d, 0x545b6269, 0x70777e85, 0x8c939aa1, 0xa8afb6bd, 0xc4cbd2d9,
	0xe0e7eef5, 0xfc030a11, 0x181f262d, 0x343b4249, 0x50575e65, 0x6c737a81, 0x888f969d, 0xa4abb2b9,
	0xc0c7ced5, 0xdce3eaf1, 0xf8ff060d, 0x141b2229, 0x30373e45, 0x4c535a61, 0x686f767d, 0x848b9299,
	0xa0a7aeb5, 0xbcc3cad1, 0xd8dfe6ed, 0xf4fb0209, 0x10171e25, 0x2c333a41, 0x484f565d, 0x646b7279,
}

func rotl32(x uint32, n uint) uint32 { return (x << n) | (x >> (32 - n)) }

func sm4Tau(a uint32) uint32 {
	return uint32(sm4Sbox[byte(a>>24)])<<24 |
		uint32(sm4Sbox[byte(a>>16)])<<16 |
		uint32(sm4Sbox[byte(a>>8)])<<8 |
		uint32(sm4Sbox[byte(a)])
}

func sm4L(b uint32) uint32      { return b ^ rotl32(b, 2) ^ rotl32(b, 10) ^ rotl32(b, 18) ^ rotl32(b, 24) }
func sm4LPrime(b uint32) uint32 { return b ^ rotl32(b, 13) ^ rotl32(b, 23) }

func newSM4Cipher(key []byte) (cipher.Block, error) {
	if len(key) != 16 {
		return nil, fmt.Errorf("sm4 key must be 16 bytes (got %d)", len(key))
	}
	c := &sm4Cipher{}
	var k [36]uint32
	for i := 0; i < 4; i++ {
		k[i] = binary.BigEndian.Uint32(key[i*4:i*4+4]) ^ sm4FK[i]
	}
	for i := 0; i < 32; i++ {
		k[i+4] = k[i] ^ sm4LPrime(sm4Tau(k[i+1]^k[i+2]^k[i+3]^sm4CK[i]))
		c.rk[i] = k[i+4]
	}
	return c, nil
}

func (c *sm4Cipher) BlockSize() int { return 16 }

func (c *sm4Cipher) crypt(dst, src []byte, reverse bool) {
	var x [36]uint32
	for i := 0; i < 4; i++ {
		x[i] = binary.BigEndian.Uint32(src[i*4 : i*4+4])
	}
	for i := 0; i < 32; i++ {
		rk := c.rk[i]
		if reverse {
			rk = c.rk[31-i]
		}
		x[i+4] = x[i] ^ sm4L(sm4Tau(x[i+1]^x[i+2]^x[i+3]^rk))
	}
	binary.BigEndian.PutUint32(dst[0:4], x[35])
	binary.BigEndian.PutUint32(dst[4:8], x[34])
	binary.BigEndian.PutUint32(dst[8:12], x[33])
	binary.BigEndian.PutUint32(dst[12:16], x[32])
}

func (c *sm4Cipher) Encrypt(dst, src []byte) { c.crypt(dst, src, false) }
func (c *sm4Cipher) Decrypt(dst, src []byte) { c.crypt(dst, src, true) }
