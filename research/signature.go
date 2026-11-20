// Package research contains offline helpers ported from the supplied skill sources.
package research

import (
	"crypto/hmac"
	"crypto/md5"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
)

const maximumSafeInteger int64 = 9007199254740991

func scalar(value any) (string, error) {
	switch v := value.(type) {
	case nil:
		return "null", nil
	case string:
		return v, nil
	case bool:
		return strconv.FormatBool(v), nil
	case int:
		return scalar(int64(v))
	case int64:
		if v >= -maximumSafeInteger && v <= maximumSafeInteger {
			return strconv.FormatInt(v, 10), nil
		}
	case json.Number:
		n, err := strconv.ParseInt(string(v), 10, 64)
		if err == nil {
			return scalar(n)
		}
	}
	return "", errors.New("format requires observed scalars or safe integers; nested objects and floating point values are not supported")
}
func Canonical(params map[string]any) (string, error) {
	if params == nil {
		return "", errors.New("params object required")
	}
	keys := []string{}
	for key := range params {
		for _, r := range key {
			if r > 127 {
				return "", errors.New("format requires ASCII keys")
			}
		}
		keys = append(keys, key)
	}
	sort.Strings(keys)
	parts := []string{}
	for _, key := range keys {
		value := params[key]
		var text string
		if array, ok := value.([]any); ok {
			values := []string{}
			for _, item := range array {
				if item == nil {
					values = append(values, "")
					continue
				}
				v, err := scalar(item)
				if err != nil {
					return "", err
				}
				values = append(values, v)
			}
			text = strings.Join(values, ",")
		} else {
			v, err := scalar(value)
			if err != nil {
				return "", err
			}
			text = v
		}
		parts = append(parts, key+"="+text)
	}
	return strings.Join(parts, "&"), nil
}

type SignatureResult struct {
	Signature  string `json:"signature"`
	InputHex   string `json:"input_hex,omitempty"`
	InputBytes int    `json:"input_bytes"`
	Format     string `json:"format"`
}

func SignSuffixExample(params map[string]any, key string) (SignatureResult, error) {
	canonical, err := Canonical(params)
	if err != nil {
		return SignatureResult{}, err
	}
	input := []byte(canonical)
	digest := md5.Sum([]byte(canonical + key))
	return SignatureResult{Signature: hex.EncodeToString(digest[:]), InputHex: hex.EncodeToString(input), InputBytes: len(input), Format: "observed-md5-suffix-example"}, nil
}
func SignHMACExample(body, key, timestamp, nonce string) SignatureResult {
	input := []byte(timestamp + nonce + body)
	h := hmac.New(sha256.New, []byte(key))
	h.Write(input)
	return SignatureResult{Signature: fmt.Sprintf("%x", h.Sum(nil)), InputBytes: len(input), Format: "observed-hmac-sha256-example"}
}
