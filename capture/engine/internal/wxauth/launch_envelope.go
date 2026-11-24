package wxauth

import (
	"bytes"
	"context"
	"crypto/md5"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const (
	encryptLaunchPath   = "/v3/pcyyb_encrypt_wx_mini_program_launch_param"
	encryptBusinessID   = "pc_yyb"
	encryptSignKey      = "84e752c6ed95c057"
	encryptSignSalt     = "df683a7f1c814b4f"
	encryptHostScene    = "2100100018"
)

var appIDRE = regexp.MustCompile(`^wx[0-9a-fA-F]{16}$`)

// EnvelopeResult is a signed WMPF LaunchConfig protobuf carrying field 27.
type EnvelopeResult struct {
	AppID     string `json:"app_id"`
	EntryPath string `json:"entry_path,omitempty"`
	Config    []byte `json:"-"`
	ConfigB64 string `json:"config_b64"`
	F27Bytes  int    `json:"f27_bytes"`
	CfgBytes  int    `json:"cfg_bytes"`
	CfgSHA256 string `json:"cfg_sha256"`
}

func pbBytesField(num uint64, value []byte) []byte {
	out := binary.AppendUvarint(nil, num<<3|2)
	out = binary.AppendUvarint(out, uint64(len(value)))
	return append(out, value...)
}

// BuildLaunchConfig encodes the WMPF LaunchConfig protobuf with field 1
// (app_id), field 8 ({"require_hwnd_notify":true}), and field 27 (encrypted
// PCSDK launch envelope).
func BuildLaunchConfig(appID string, encrypted map[string]any) (cfg []byte, f27 []byte, err error) {
	if !appIDRE.MatchString(appID) {
		return nil, nil, fmt.Errorf("无效的小程序 app_id: %q", appID)
	}
	f27 = pbBytesField(1, []byte(pcsdkOpenAppID))
	for i, key := range []string{"iv", "data", "timestamp", "authtag"} {
		v, ok := encrypted[key].(string)
		if !ok || v == "" || len(v) > 4<<20 {
			return nil, nil, fmt.Errorf("启动信封字段 %s 无效", key)
		}
		f27 = append(f27, pbBytesField(uint64(i+2), []byte(v))...)
	}
	cfg = pbBytesField(1, []byte(appID))
	cfg = append(cfg, pbBytesField(8, []byte(`{"require_hwnd_notify":true}`))...)
	cfg = append(cfg, pbBytesField(27, f27)...)
	return cfg, f27, nil
}

// MintEnvelope asks the YYB PCSDK launch-param endpoint to sign an encrypted
// field-27 envelope for (appID, entryPath) using the authenticated credentials.
func (c *LoginBufferClient) MintEnvelope(ctx context.Context, creds Credentials, appID, entryPath string) (EnvelopeResult, error) {
	appID = strings.TrimSpace(appID)
	entryPath = strings.TrimSpace(entryPath)
	if !appIDRE.MatchString(appID) || len(entryPath) > 4096 {
		return EnvelopeResult{}, errors.New("app_id 或启动路径不合法")
	}
	if !creds.HasPCSDKScope() {
		return EnvelopeResult{}, ErrScopeRequired
	}
	if creds.Guid == "" {
		return EnvelopeResult{}, ErrGuidRequired
	}
	payload := map[string]any{
		"app_id":     appID,
		"entry_url":  entryPath,
		"host_scene": encryptHostScene,
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(payload); err != nil {
		return EnvelopeResult{}, errors.New("编码启动参数失败")
	}
	raw := bytes.TrimSuffix(buf.Bytes(), []byte{'\n'})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.endpoint+encryptLaunchPath, bytes.NewReader(raw))
	if err != nil {
		return EnvelopeResult{}, errors.New("启动信封请求地址无效")
	}
	ts := strconv.FormatInt(time.Now().UnixMilli(), 10)
	nonceBig, err := rand.Int(rand.Reader, big.NewInt(10000))
	if err != nil {
		return EnvelopeResult{}, errors.New("生成请求随机数失败")
	}
	nonce := nonceBig.String()
	var reqID [8]byte
	if _, err := rand.Read(reqID[:]); err != nil {
		return EnvelopeResult{}, errors.New("生成请求标识失败")
	}
	sig := md5.Sum([]byte(string(raw) + ts + encryptSignSalt + encryptSignKey + nonce))
	for k, v := range map[string]string{
		"Content-Type":          "application/json",
		"Cookie":                creds.CookieHeader(),
		"User-Agent":            "Mozilla/5.0",
		"Origin":                "https://pc.yyb.qq.com",
		"Referer":               "https://pc.yyb.qq.com/",
		"Ual-Access-Guid":       creds.Guid,
		"Ual-Access-Businessid": encryptBusinessID,
		"Ual-Access-Timestamp":  ts,
		"Ual-Access-Nonce":      nonce,
		"Ual-Access-Requestid":  hex.EncodeToString(reqID[:]),
		"Ual-Access-Signature":  hex.EncodeToString(sig[:]),
	} {
		req.Header.Set(k, v)
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return EnvelopeResult{}, fmt.Errorf("请求启动信封失败: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return EnvelopeResult{}, &ProtocolError{Stage: "encrypt_launch", HTTPStatus: resp.StatusCode}
	}
	rawResp, err := io.ReadAll(io.LimitReader(resp.Body, (16<<20)+1))
	if err != nil || len(rawResp) > 16<<20 {
		return EnvelopeResult{}, errors.New("启动信封响应读取失败或超限")
	}
	var parsed map[string]any
	if err := json.Unmarshal(rawResp, &parsed); err != nil || parsed == nil {
		return EnvelopeResult{}, errors.New("启动信封响应 JSON 无效")
	}
	if code, ok := parsed["code"]; ok {
		if n := int64FromMap(parsed, "code"); n != 0 {
			return EnvelopeResult{}, &ProtocolError{Stage: "encrypt_launch", Code: int(n)}
		}
		_ = code
	}
	encParam, _ := parsed["encrypt_param"].(map[string]any)
	cfg, f27, err := BuildLaunchConfig(appID, encParam)
	if err != nil {
		return EnvelopeResult{}, err
	}
	sum := sha256.Sum256(cfg)
	return EnvelopeResult{
		AppID:     appID,
		EntryPath: entryPath,
		Config:    cfg,
		ConfigB64: base64.StdEncoding.EncodeToString(cfg),
		F27Bytes:  len(f27),
		CfgBytes:  len(cfg),
		CfgSHA256: hex.EncodeToString(sum[:]),
	}, nil
}
