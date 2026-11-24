// Package cloudcred reviews supplied cloud credential and policy artifacts offline.
package cloudcred

import (
	"bytes"
	"encoding/json"
	"errors"
	"regexp"
	"slices"
	"strings"
)

const MaxTextBytes = 4 << 20
const maxCredentials = 128

type Field struct {
	Type  string `json:"type"`
	Line  int    `json:"line"`
	Value string `json:"redacted_value"`
}

type Credential struct {
	Provider string  `json:"provider"`
	Type     string  `json:"type"`
	Paired   bool    `json:"paired"`
	Complete bool    `json:"complete"`
	Fields   []Field `json:"fields"`
}

var (
	keyID       = regexp.MustCompile(`\b(?:AKIA[A-Z0-9]{16}|ASIA[A-Z0-9]{16}|LTAI[A-Za-z0-9]{12,28}|AKID[A-Za-z0-9]{12,36})\b`)
	assignment  = regexp.MustCompile(`(?i)(?:^|[^a-z0-9_])([a-z_][a-z0-9_.-]*)["']?[ \t]*[:=][ \t]*["']?([A-Za-z0-9+/_=.%~-]{8,})`)
	recordBreak = regexp.MustCompile(`(?m)^[ \t]*\[(?:[a-zA-Z0-9_][a-zA-Z0-9_./@+ -]*|profile[ \t]+(?:"(?:\\.|[^"\\\r\n])+"|'(?:\\.|[^'\\\r\n])+'))\][ \t]*(?:[;#][^\r\n]*)?\r?$|\r?\n[ \t]*\r?\n|\}[ \t\r\n]*,?[ \t\r\n]*\{`)
	azureKey    = regexp.MustCompile(`(?i)(?:^|;)AccountKey=([A-Za-z0-9+/=]{24,})`)
	azureSAS    = regexp.MustCompile(`(?i)(?:^|[;?&])sig=([A-Za-z0-9%+/=._~-]{12,})`)
	azureConn   = regexp.MustCompile(`(?i)DefaultEndpointsProtocol=https?;[^\r\n"'<>]+|(?:AccountName|BlobEndpoint)=[^\r\n"'<>;]{1,512};[^\r\n"'<>]+`)
	awsSecret   = regexp.MustCompile(`^[A-Za-z0-9+/]{40}$`)
	aliyunSTS   = regexp.MustCompile(`^STS\.[A-Za-z0-9_-]{12,}$`)
)

var normalizeField = strings.NewReplacer("_", "", "-", "", ".", "")

type match struct {
	provider, kind, value string
	pos                   int
}

func Detect(text []byte) ([]Credential, error) {
	if len(text) > MaxTextBytes {
		return nil, errors.New("credential material exceeds 4 MiB")
	}
	s := string(text)
	lineAt := func(offset int) int { return 1 + bytes.Count(text[:offset], []byte{'\n'}) }
	masked := func(m match, offset int) Field { return Field{m.kind, lineAt(offset + m.pos), LastFour(m.value)} }
	var out []Credential
	add := func(c Credential) {
		if len(out) < maxCredentials {
			out = append(out, c)
		}
	}
	start := 0
	ends := recordBreak.FindAllStringIndex(s, -1)
	ends = append(ends, []int{len(s), len(s)})
	for _, sep := range ends {
		block, offset := s[start:sep[0]], start
		start = sep[1]
		if len(out) >= maxCredentials {
			break
		}
		var ids, secrets, tokens []match
		temporaryTencentIDs := map[string]bool{}
		temporaryTencentSecret := false
		for _, idx := range keyID.FindAllStringIndex(block, maxCredentials) {
			value := block[idx[0]:idx[1]]
			provider := "aws"
			switch value[:4] {
			case "LTAI":
				provider = "aliyun"
			case "AKID":
				provider = "tencent"
			}
			if !slices.ContainsFunc(ids, func(m match) bool { return m.value == value }) {
				ids = append(ids, match{provider, "access_key_id", value, idx[0]})
			}
		}
		for _, idx := range assignment.FindAllStringSubmatchIndex(block, maxCredentials*4) {
			key := strings.ToLower(normalizeField.Replace(block[idx[2]:idx[3]]))
			value := block[idx[4]:idx[5]]
			if len(value) < 16 || placeholder(value) {
				continue
			}
			if (key == "accesskeyid" || key == "alibabacloudaccesskeyid" || key == "aliyunaccesskeyid") && aliyunSTS.MatchString(value) &&
				!slices.ContainsFunc(ids, func(m match) bool { return m.value == value }) {
				ids = append(ids, match{"aliyun", "access_key_id", value, idx[4]})
			}
			m := match{kind: "secret", value: value, pos: idx[4]}
			switch key {
			case "tmpsecretid":
				temporaryTencentIDs[value] = true
			case "awssecretaccesskey", "secretaccesskey":
				if awsSecret.MatchString(value) {
					m.provider = "aws"
					secrets = append(secrets, m)
				}
			case "accesskeysecret", "aliyunaccesskeysecret", "alibabacloudaccesskeysecret":
				m.provider = "aliyun"
				secrets = append(secrets, m)
			case "tencentcloudsecretkey", "tmpsecretkey":
				m.provider = "tencent"
				secrets = append(secrets, m)
				temporaryTencentSecret = temporaryTencentSecret || key == "tmpsecretkey"
			case "secretkey":
				if len(ids) == 1 && ids[0].provider == "tencent" {
					m.provider = "tencent"
					secrets = append(secrets, m)
				}
			case "awssessiontoken", "awssecuritytoken", "awstoken", "securitytoken", "sessiontoken", "ststoken", "alicloudsecuritytoken", "alibabacloudsecuritytoken", "tencentcloudtoken", "xamzsecuritytoken", "xcossecuritytoken", "xacssecuritytoken", "token":
				m.kind = "session_token"
				switch {
				case strings.HasPrefix(key, "aws") || strings.HasPrefix(key, "xamz"):
					m.provider = "aws"
				case strings.HasPrefix(key, "alibaba") || strings.HasPrefix(key, "alicloud") || strings.HasPrefix(key, "xacs"):
					m.provider = "aliyun"
				case strings.HasPrefix(key, "tencent") || strings.HasPrefix(key, "xcos"):
					m.provider = "tencent"
				}
				if key != "token" || len(ids) == 1 && ids[0].provider == "tencent" {
					tokens = append(tokens, m)
				}
			}
		}
		pairedSecret := false
		for _, id := range ids {
			typ := "long_term"
			if strings.HasPrefix(id.value, "ASIA") || id.provider == "aliyun" && aliyunSTS.MatchString(id.value) ||
				id.provider == "tencent" && (temporaryTencentIDs[id.value] || len(ids) == 1 && temporaryTencentSecret) {
				typ = "sts_temporary"
			}
			fields := []Field{masked(id, offset)}
			pair := false
			if len(ids) == 1 && len(secrets) == 1 && secrets[0].provider == id.provider {
				pair = true
				pairedSecret = true
				fields = append(fields, masked(secrets[0], offset))
			}
			hasToken := len(ids) == 1 && len(tokens) == 1 && (tokens[0].provider == "" || tokens[0].provider == id.provider)
			if hasToken {
				typ = "sts_temporary"
				fields = append(fields, masked(tokens[0], offset))
			}
			add(Credential{id.provider, typ, pair, pair && (typ != "sts_temporary" || hasToken), fields})
		}
		if !pairedSecret {
			for _, secret := range secrets {
				add(Credential{secret.provider, "unknown", false, false, []Field{masked(secret, offset)}})
			}
		}
		if len(ids) != 1 || len(tokens) != 1 || tokens[0].provider != "" && tokens[0].provider != ids[0].provider {
			for _, token := range tokens {
				provider := token.provider
				if provider == "" {
					provider = "unknown"
				}
				add(Credential{provider, "sts_temporary", false, false, []Field{masked(token, offset)}})
			}
		}
		var sa struct {
			Type  string `json:"type"`
			Email string `json:"client_email"`
			Key   string `json:"private_key"`
			ID    string `json:"private_key_id"`
		}
		if json.Unmarshal([]byte(strings.TrimSpace(block)), &sa) == nil && sa.Type == "service_account" &&
			strings.HasSuffix(sa.Email, ".gserviceaccount.com") {
			keyBody, head := strings.CutPrefix(strings.TrimSpace(sa.Key), "-----BEGIN PRIVATE KEY-----")
			keyBody, foot := strings.CutSuffix(keyBody, "-----END PRIVATE KEY-----")
			keyBody = strings.TrimSpace(keyBody)
			if head && foot && len(keyBody) >= 16 && !placeholder(keyBody) {
				fields := []Field{{"private_key", lineAt(offset + max(0, strings.Index(block, `"private_key"`))), LastFour(keyBody)}}
				if sa.ID != "" {
					fields = append(fields, Field{"private_key_id", lineAt(offset + max(0, strings.Index(block, `"private_key_id"`))), LastFour(sa.ID)})
				}
				add(Credential{"gcp", "long_term", true, true, fields})
			}
		}
		for _, idx := range azureConn.FindAllStringIndex(block, maxCredentials) {
			conn := block[idx[0]:idx[1]]
			low := strings.ToLower(conn)
			if !strings.Contains(low, "accountname=") && !strings.Contains(low, ".core.windows.net") {
				continue
			}
			switch {
			case azureKey.MatchString(conn):
				key := azureKey.FindStringSubmatchIndex(conn)
				add(Credential{"azure", "long_term", true, true, []Field{masked(match{"azure", "connection_account_key", conn[key[2]:key[3]], idx[0] + key[2]}, offset)}})
			case strings.Contains(low, "sharedaccesssignature=") && azureSAS.MatchString(conn):
				key := azureSAS.FindStringSubmatchIndex(conn)
				add(Credential{"azure", "sts_temporary", true, true, []Field{masked(match{"azure", "connection_sas", conn[key[2]:key[3]], idx[0] + key[2]}, offset)}})
			}
		}
	}
	return out, nil
}

func LastFour(value string) string {
	runes := []rune(value)
	if len(runes) <= 4 {
		return "****"
	}
	suffix := runes[len(runes)-4:]
	for _, r := range suffix {
		if r < 32 || r > 126 {
			return "****"
		}
	}
	return "****" + string(suffix)
}

func placeholder(value string) bool {
	v := strings.ToLower(value)
	return strings.HasPrefix(v, "your") || strings.HasPrefix(v, "replace") || strings.HasPrefix(v, "changeme") ||
		strings.Count(v, "x") == len(v) || strings.HasSuffix(v, "examplekey")
}
