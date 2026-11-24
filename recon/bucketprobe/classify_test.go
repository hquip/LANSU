package bucketprobe

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
)

func TestBucketLabels(t *testing.T) {
	for _, tt := range []struct{ url, provider, style string }{
		{"https://demo.s3.us-west-2.amazonaws.com/", "s3", "virtual_hosted"},
		{"https://s3.amazonaws.com/demo", "s3", "path_style"},
		{"https://demo.oss-cn-hangzhou.aliyuncs.com", "oss", "virtual_hosted"},
		{"https://oss-cn-hangzhou.aliyuncs.com/demo/", "oss", "path_style"},
		{"https://demo-123.cos.ap-beijing.myqcloud.com", "cos", "virtual_hosted"},
		{"https://cos.ap-beijing.myqcloud.com/demo-123", "cos", "path_style"},
	} {
		t.Run(tt.url, func(t *testing.T) {
			got, err := Classify(tt.url, nil)
			if err != nil || got.Provider != tt.provider || got.Style != tt.style {
				t.Fatalf("labels = %+v, %v", got, err)
			}
		})
	}
}

func TestClassifyCapturedResponses(t *testing.T) {
	const base = "https://demo.s3.amazonaws.com"
	const list = `<ListBucketResult><Name>demo</Name><IsTruncated>false</IsTruncated></ListBucketResult>`
	capture := func(method, path string, status int, body string) ProbeResult {
		return ProbeResult{Method: method, URL: base + path, Status: status, Body: body, RequestHeaders: map[string]string{}}
	}
	read := capture("HEAD", "/canary", 200, "")
	read.Headers = map[string]string{"x-amz-request-id": "fixture", "Content-Length": "0", "ETag": `"tag"`}
	readGet := read
	readGet.Method, readGet.Body = "GET", "captured object"
	readGet.Headers = map[string]string{"x-amz-request-id": "fixture", "Content-Length": "15", "ETag": `"tag"`}
	htmlGet := readGet
	htmlGet.Body = "<html>Sign in</html>"
	proxy := capture("HEAD", "/canary", 200, "")
	proxy.Headers = map[string]string{"Server": "nginx", "Content-Length": "0", "ETag": `"tag"`}
	unknown := capture("GET", "/", 200, list)
	unknown.RequestHeaders = nil
	credential := capture("GET", "/", 200, list)
	credential.RequestHeaders["authorization"] = "synthetic fixture"
	for _, tt := range []struct {
		name string
		r    ProbeResult
		want Classification
	}{
		{"list", capture("GET", "/?list-type=2", 200, list), PublicList},
		{"canary", read, PublicRead},
		{"captured object GET", readGet, PublicRead},
		{"object login page", htmlGet, Inconclusive},
		{"403", capture("GET", "/", 403, ""), Denied},
		{"404", capture("HEAD", "/canary", 404, ""), Denied},
		{"public ACL", capture("GET", "/?acl", 200, `<AccessControlPolicy><AccessControlList><Grant><Grantee><URI>http://acs.amazonaws.com/groups/global/AllUsers</URI></Grantee><Permission>READ</Permission></Grant></AccessControlList></AccessControlPolicy>`), ACLPublic},
		{"policy", capture("GET", "/?policy", 200, `{"Statement":[{"Effect":"Deny","Action":"s3:GetObject","Resource":"arn:aws:s3:::demo/*"}]}`), PolicyReadable},
		{"login", capture("GET", "/", 200, "<html><title>Sign in</title></html>"), Inconclusive},
		{"proxy", proxy, Inconclusive},
		{"unproven anonymity", unknown, Inconclusive},
		{"authenticated request", credential, Inconclusive},
		{"signed URL", capture("GET", "/?X-Amz-Signature=fixture", 200, list), Inconclusive},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got, err := Classify(base, []ProbeResult{tt.r})
			if err != nil || !slices.Equal(got.Classifications, []Classification{tt.want}) {
				t.Fatalf("classifications = %v, %v; want %s", got.Classifications, err, tt.want)
			}
			if tt.r.Method == "GET" && tt.r.URL == readGet.URL && got.Evidence[0].Snippet != "[object response body omitted]" {
				t.Fatal("object body was retained as evidence")
			}
		})
	}
}

func TestLargeListingAndPreviewAreRecognized(t *testing.T) {
	const base = "https://demo.s3.amazonaws.com"
	body := `<ListBucketResult><Name>demo</Name><IsTruncated>true</IsTruncated><Contents><Key>` +
		strings.Repeat("fixture/", maxSnippet) + `</Key></Contents></ListBucketResult>`
	for _, capture := range []string{body, body[:maxSnippet]} {
		report, err := Classify(base, []ProbeResult{{Method: "GET", URL: base, Status: 200, Body: capture, RequestHeaders: map[string]string{}}})
		if err != nil || !slices.Equal(report.Classifications, []Classification{PublicList}) {
			t.Fatalf("listing was not recognized: %v, %v", report.Classifications, err)
		}
		if len(report.Evidence[0].Snippet) > maxSnippet {
			t.Fatal("listing evidence exceeded bound")
		}
	}
}

func TestBoundedRedactedEvidence(t *testing.T) {
	const base = "https://demo.s3.amazonaws.com"
	secrets := []string{"AKIA1234567890ABCDEF", "abcdef0123456789abcdef0123456789", "with spaces in value", "test-token-1234", "query-value-XYZ1"}
	report, err := Classify(base, []ProbeResult{{
		Method: "GET", URL: base + "/?token=" + secrets[4], Status: 200,
		Body: secrets[0] + " " + secrets[1] + ` {"password":"` + secrets[2] + `","token":"` + secrets[3] + `"}` + strings.Repeat(".", maxSnippet),
	}})
	if err != nil || len(report.Evidence[0].Snippet) != maxSnippet {
		t.Fatalf("expected capped evidence, error: %v", err)
	}
	raw, err := json.Marshal(report)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range secrets {
		if strings.Contains(string(raw), secret) || !strings.Contains(string(raw), secret[len(secret)-4:]) {
			t.Fatal("expected only the secret suffix to survive redaction")
		}
	}
}
