package tool

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"mime/multipart"
	"net/textproto"
	"reflect"
	"strings"
	"testing"

	policy "xbai/permission"
	models "xbai/scope"
)

func TestHTTPAnalyzeToolMetadataAndStructuredJSON(t *testing.T) {
	tool := NewHTTPAnalyzeTool()
	if tool.Active() {
		t.Fatal("http_analyze must be passive")
	}
	if effects := tool.Effects(); len(effects) != 1 || effects[0] != policy.EffectRead {
		t.Fatalf("effects = %#v, want read only", effects)
	}
	if got := tool.Spec().Name; got != "http_analyze" {
		t.Fatalf("tool name = %q", got)
	}

	body := `{"account":{"password":"hunter2","profile":{"name":"Ada"}},"empty":[],"items":[{"id":1},{"id":2}],"release":"1.2.3","schemaVersion":"2024-01-01"}`
	raw := fmt.Sprintf("POST https://api.example.test:8443/a%%2Fb//c?dup=one&empty=&flag&dup=two&api_version=v2beta1&access_token=qsecret HTTP/1.1\r\n"+
		"Host: ignored.example\r\n"+
		"X-Trace: first\r\n"+
		"X-Trace: second\r\n"+
		"X-API-Key: header-secret\r\n"+
		"Cookie: sid=cookie-secret; theme=dark\r\n"+
		"Content-Type: Application/JSON; Charset=utf-8\r\n"+
		"Content-Length: %d\r\n\r\n%s", len(body), body)

	result, output := callHTTPAnalyze(t, tool, raw, false)
	_, secondOutput := callHTTPAnalyze(t, tool, raw, false)
	if output != secondOutput {
		t.Fatal("identical input did not produce stable JSON output")
	}
	for _, secret := range []string{"hunter2", "header-secret", "cookie-secret", "qsecret"} {
		if strings.Contains(output, secret) {
			t.Fatalf("default output leaked %q", secret)
		}
	}

	if result.Method != "POST" || result.Scheme != "https" || result.Host != "api.example.test" || result.Port != "8443" {
		t.Fatalf("request target = method:%q scheme:%q host:%q port:%q", result.Method, result.Scheme, result.Host, result.Port)
	}
	if result.Protocol != "HTTP/1.1" || result.Path != "/a/b//c" || result.RawPath != "/a%2Fb//c" {
		t.Fatalf("path metadata = protocol:%q path:%q raw:%q", result.Protocol, result.Path, result.RawPath)
	}
	if want := []string{"a/b", "", "c"}; !reflect.DeepEqual(result.PathSegments, want) {
		t.Fatalf("path segments = %#v, want %#v", result.PathSegments, want)
	}

	assertParameter(t, result.Query, `query["dup"][0]`, "one", "string", false, false)
	assertParameter(t, result.Query, `query["dup"][1]`, "two", "string", false, false)
	assertParameter(t, result.Query, `query["empty"][0]`, "", "string", false, false)
	assertParameter(t, result.Query, `query["flag"][0]`, "", "string", false, false)
	assertParameter(t, result.Query, `query["access_token"][0]`, "[REDACTED]", "string", true, true)

	apiKey := requireHeader(t, result.Headers, "X-Api-Key")
	if !apiKey.Sensitive || !apiKey.Redacted || !reflect.DeepEqual(apiKey.Values, []string{"[REDACTED]"}) {
		t.Fatalf("X-Api-Key header = %#v", apiKey)
	}
	trace := requireHeader(t, result.Headers, "X-Trace")
	if !reflect.DeepEqual(trace.Values, []string{"first", "second"}) {
		t.Fatalf("X-Trace values = %#v", trace.Values)
	}
	if len(result.Cookies) != 2 {
		t.Fatalf("cookies = %#v", result.Cookies)
	}
	for _, cookie := range result.Cookies {
		if !cookie.Sensitive || !cookie.Redacted || cookie.Value != "[REDACTED]" {
			t.Fatalf("cookie was not redacted: %#v", cookie)
		}
	}

	if result.Body.MediaType != "application/json" || result.Body.ContentType == "" || result.Body.SizeBytes != int64(len(body)) {
		t.Fatalf("body metadata = %#v", result.Body)
	}
	assertParameter(t, result.Body.JSON, "$.account.password", "[REDACTED]", "string", true, true)
	assertParameter(t, result.Body.JSON, "$.account.profile.name", "Ada", "string", false, false)
	assertParameter(t, result.Body.JSON, "$.items[0].id", float64(1), "number", false, false)
	assertParameter(t, result.Body.JSON, "$.items[1].id", float64(2), "number", false, false)
	empty := requireParameter(t, result.Body.JSON, "$.empty")
	if empty.ValueType != "array" || empty.Value == nil || reflect.ValueOf(empty.Value).Len() != 0 {
		t.Fatalf("empty JSON array = %#v", empty)
	}

	for _, name := range []string{"account", "password", "profile", "name", "items", "id", "empty", "schemaVersion", "X-Api-Key"} {
		if !containsString(result.ParameterNames, name) {
			t.Fatalf("parameter_names does not contain %q: %#v", name, result.ParameterNames)
		}
	}
	assertSignal(t, result.VersionLikeParameters, `query["api_version"][0]`, "name", "value")
	assertSignal(t, result.VersionLikeParameters, "$.release", "value")
	assertSignal(t, result.VersionLikeParameters, "$.schemaVersion", "name", "value")
	assertSignal(t, result.AuthenticationParameters, `header["X-Api-Key"][0]`, "name")
	assertSignal(t, result.AuthenticationParameters, "$.account.password", "name")
	if len(result.ParseErrors) != 0 {
		t.Fatalf("unexpected parse errors: %#v", result.ParseErrors)
	}
}

func TestHTTPAnalyzeFormRepeatedEmptyAndSensitiveOptIn(t *testing.T) {
	body := "name=alice&empty=&flag&token=form-secret&user_auth=auth-secret&accesstoken=access-secret&tag=a&tag=b"
	raw := fmt.Sprintf("POST /submit/?dup=&dup=two&flag HTTP/1.1\r\n"+
		"Host: [2001:db8::1]:8080\r\n"+
		"Content-Type: application/x-www-form-urlencoded\r\n"+
		"Content-Length: %d\r\n\r\n%s", len(body), body)

	result, output := callHTTPAnalyze(t, NewHTTPAnalyzeTool(), raw, false)
	if result.Scheme != "" || result.Host != "2001:db8::1" || result.Port != "8080" {
		t.Fatalf("origin-form authority = scheme:%q host:%q port:%q", result.Scheme, result.Host, result.Port)
	}
	assertParameter(t, result.Query, `query["dup"][0]`, "", "string", false, false)
	assertParameter(t, result.Query, `query["dup"][1]`, "two", "string", false, false)
	assertParameter(t, result.Query, `query["flag"][0]`, "", "string", false, false)
	assertParameter(t, result.Body.Form, `form["empty"][0]`, "", "string", false, false)
	assertParameter(t, result.Body.Form, `form["flag"][0]`, "", "string", false, false)
	assertParameter(t, result.Body.Form, `form["tag"][0]`, "a", "string", false, false)
	assertParameter(t, result.Body.Form, `form["tag"][1]`, "b", "string", false, false)
	assertParameter(t, result.Body.Form, `form["token"][0]`, "[REDACTED]", "string", true, true)
	assertParameter(t, result.Body.Form, `form["user_auth"][0]`, "[REDACTED]", "string", true, true)
	assertParameter(t, result.Body.Form, `form["accesstoken"][0]`, "[REDACTED]", "string", true, true)
	for _, secret := range []string{"form-secret", "auth-secret", "access-secret"} {
		if strings.Contains(output, secret) {
			t.Fatalf("sensitive form value leaked with default settings: %q", secret)
		}
	}

	visible, visibleOutput := callHTTPAnalyze(t, NewHTTPAnalyzeTool(), raw, true)
	assertParameter(t, visible.Body.Form, `form["token"][0]`, "form-secret", "string", true, false)
	if !strings.Contains(visibleOutput, "form-secret") {
		t.Fatal("include_sensitive_values did not include the requested value")
	}
}

func TestHTTPAnalyzePathParametersAreBoundedAndSensitiveAware(t *testing.T) {
	raw := "GET /api/token/path-secret;jsessionid=matrix-secret/v1 HTTP/1.1\r\nHost: example.test\r\n\r\n"
	result, output := callHTTPAnalyze(t, NewHTTPAnalyzeTool(), raw, false)
	assertParameter(t, result.PathParameters, `path[2]`, "[REDACTED]", "string", true, true)
	assertParameter(t, result.PathParameters, `path[2].matrix["jsessionid"][0]`, "[REDACTED]", "string", true, true)
	assertParameter(t, result.PathParameters, `path[3]`, "v1", "string", false, false)
	if strings.Contains(output, "path-secret") || strings.Contains(output, "matrix-secret") || !strings.Contains(result.Path, "[REDACTED]") {
		t.Fatalf("sensitive path values leaked: path=%q output=%s", result.Path, output)
	}
	visible, visibleOutput := callHTTPAnalyze(t, NewHTTPAnalyzeTool(), raw, true)
	assertParameter(t, visible.PathParameters, `path[2]`, "path-secret", "string", true, false)
	if !strings.Contains(visibleOutput, "matrix-secret") {
		t.Fatal("include_sensitive_values did not expose explicitly requested path values")
	}
}

func TestHTTPAnalyzeMultipartFieldsAndFileMetadata(t *testing.T) {
	var body bytes.Buffer
	writer := multipart.NewWriter(&body)
	if err := writer.SetBoundary("http-analyze-boundary"); err != nil {
		t.Fatal(err)
	}
	if err := writer.WriteField("note", "hello"); err != nil {
		t.Fatal(err)
	}
	if err := writer.WriteField("password", "multipart-secret"); err != nil {
		t.Fatal(err)
	}
	writeMultipartPart(t, writer, `form-data; name="upload"; filename="report.txt"`, "text/plain", "FILE-CONTENT-MUST-NOT-APPEAR")
	writeMultipartPart(t, writer, `form-data; name="empty_upload"; filename=""`, "application/octet-stream", "")
	writeMultipartPart(t, writer, `form-data; name="private_key"; filename="id_rsa"`, "application/octet-stream", "PRIVATE-KEY-CONTENT")
	writeMultipartPart(t, writer, `form-data; name="tagged"; filename="tagged.txt"`, "text/plain; access_token=file-content-secret", "tagged")
	writeMultipartPart(t, writer, `form-data; name="windows"; filename="C:\\fakepath\\a.txt"`, "text/plain", "windows")
	writeMultipartPart(t, writer, `form-data; name="metadata"`, "application/json", `{"access_token":"nested-secret"}`)
	writeMultipartPart(t, writer, `form-data; name="options"`, "application/x-www-form-urlencoded", `role=user&role=admin&empty=`)
	var nested bytes.Buffer
	nestedWriter := multipart.NewWriter(&nested)
	if err := nestedWriter.SetBoundary("nested-mixed-boundary"); err != nil {
		t.Fatal(err)
	}
	writeMultipartPart(t, nestedWriter, `attachment; filename="nested.txt"`, "text/plain", "NESTED-FILE-CONTENT")
	writeMultipartPart(t, nestedWriter, `inline; name="nested_meta"`, "application/json", `{"role":"reviewer","csrf":"nested-csrf-secret"}`)
	if err := nestedWriter.Close(); err != nil {
		t.Fatal(err)
	}
	writeMultipartPart(t, writer, `form-data; name="bundle"`, `multipart/mixed; boundary="nested-mixed-boundary"`, nested.String())
	writeMultipartPart(t, writer, `attachment; name="password"`, "text/plain", "ATTACHMENT-PASSWORD-SECRET")
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	raw := fmt.Sprintf("POST /upload HTTP/1.1\r\nHost: files.example.test\r\nContent-Type: %s\r\nContent-Length: %d\r\n\r\n%s",
		writer.FormDataContentType(), body.Len(), body.String())

	result, output := callHTTPAnalyze(t, NewHTTPAnalyzeTool(), raw, false)
	assertParameter(t, result.Body.MultipartFields, `multipart["note"][0]`, "hello", "string", false, false)
	assertParameter(t, result.Body.MultipartFields, `multipart["password"][1]`, "[REDACTED]", "string", true, true)
	if len(result.Body.MultipartFiles) != 6 {
		t.Fatalf("multipart files = %#v", result.Body.MultipartFiles)
	}
	report := requireMultipartFile(t, result.Body.MultipartFiles, "upload")
	if report.Filename != "report.txt" || report.ContentType != "text/plain" || report.SizeBytes != int64(len("FILE-CONTENT-MUST-NOT-APPEAR")) {
		t.Fatalf("report file metadata = %#v", report)
	}
	empty := requireMultipartFile(t, result.Body.MultipartFiles, "empty_upload")
	if empty.Filename != "" || empty.SizeBytes != 0 {
		t.Fatalf("empty filename part was not retained as file metadata: %#v", empty)
	}
	privateKey := requireMultipartFile(t, result.Body.MultipartFiles, "private_key")
	if !privateKey.Sensitive || !privateKey.FilenameRedacted || privateKey.Filename != "[REDACTED]" {
		t.Fatalf("sensitive filename metadata = %#v", privateKey)
	}
	tagged := requireMultipartFile(t, result.Body.MultipartFiles, "tagged")
	if !tagged.ContentTypeSensitive || !tagged.ContentTypeRedacted || tagged.ContentType != "[REDACTED]" {
		t.Fatalf("sensitive multipart content type = %#v", tagged)
	}
	windowsPath := requireMultipartFile(t, result.Body.MultipartFiles, "windows")
	if windowsPath.Filename != `C:\fakepath\a.txt` {
		t.Fatalf("platform-independent filename = %q", windowsPath.Filename)
	}
	assertParameter(t, result.Body.MultipartFields, `multipart["metadata"][7]`, "[STRUCTURED application/json]", "structured", false, false)
	assertParameter(t, result.Body.MultipartStructured, `multipart["metadata"][7].access_token`, "[REDACTED]", "string", true, true)
	assertParameter(t, result.Body.MultipartStructured, `multipart["options"][8]["role"][0]`, "user", "string", false, false)
	assertParameter(t, result.Body.MultipartStructured, `multipart["options"][8]["role"][1]`, "admin", "string", false, false)
	assertParameter(t, result.Body.MultipartStructured, `multipart["options"][8]["empty"][0]`, "", "string", false, false)
	nestedFile := requireMultipartFile(t, result.Body.MultipartFiles, "bundle")
	if nestedFile.Filename != "nested.txt" || nestedFile.Path != `multipart["bundle"][9].parts[0]` {
		t.Fatalf("nested multipart file metadata = %#v", nestedFile)
	}
	assertParameter(t, result.Body.MultipartStructured, `multipart["bundle"][9].parts[1].role`, "reviewer", "string", false, false)
	assertParameter(t, result.Body.MultipartStructured, `multipart["bundle"][9].parts[1].csrf`, "[REDACTED]", "string", true, true)
	for _, hidden := range []string{"multipart-secret", "FILE-CONTENT-MUST-NOT-APPEAR", "PRIVATE-KEY-CONTENT", "id_rsa", "file-content-secret", "nested-secret", "nested-csrf-secret", "NESTED-FILE-CONTENT", "ATTACHMENT-PASSWORD-SECRET"} {
		if strings.Contains(output, hidden) {
			t.Fatalf("multipart output leaked %q", hidden)
		}
	}
	assertParseError(t, result.ParseErrors, "invalid_multipart_disposition_type")
}

func TestHTTPAnalyzeChunkedBodyAndTrailer(t *testing.T) {
	raw := "POST /chunk HTTP/1.1\r\n" +
		"Host: example.test\r\n" +
		"Transfer-Encoding: chunked\r\n" +
		"Trailer: X-Checksum\r\n" +
		"Content-Type: application/x-www-form-urlencoded\r\n\r\n" +
		"7\r\na=1&b=2\r\n" +
		"0\r\nX-Checksum: verified\r\n\r\n"
	result, _ := callHTTPAnalyze(t, NewHTTPAnalyzeTool(), raw, false)
	if result.Body.SizeBytes != 7 {
		t.Fatalf("decoded chunked body size = %d", result.Body.SizeBytes)
	}
	assertParameter(t, result.Body.Form, `form["a"][0]`, "1", "string", false, false)
	assertParameter(t, result.Body.Form, `form["b"][0]`, "2", "string", false, false)
	checksum := requireHeader(t, result.Trailers, "X-Checksum")
	if !reflect.DeepEqual(checksum.Values, []string{"verified"}) {
		t.Fatalf("trailer values = %#v", checksum.Values)
	}
}

func TestHTTPAnalyzeAbsentTrailersConsumeParameterBudget(t *testing.T) {
	tool := NewHTTPAnalyzeTool()
	tool.MaxParameters = 4
	raw := "POST /chunk HTTP/1.1\r\nHost: example.test\r\nTransfer-Encoding: chunked\r\nTrailer: X-One, X-Two, X-Three, X-Four\r\n\r\n0\r\n\r\n"
	result, _ := callHTTPAnalyze(t, tool, raw, false)
	if !result.Limits.ParameterLimitReached || result.Limits.ParametersObserved != 5 {
		t.Fatalf("absent trailer limit statistics = %#v", result.Limits)
	}
	assertParseError(t, result.ParseErrors, "parameter_limit_exceeded")
}

func TestHTTPAnalyzeLimitsAndExplicitErrors(t *testing.T) {
	t.Run("parameter and value limits", func(t *testing.T) {
		tool := NewHTTPAnalyzeTool()
		tool.MaxParameters = 2
		tool.MaxValueBytes = 4
		raw := "GET /?a=123456&b=2 HTTP/1.1\r\nHost: example.test\r\n\r\n"
		result, _ := callHTTPAnalyze(t, tool, raw, false)
		assertParameter(t, result.Query, `query["a"][0]`, "1234", "string", false, false)
		if !requireParameter(t, result.Query, `query["a"][0]`).ValueTruncated {
			t.Fatal("long value was not marked truncated")
		}
		if !result.Limits.ParameterLimitReached || result.Limits.ParametersEmitted != 2 || result.Limits.ParametersObserved != 3 {
			t.Fatalf("limit statistics = %#v", result.Limits)
		}
		assertParseError(t, result.ParseErrors, "parameter_limit_exceeded")
	})

	t.Run("JSON number and depth limits", func(t *testing.T) {
		body := `{"number":123456789,"nested":{"deeper":{"value":1}}}`
		raw := fmt.Sprintf("POST /json HTTP/1.1\r\nHost: example.test\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s", len(body), body)
		tool := NewHTTPAnalyzeTool()
		tool.MaxValueBytes = 4
		tool.MaxJSONDepth = 1
		result, _ := callHTTPAnalyze(t, tool, raw, false)
		number := requireParameter(t, result.Body.JSON, "$.number")
		if number.Value != "1234" || number.ValueType != "number" || !number.ValueTruncated {
			t.Fatalf("bounded JSON number = %#v", number)
		}
		assertParseError(t, result.ParseErrors, "json_depth_limit_exceeded")
	})

	t.Run("large Cookie headers cannot disappear in the standard library limit", func(t *testing.T) {
		tool := NewHTTPAnalyzeTool()
		tool.MaxParameters = 4
		raw := "GET / HTTP/1.1\r\nHost: example.test\r\nCookie: " + strings.Repeat("item=value; ", 3000) + "last=value\r\n\r\n"
		result, _ := callHTTPAnalyze(t, tool, raw, false)
		if len(result.Cookies) == 0 {
			t.Fatal("large Cookie header was silently dropped")
		}
		if !result.Limits.ParameterLimitReached {
			t.Fatalf("large Cookie header did not hit the parameter limit: %#v", result.Limits)
		}
		assertParseError(t, result.ParseErrors, "parameter_limit_exceeded")
	})

	t.Run("invalid Cookie errors consume the same bounded budget", func(t *testing.T) {
		tool := NewHTTPAnalyzeTool()
		tool.MaxParameters = 4
		raw := "GET / HTTP/1.1\r\nHost: example.test\r\nCookie: " + strings.Repeat("bad name=value; ", 10000) + "good=value\r\n\r\n"
		result, _ := callHTTPAnalyze(t, tool, raw, false)
		if !result.Limits.ParameterLimitReached || result.Limits.ParametersObserved != 5 {
			t.Fatalf("invalid Cookie limit statistics = %#v", result.Limits)
		}
		invalidErrors := 0
		for _, parseError := range result.ParseErrors {
			if parseError.Code == "invalid_cookie" {
				invalidErrors++
			}
		}
		if invalidErrors > tool.MaxParameters {
			t.Fatalf("invalid cookie errors were not bounded: %d", invalidErrors)
		}
	})

	t.Run("over-depth JSON nodes consume the parameter budget", func(t *testing.T) {
		body := `{"one":{"value":1},"two":{"value":2},"three":{"value":3}}`
		raw := fmt.Sprintf("POST /json HTTP/1.1\r\nHost: example.test\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s", len(body), body)
		tool := NewHTTPAnalyzeTool()
		tool.MaxJSONDepth = 1
		tool.MaxParameters = 5
		result, _ := callHTTPAnalyze(t, tool, raw, false)
		assertParseError(t, result.ParseErrors, "json_depth_limit_exceeded")
		assertParseError(t, result.ParseErrors, "parameter_limit_exceeded")
		if result.Limits.ParametersObserved != 6 || !result.Limits.ParameterLimitReached {
			t.Fatalf("over-depth JSON limit statistics = %#v", result.Limits)
		}
	})

	t.Run("request body and argument errors", func(t *testing.T) {
		requestLimited := NewHTTPAnalyzeTool()
		requestLimited.MaxRequestBytes = 8
		if _, err := callHTTPAnalyzeError(requestLimited, "GET / HTTP/1.1\r\nHost: x\r\n\r\n", false); err == nil || !strings.Contains(err.Error(), "request exceeds") {
			t.Fatalf("request limit error = %v", err)
		}

		bodyLimited := NewHTTPAnalyzeTool()
		bodyLimited.MaxBodyBytes = 3
		if _, err := callHTTPAnalyzeError(bodyLimited, "POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 4\r\n\r\ntest", false); err == nil || !strings.Contains(err.Error(), "body exceeds") {
			t.Fatalf("body limit error = %v", err)
		}

		if _, err := NewHTTPAnalyzeTool().Call(context.Background(), `{"raw_request":"GET / HTTP/1.1\\r\\nHost: x\\r\\n\\r\\n","extra":true}`, models.Scope{}); err == nil || !strings.Contains(err.Error(), "unknown field") {
			t.Fatalf("unknown argument error = %v", err)
		}
		if _, err := NewHTTPAnalyzeTool().Call(context.Background(), `{}`, models.Scope{}); err == nil || !strings.Contains(err.Error(), "raw_request is required") {
			t.Fatalf("missing argument error = %v", err)
		}
		if _, err := callHTTPAnalyzeError(NewHTTPAnalyzeTool(), "BROKEN", false); err == nil || !strings.Contains(err.Error(), "invalid raw HTTP request") {
			t.Fatalf("malformed request error = %v", err)
		}
		if _, err := callHTTPAnalyzeError(NewHTTPAnalyzeTool(), "GET / HTTP/1.1\r\nHost: x\r\n\r\n ", false); err == nil || !strings.Contains(err.Error(), "unframed bytes") {
			t.Fatalf("unframed trailing byte error = %v", err)
		}
		malformedTrailer := "POST / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\nTrailer: X-Test\r\n\r\n1\r\na\r\n0\r\ntrailer-secret-without-colon\r\n\r\n"
		if _, err := callHTTPAnalyzeError(NewHTTPAnalyzeTool(), malformedTrailer, false); err == nil || strings.Contains(err.Error(), "trailer-secret") || !strings.Contains(err.Error(), "trailer") {
			t.Fatalf("sanitized malformed trailer error = %v", err)
		}

		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		payload, err := json.Marshal(struct {
			RawRequest string `json:"raw_request"`
		}{RawRequest: "GET / HTTP/1.1\r\nHost: x\r\n\r\n"})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := NewHTTPAnalyzeTool().Call(ctx, string(payload), models.Scope{}); !errors.Is(err, context.Canceled) {
			t.Fatalf("canceled call error = %v", err)
		}
	})
}

func TestHTTPAnalyzeRecoverableParseErrors(t *testing.T) {
	t.Run("duplicate JSON keys remain distinct", func(t *testing.T) {
		body := `{"role":"user","role":"admin","nested":{"id":1,"id":2}}`
		raw := fmt.Sprintf("POST / HTTP/1.1\r\nHost: example.test\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s", len(body), body)
		result, _ := callHTTPAnalyze(t, NewHTTPAnalyzeTool(), raw, false)
		assertParameter(t, result.Body.JSON, "$.role", "user", "string", false, false)
		assertParameter(t, result.Body.JSON, "$.role#2", "admin", "string", false, false)
		assertParameter(t, result.Body.JSON, "$.nested.id", float64(1), "number", false, false)
		assertParameter(t, result.Body.JSON, "$.nested.id#2", float64(2), "number", false, false)
		duplicateErrors := 0
		for _, parseError := range result.ParseErrors {
			if parseError.Code == "duplicate_json_key" {
				duplicateErrors++
			}
		}
		if duplicateErrors != 2 {
			t.Fatalf("duplicate JSON errors = %#v", result.ParseErrors)
		}
	})

	t.Run("sensitive content type parameters are redacted everywhere", func(t *testing.T) {
		body := `{}`
		raw := fmt.Sprintf("POST / HTTP/1.1\r\nHost: example.test\r\nContent-Type: application/json; access_token=content-secret\r\nContent-Length: %d\r\n\r\n%s", len(body), body)
		result, output := callHTTPAnalyze(t, NewHTTPAnalyzeTool(), raw, false)
		if result.Body.ContentType != "[REDACTED]" || !result.Body.ContentTypeSensitive || !result.Body.ContentTypeRedacted {
			t.Fatalf("body content type = %#v", result.Body)
		}
		contentType := requireHeader(t, result.Headers, "Content-Type")
		if !contentType.Sensitive || !contentType.Redacted || !reflect.DeepEqual(contentType.Values, []string{"[REDACTED]"}) {
			t.Fatalf("Content-Type header = %#v", contentType)
		}
		if len(result.Body.ContentTypeParameters) != 1 || result.Body.ContentTypeParameters[0].Name != "access_token" || result.Body.ContentTypeParameters[0].Value != "[REDACTED]" || !result.Body.ContentTypeParameters[0].Redacted {
			t.Fatalf("content type parameters = %#v", result.Body.ContentTypeParameters)
		}
		if strings.Contains(output, "content-secret") {
			t.Fatal("sensitive Content-Type parameter leaked")
		}
	})

	t.Run("invalid query encoding retains valid parameters", func(t *testing.T) {
		result, _ := callHTTPAnalyze(t, NewHTTPAnalyzeTool(), "GET /?good=1&bad=%zz HTTP/1.1\r\nHost: example.test\r\n\r\n", false)
		assertParameter(t, result.Query, `query["good"][0]`, "1", "string", false, false)
		assertParseError(t, result.ParseErrors, "invalid_url_encoding")
	})

	t.Run("invalid Cookie segments do not hide valid cookies", func(t *testing.T) {
		result, _ := callHTTPAnalyze(t, NewHTTPAnalyzeTool(), "GET / HTTP/1.1\r\nHost: example.test\r\nCookie: bad name=value; good=value\r\n\r\n", false)
		if len(result.Cookies) != 1 || result.Cookies[0].Name != "good" {
			t.Fatalf("cookies = %#v", result.Cookies)
		}
		assertParseError(t, result.ParseErrors, "invalid_cookie")
	})

	t.Run("invalid JSON is reported without echoing body", func(t *testing.T) {
		body := `{"password":"never-echo",}`
		raw := fmt.Sprintf("POST / HTTP/1.1\r\nHost: example.test\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s", len(body), body)
		result, output := callHTTPAnalyze(t, NewHTTPAnalyzeTool(), raw, false)
		assertParseError(t, result.ParseErrors, "invalid_json")
		if strings.Contains(output, "never-echo") {
			t.Fatal("JSON parse error echoed a sensitive body value")
		}
	})
}

func callHTTPAnalyze(t *testing.T, tool *HTTPAnalyzeTool, raw string, includeSensitive bool) (httpAnalysisResult, string) {
	t.Helper()
	output, err := callHTTPAnalyzeError(tool, raw, includeSensitive)
	if err != nil {
		t.Fatalf("http_analyze failed: %v", err)
	}
	var result httpAnalysisResult
	if err := json.Unmarshal([]byte(output), &result); err != nil {
		t.Fatalf("decode http_analyze output: %v\n%s", err, output)
	}
	return result, output
}

func callHTTPAnalyzeError(tool *HTTPAnalyzeTool, raw string, includeSensitive bool) (string, error) {
	payload, err := json.Marshal(struct {
		RawRequest             string `json:"raw_request"`
		IncludeSensitiveValues bool   `json:"include_sensitive_values"`
	}{RawRequest: raw, IncludeSensitiveValues: includeSensitive})
	if err != nil {
		return "", err
	}
	return tool.Call(context.Background(), string(payload), models.Scope{})
}

func assertParameter(t *testing.T, parameters []httpParameter, path string, value any, valueType string, sensitive, redacted bool) {
	t.Helper()
	parameter := requireParameter(t, parameters, path)
	if !reflect.DeepEqual(parameter.Value, value) || parameter.ValueType != valueType || parameter.Sensitive != sensitive || parameter.Redacted != redacted {
		t.Fatalf("parameter %s = %#v, want value=%#v type=%q sensitive=%t redacted=%t", path, parameter, value, valueType, sensitive, redacted)
	}
}

func requireParameter(t *testing.T, parameters []httpParameter, path string) httpParameter {
	t.Helper()
	for _, parameter := range parameters {
		if parameter.Path == path {
			return parameter
		}
	}
	t.Fatalf("parameter %s not found in %#v", path, parameters)
	return httpParameter{}
}

func requireHeader(t *testing.T, headers []httpHeader, name string) httpHeader {
	t.Helper()
	for _, header := range headers {
		if header.Name == name {
			return header
		}
	}
	t.Fatalf("header %q not found in %#v", name, headers)
	return httpHeader{}
}

func requireMultipartFile(t *testing.T, files []httpMultipartFile, name string) httpMultipartFile {
	t.Helper()
	for _, file := range files {
		if file.Name == name {
			return file
		}
	}
	t.Fatalf("multipart file %q not found in %#v", name, files)
	return httpMultipartFile{}
}

func assertSignal(t *testing.T, signals []httpParameterSignal, path string, reasons ...string) {
	t.Helper()
	for _, signal := range signals {
		if signal.Path == path && reflect.DeepEqual(signal.Reasons, reasons) {
			return
		}
	}
	t.Fatalf("signal path=%q reasons=%#v not found in %#v", path, reasons, signals)
}

func assertParseError(t *testing.T, parseErrors []httpParseError, code string) {
	t.Helper()
	for _, parseError := range parseErrors {
		if parseError.Code == code {
			return
		}
	}
	t.Fatalf("parse error %q not found in %#v", code, parseErrors)
}

func containsString(values []string, want string) bool {
	for _, value := range values {
		if value == want {
			return true
		}
	}
	return false
}

func writeMultipartPart(t *testing.T, writer *multipart.Writer, contentDisposition, contentType, content string) {
	t.Helper()
	header := make(textproto.MIMEHeader)
	header.Set("Content-Disposition", contentDisposition)
	header.Set("Content-Type", contentType)
	part, err := writer.CreatePart(header)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := part.Write([]byte(content)); err != nil {
		t.Fatal(err)
	}
}
