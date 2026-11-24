package controlplane

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
)

const testTarget = "https://control.example:10250"

func TestClassifyServices(t *testing.T) {
	for _, tc := range []struct {
		name, path, service, body string
		headers                   map[string]string
		sensitive                 bool
	}{
		{"kube version", "/version", "kubernetes", `{"gitVersion":"v1.33.1","major":"1","minor":"33"}`, nil, false},
		{"kube versions", "/api", "kubernetes", `{"kind":"APIVersions","versions":["v1"]}`, nil, false},
		{"kube groups", "/apis", "kubernetes", `{"kind":"APIGroupList","groups":[]}`, nil, false},
		{"kube resources", "/api/v1", "kubernetes", `{"kind":"APIResourceList","groupVersion":"v1","resources":[]}`, nil, false},
		{"kube workloads", "/api/v1/pods", "kubernetes", `{"kind":"PodList","apiVersion":"v1","metadata":{},"items":[{"metadata":{"name":"fixture"}}]}`, nil, true},
		{"empty kube workloads", "/api/v1/pods", "kubernetes", `{"kind":"PodList","apiVersion":"v1","metadata":{},"items":[]}`, nil, false},
		{"kubelet pods", "/pods", "kubelet", `{"kind":"PodList","items":[{"metadata":{"name":"fixture"}}]}`, nil, true},
		{"kubelet running pods", "/runningpods", "kubelet", `{"kind":"PodList","items":[]}`, nil, false},
		{"docker version", "/version", "docker", `{"ApiVersion":"1.45","Version":"26.1.0"}`, nil, false},
		{"docker containers", "/containers/json", "docker", `[{"Id":"0123456789ab","Names":["/fixture"],"Image":"fixture"}]`, nil, true},
		{"docker info", "/info", "docker", `{"ServerVersion":"26.1.0","DockerRootDir":"/local","Containers":0}`, nil, true},
		{"docker versioned containers", "/v1.45/containers/json", "docker", `[{"Id":"0123456789ab","Names":["/fixture"],"Image":"fixture"}]`, nil, true},
		{"empty docker versioned containers", "/v1.45/containers/json", "docker", `[ ]`, map[string]string{"API-Version": "1.45"}, false},
		{"docker versioned info", "/v1.45/info", "docker", `{"ServerVersion":"26.1.0","DockerRootDir":"/local","Containers":0}`, nil, true},
		{"actuator discovery", "/actuator", "actuator", `{"_links":{"self":{"href":"https://control.example/"}}}`, map[string]string{"Content-Type": "application/vnd.spring-boot.actuator.v3+json"}, false},
		{"actuator env", "/env", "actuator", `{"activeProfiles":[],"propertySources":[{"properties":{"DB_PASSWORD":{"value":"fixture-short-secret"}}}]}`, nil, true},
		{"actuator configprops", "/actuator/configprops", "actuator", `{"contexts":{"app":{"beans":{}}}}`, nil, true},
		{"actuator mappings", "/actuator/mappings", "actuator", `{"contexts":{"app":{"mappings":{}}}}`, nil, true},
		{"actuator loggers", "/loggers", "actuator", `{"levels":["INFO"],"loggers":{}}`, nil, true},
		{"actuator heapdump", "/heapdump", "actuator", "JAVA PROFILE 1.0.2\x00fixture heap data", map[string]string{"Content-Type": "application/octet-stream"}, true},
		{"prometheus targets", "/api/v1/targets", "prometheus", `{"status":"success","data":{"activeTargets":[{"health":"up"}]}}`, nil, true},
		{"empty prometheus targets", "/api/v1/targets", "prometheus", `{"status":"success","data":{"activeTargets":[]}}`, nil, false},
		{"prometheus config", "/api/v1/status/config", "prometheus", `{"status":"success","data":{"yaml":"global: {}"}}`, nil, true},
		{"grafana health", "/api/health", "grafana", `{"database":"ok","version":"11.1.0","commit":"fixture"}`, nil, false},
		{"grafana data sources", "/api/datasources", "grafana", `[{"name":"fixture","type":"postgres","access":"proxy"}]`, nil, true},
		{"grafana users", "/api/users", "grafana", `[{"login":"fixture","isAdmin":false}]`, nil, true},
		{"kibana", "/api/status", "kibana", `{"version":{"number":"8.5.0"},"status":{"overall":{"level":"available"}}}`, nil, false},
		{"consul", "/v1/agent/self", "consul", `{"Config":{"Datacenter":"dev"},"Member":{"Name":"fixture"}}`, nil, true},
		{"etcd version", "/version", "etcd", `{"etcdserver":"3.5.0","etcdcluster":"3.5.0"}`, nil, false},
		{"etcd keys", "/v2/keys", "etcd", `{"action":"get","node":{"key":"/fixture","value":"fixture-value"}}`, nil, true},
		{"jenkins", "/api/json", "jenkins", `{"_class":"hudson.model.Hudson","jobs":[]}`, nil, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			report, err := Classify(testTarget, []ProbeResult{{
				Method: "GET", URL: testTarget + tc.path, Status: 200, Headers: tc.headers, Body: tc.body,
				RequestHeaders: map[string]string{"Accept": "*/*"},
			}})
			if err != nil || len(report.Evidence) != 1 {
				t.Fatalf("classify: %+v, %v", report, err)
			}
			e := report.Evidence[0]
			if e.Service != tc.service || e.Outcome != UnauthExposed || e.Sensitive != tc.sensitive {
				t.Fatalf("unexpected evidence: %+v", e)
			}
			if tc.sensitive && !strings.Contains(e.Snippet, "body omitted") {
				t.Fatalf("sensitive data retained: %q", e.Snippet)
			}
		})
	}
}

func TestClassifyConservativeOutcomes(t *testing.T) {
	anon := map[string]string{}
	for _, tc := range []struct {
		name, url, body   string
		status            int
		request, response map[string]string
		want              Outcome
	}{
		{"401", testTarget + "/api", "", 401, anon, nil, AuthRequired},
		{"403", testTarget + "/apis", `{"kind":"Status","apiVersion":"v1","status":"Failure","reason":"Forbidden","code":403}`, 403, anon, nil, AuthRequired},
		{"versioned 403", testTarget + "/v1.45/version", `{"kind":"Status","apiVersion":"v1","status":"Failure","reason":"Forbidden","code":403}`, 403, anon, nil, AuthRequired},
		{"login form", testTarget + "/version", `<html><form><input type="password"></form></html>`, 200, anon, nil, LoginPage},
		{"SSO redirect", testTarget + "/version", "", 302, anon, map[string]string{"Location": "/oauth/authorize"}, LoginPage},
		{"generic redirect", testTarget + "/version", "", 302, anon, map[string]string{"Location": "/new"}, Inconclusive},
		{"proxy HTML", testTarget + "/version", "<html><title>Upstream</title></html>", 200, anon, nil, NotDetected},
		{"proxy JSON", testTarget + "/version", `{"version":"200"}`, 200, anon, nil, NotDetected},
		{"truncated Docker preview", testTarget + "/containers/json", `[{"Id":"0123456789ab"`, 200, anon, nil, Inconclusive},
		{"404", testTarget + "/version", "", 404, anon, nil, NotDetected},
		{"no request headers", testTarget + "/api", `{"kind":"APIVersions","versions":["v1"]}`, 200, nil, nil, Inconclusive},
		{"authenticated", testTarget + "/api", `{"kind":"APIVersions","versions":["v1"]}`, 200, map[string]string{"Cookie": "redacted"}, nil, Inconclusive},
		{"credentials in query", testTarget + "/api?token=fixture1234", `{"kind":"APIVersions","versions":["v1"]}`, 200, anon, nil, Inconclusive},
		{"other host", "https://other.example/api", `{"kind":"APIVersions","versions":["v1"]}`, 200, anon, nil, Inconclusive},
	} {
		t.Run(tc.name, func(t *testing.T) {
			report, err := Classify(testTarget, []ProbeResult{{
				Method: "GET", URL: tc.url, Status: tc.status, RequestHeaders: tc.request, Headers: tc.response, Body: tc.body,
			}})
			if err != nil || !slices.Equal(report.Outcomes, []Outcome{tc.want}) {
				t.Fatalf("outcomes: %v, %v; want %s", report.Outcomes, err, tc.want)
			}
			if tc.name == "versioned 403" && report.Evidence[0].Service != "" {
				t.Fatal("versioned denial borrowed an unrelated service signature")
			}
		})
	}
}

func TestEvidenceRedactionAndBound(t *testing.T) {
	secrets := []string{"AKIA1234567890ABCDEF", "YWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4MTIz", "fixture-bearer-1234", "query-value-XYZ9", "fixture-quoted-value"}
	report, err := Classify(testTarget, []ProbeResult{
		{Method: "GET", URL: testTarget + "/version?secret=" + secrets[3], Status: 200, Body: strings.Join(secrets[:2], " ") +
			" Bearer " + secrets[2] + ` {"KEY":"` + secrets[4] + `"}` + strings.Repeat(".", maxSnippet)},
		{Method: "GET", URL: testTarget + "/version", Status: 200, Body: "-----BEGIN PRIVATE KEY-----\nfixture-PEM\n-----END PRIVATE KEY-----"},
		{Method: "GET", URL: testTarget + "/version", Status: 200, Body: "client-key-data: fixture-kubeconfig"},
	})
	if err != nil || len(report.Evidence) != 3 || len(report.Evidence[0].Snippet) != maxSnippet {
		t.Fatalf("missing or unbounded evidence: %v", err)
	}
	raw, _ := json.Marshal(report)
	for _, secret := range secrets {
		if strings.Contains(string(raw), secret) || !strings.Contains(string(raw), secret[len(secret)-4:]) {
			t.Fatal("expected only the suffix of a masked credential to survive")
		}
	}
	for _, secret := range []string{"fixture-PEM", "fixture-kubeconfig"} {
		if strings.Contains(string(raw), secret) {
			t.Fatal("key material was retained")
		}
	}
}

func TestLargeCompleteResponseIsClassified(t *testing.T) {
	body := `{"gitVersion":"v1.33.1","major":"1","minor":"33","extra":"` + strings.Repeat(".", maxSnippet) + `"}`
	report, err := Classify(testTarget, []ProbeResult{{Method: "GET", URL: testTarget + "/version", Status: 200, RequestHeaders: map[string]string{}, Body: body}})
	if err != nil || !slices.Equal(report.Outcomes, []Outcome{UnauthExposed}) || len(report.Evidence[0].Snippet) != maxSnippet {
		t.Fatalf("complete capture did not classify with bounded evidence: %v, %v", report.Outcomes, err)
	}
}

func TestBasicCredentialsAreNotRetained(t *testing.T) {
	const credential = "dGVzdDpmaXh0dXJl"
	const body = "echo Authorization: Basic " + credential
	for _, headers := range []map[string]string{nil, {"Authorization": "Basic " + credential}} {
		r, err := Classify(testTarget, []ProbeResult{{Method: "GET", URL: testTarget + "/version", Status: 200, Body: body, RequestHeaders: headers}})
		if err != nil || strings.Contains(r.Evidence[0].Snippet, credential) || r.Evidence[0].Outcome != Inconclusive {
			t.Fatal("sensitive echoed header retained or misclassified")
		}
	}
}
