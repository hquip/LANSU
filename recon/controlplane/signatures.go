package controlplane

import (
	"encoding/json"
	"strings"
)

type object map[string]json.RawMessage

func (o object) text(key string) string {
	var s string
	_ = json.Unmarshal(o[key], &s)
	return s
}

func (o object) child(key string) object {
	var child object
	_ = json.Unmarshal(o[key], &child)
	return child
}

func (o object) is(key string, first byte) bool {
	raw := o[key]
	return len(raw) != 0 && raw[0] == first
}

func (o object) hasItems(key string) bool {
	var items []json.RawMessage
	return json.Unmarshal(o[key], &items) == nil && len(items) != 0
}

func kubeStatus(o object, status int) bool {
	var code int
	_ = json.Unmarshal(o["code"], &code)
	return o.text("kind") == "Status" && o.text("apiVersion") == "v1" &&
		o.text("status") == "Failure" && code == status &&
		(o.text("reason") == "Unauthorized" || o.text("reason") == "Forbidden")
}

func kubeAPIPath(p string) bool {
	return p == "/version" || p == "/api" || strings.HasPrefix(p, "/api/") ||
		p == "/apis" || strings.HasPrefix(p, "/apis/")
}

func actuatorEndpoint(p string) string {
	switch p {
	case "/actuator":
		return "discovery"
	case "/env", "/configprops", "/mappings", "/loggers", "/heapdump":
		return p[1:]
	}
	switch p {
	case "/actuator/env", "/actuator/configprops", "/actuator/mappings", "/actuator/loggers", "/actuator/heapdump":
		return strings.TrimPrefix(p, "/actuator/")
	}
	return ""
}

func sensitiveResponse(p string) bool {
	switch actuatorEndpoint(p) {
	case "env", "configprops", "mappings", "loggers", "heapdump":
		return true
	}
	if strings.HasPrefix(p, "/v2/keys/") || strings.HasPrefix(p, "/api/") || strings.HasPrefix(p, "/apis/") {
		return true
	}
	switch p {
	case "/pods", "/runningpods", "/containers/json", "/info", "/api/v1/targets",
		"/api/v1/status/config", "/api/datasources", "/api/users", "/v1/agent/self", "/v2/keys", "/api/json":
		return true
	}
	return false
}

func detect(port, p string, r ProbeResult) (string, bool) {
	var o object
	_ = json.Unmarshal([]byte(r.Body), &o)
	kind := o.text("kind")
	apiVersion := o.text("apiVersion")

	switch p {
	case "/version":
		switch {
		case o.text("gitVersion") != "" && o.text("major") != "" && o.text("minor") != "":
			return "kubernetes", false
		case o.text("ApiVersion") != "" && o.text("Version") != "":
			return "docker", false
		case o.text("etcdserver") != "" && o.text("etcdcluster") != "":
			return "etcd", false
		}
	case "/api":
		if kind == "APIVersions" && o.is("versions", '[') {
			return "kubernetes", false
		}
	case "/apis":
		if kind == "APIGroupList" && o.is("groups", '[') {
			return "kubernetes", false
		}
	case "/pods", "/runningpods":
		if kind == "PodList" && o.is("items", '[') && (port == "10250" || apiVersion == "v1") {
			return "kubelet", o.hasItems("items")
		}
	case "/containers/json":
		if typedArray(r.Body, false, func(item object) bool {
			return len(item.text("Id")) >= 12 && item.text("Image") != "" && item.is("Names", '[')
		}) {
			return "docker", true
		}
		if header(r.Headers, "API-Version") != "" && typedArray(r.Body, true, func(object) bool { return false }) {
			return "docker", false
		}
	case "/info":
		if o.text("ServerVersion") != "" && o.text("DockerRootDir") != "" && nonnegativeInteger(o["Containers"]) {
			return "docker", true
		}
	case "/api/v1/targets":
		targets := o.child("data")
		if o.text("status") == "success" && targets.is("activeTargets", '[') {
			return "prometheus", targets.hasItems("activeTargets") || targets.hasItems("droppedTargets")
		}
	case "/api/v1/status/config":
		if o.text("status") == "success" && o.child("data").text("yaml") != "" {
			return "prometheus", true
		}
	case "/api/health":
		if o.text("database") != "" && o.text("version") != "" && o.text("commit") != "" {
			return "grafana", false
		}
	case "/api/datasources":
		if typedArray(r.Body, false, func(item object) bool {
			return item.text("type") != "" && item.text("name") != "" && item.text("access") != ""
		}) {
			return "grafana", true
		}
	case "/api/users":
		if typedArray(r.Body, false, func(item object) bool {
			return item.text("login") != "" && (item.is("isAdmin", 't') || item.is("isAdmin", 'f'))
		}) {
			return "grafana", true
		}
	case "/api/status":
		if o.child("version").text("number") != "" &&
			(o.child("status").child("overall").text("level") != "" || o.child("status").child("overall").text("state") != "") {
			return "kibana", false
		}
	case "/v1/agent/self":
		if o.child("Config").text("Datacenter") != "" && o.child("Member").text("Name") != "" {
			return "consul", true
		}
	case "/api/json":
		if (strings.HasPrefix(o.text("_class"), "hudson.") || strings.HasPrefix(o.text("_class"), "jenkins.") ||
			header(r.Headers, "X-Jenkins") != "") && o.is("jobs", '[') {
			return "jenkins", true
		}
	}
	if p == "/v2/keys" || strings.HasPrefix(p, "/v2/keys/") {
		if o.text("action") == "get" && strings.HasPrefix(o.child("node").text("key"), "/") {
			return "etcd", true
		}
	}
	if strings.HasPrefix(p, "/api/") || strings.HasPrefix(p, "/apis/") {
		switch {
		case kind == "APIResourceList" && o.text("groupVersion") != "" && o.is("resources", '['):
			return "kubernetes", false
		case apiVersion != "" && o.is("metadata", '{') && strings.HasSuffix(kind, "List") && o.is("items", '['):
			return "kubernetes", o.hasItems("items")
		}
	}
	switch actuatorEndpoint(p) {
	case "discovery":
		if o.child("_links").child("self").text("href") != "" &&
			strings.Contains(strings.ToLower(header(r.Headers, "Content-Type")), "application/vnd.spring-boot.actuator") {
			return "actuator", false
		}
	case "env":
		if o.is("activeProfiles", '[') && o.is("propertySources", '[') {
			return "actuator", true
		}
	case "configprops":
		if contextsContain(o, "beans") {
			return "actuator", true
		}
	case "mappings":
		if contextsContain(o, "mappings") {
			return "actuator", true
		}
	case "loggers":
		if o.is("levels", '[') && o.is("loggers", '{') {
			return "actuator", true
		}
	}
	return "", false
}

func contextsContain(o object, key string) bool {
	contexts := o.child("contexts")
	for name := range contexts {
		if contexts.child(name).is(key, '{') {
			return true
		}
	}
	return false
}

func nonnegativeInteger(raw json.RawMessage) bool {
	var n int
	return len(raw) > 0 && raw[0] >= '0' && raw[0] <= '9' && json.Unmarshal(raw, &n) == nil && n >= 0
}

func typedArray(body string, allowEmpty bool, check func(object) bool) bool {
	var items []object
	if json.Unmarshal([]byte(body), &items) != nil || items == nil {
		return false
	}
	if len(items) == 0 {
		return allowEmpty
	}
	for _, item := range items {
		if !check(item) {
			return false
		}
	}
	return true
}
