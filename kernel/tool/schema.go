package tool

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"reflect"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"
)

// ValidateInput evaluates a tool argument document using a bounded work queue.
// Schemas are trusted tool definitions; argument values remain untrusted.
func ValidateInput(schema map[string]any, raw json.RawMessage) error {
	if schema == nil {
		return nil
	}
	if len(bytes.TrimSpace(raw)) == 0 {
		raw = json.RawMessage(`{}`)
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	var value any
	if err := decoder.Decode(&value); err != nil {
		return fmt.Errorf("input must be valid JSON: %w", err)
	}
	var trailing any
	if err := decoder.Decode(&trailing); err != io.EOF {
		return fmt.Errorf("input must contain exactly one JSON value")
	}
	return inspectSchema(NormalizeSchema(schema), value)
}

type schemaTask struct {
	schema map[string]any
	value  any
	path   string
	depth  int
}

func inspectSchema(root map[string]any, value any) error {
	count := 0
	return inspectSchemaAt(root, value, 0, &count)
}
func inspectSchemaAt(root map[string]any, value any, depth int, count *int) error {
	queue := []schemaTask{{schema: root, value: value, path: "input", depth: depth}}
	for len(queue) > 0 {
		*count++
		if *count > 100000 {
			return fmt.Errorf("schema validation node limit exceeded")
		}
		job := queue[0]
		queue = queue[1:]
		if job.depth > 96 {
			return fmt.Errorf("%s: nesting limit exceeded", job.path)
		}
		s, v, path := job.schema, job.value, job.path
		fail := func(reason string) error { return fmt.Errorf("%s: %s", path, reason) }
		if expected, ok := s["const"]; ok && !sameJSON(expected, v) {
			return fail("value differs from const")
		}
		if values, ok := s["enum"].([]any); ok {
			found := false
			for _, candidate := range values {
				found = found || sameJSON(candidate, v)
			}
			if !found {
				return fail("value is not in enum")
			}
		}
		for _, keyword := range []string{"anyOf", "oneOf", "allOf"} {
			if branches, ok := s[keyword].([]any); ok {
				matches := 0
				for _, branch := range branches {
					part, ok := branch.(map[string]any)
					if ok && inspectSchemaAt(part, v, job.depth+1, count) == nil {
						matches++
					}
				}
				valid := matches > 0
				if keyword == "oneOf" {
					valid = matches == 1
				}
				if keyword == "allOf" {
					valid = matches == len(branches)
				}
				if !valid {
					return fail(keyword + " constraint failed")
				}
			}
		}
		if blocked, ok := s["not"].(map[string]any); ok && inspectSchemaAt(blocked, v, job.depth+1, count) == nil {
			return fail("not constraint failed")
		}
		if name, ok := s["type"].(string); ok && !matchesType(name, v) {
			return fail("expected " + name)
		}
		if choices, ok := s["type"].([]any); ok {
			valid := false
			for _, choice := range choices {
				if name, ok := choice.(string); ok {
					valid = valid || matchesType(name, v)
				}
			}
			if !valid {
				return fail("value does not match allowed types")
			}
		}
		switch item := v.(type) {
		case map[string]any:
			for _, key := range stringList(s["required"]) {
				if _, exists := item[key]; !exists {
					return fail("missing required property " + key)
				}
			}
			props, _ := s["properties"].(map[string]any)
			keys := make([]string, 0, len(item))
			for key := range item {
				keys = append(keys, key)
			}
			sort.Strings(keys)
			if n, ok := schemaNumber(s["minProperties"]); ok && float64(len(item)) < n {
				return fail("too few properties")
			}
			if n, ok := schemaNumber(s["maxProperties"]); ok && float64(len(item)) > n {
				return fail("too many properties")
			}
			for _, key := range keys {
				child, defined := props[key]
				if !defined {
					if allow, ok := s["additionalProperties"].(bool); ok && !allow {
						return fail("unexpected property " + key)
					}
					child = s["additionalProperties"]
				}
				if part, ok := child.(map[string]any); ok {
					queue = append(queue, schemaTask{part, item[key], path + "." + key, job.depth + 1})
				}
			}
		case []any:
			if n, ok := schemaNumber(s["minItems"]); ok && float64(len(item)) < n {
				return fail("array is too short")
			}
			if n, ok := schemaNumber(s["maxItems"]); ok && float64(len(item)) > n {
				return fail("array is too long")
			}
			if unique, _ := s["uniqueItems"].(bool); unique {
				seen := map[string]bool{}
				for _, entry := range item {
					key, _ := json.Marshal(entry)
					if seen[string(key)] {
						return fail("array entries must be unique")
					}
					seen[string(key)] = true
				}
			}
			if part, ok := s["items"].(map[string]any); ok {
				for index, entry := range item {
					queue = append(queue, schemaTask{part, entry, path + "[" + strconv.Itoa(index) + "]", job.depth + 1})
				}
			}
		case string:
			length := float64(utf8.RuneCountInString(item))
			if n, ok := schemaNumber(s["minLength"]); ok && length < n {
				return fail("string is too short")
			}
			if n, ok := schemaNumber(s["maxLength"]); ok && length > n {
				return fail("string is too long")
			}
			if pattern, ok := s["pattern"].(string); ok {
				compiled, err := regexp.Compile(pattern)
				if err != nil {
					return fail("invalid schema pattern")
				}
				if !compiled.MatchString(item) {
					return fail("string does not match pattern")
				}
			}
		default:
			if n, ok := schemaNumber(v); ok {
				if edge, ok := schemaNumber(s["minimum"]); ok && n < edge {
					return fail("number is below minimum")
				}
				if edge, ok := schemaNumber(s["maximum"]); ok && n > edge {
					return fail("number is above maximum")
				}
				if edge, ok := schemaNumber(s["exclusiveMinimum"]); ok && n <= edge {
					return fail("number is not above exclusive minimum")
				}
				if edge, ok := schemaNumber(s["exclusiveMaximum"]); ok && n >= edge {
					return fail("number is not below exclusive maximum")
				}
			}
		}
	}
	return nil
}
func stringList(value any) []string {
	if values, ok := value.([]string); ok {
		return values
	}
	var out []string
	if values, ok := value.([]any); ok {
		for _, value := range values {
			if text, ok := value.(string); ok {
				out = append(out, text)
			}
		}
	}
	return out
}
func schemaNumber(value any) (float64, bool) {
	switch n := value.(type) {
	case json.Number:
		v, e := n.Float64()
		return v, e == nil
	case float64:
		return n, true
	case float32:
		return float64(n), true
	case int:
		return float64(n), true
	case int64:
		return float64(n), true
	}
	return 0, false
}
func matchesType(name string, value any) bool {
	switch name {
	case "null":
		return value == nil
	case "string":
		_, ok := value.(string)
		return ok
	case "boolean":
		_, ok := value.(bool)
		return ok
	case "array":
		_, ok := value.([]any)
		return ok
	case "object":
		_, ok := value.(map[string]any)
		return ok
	case "number":
		_, ok := schemaNumber(value)
		return ok
	case "integer":
		n, ok := schemaNumber(value)
		return ok && n == math.Trunc(n)
	default:
		return true
	}
}
func sameJSON(a, b any) bool {
	x, _ := json.Marshal(a)
	y, _ := json.Marshal(b)
	var left, right any
	_ = json.Unmarshal(x, &left)
	_ = json.Unmarshal(y, &right)
	return reflect.DeepEqual(left, right)
}

// CoerceScalarArguments losslessly normalizes unambiguous scalar string/number
// mismatches (e.g. "20" -> 20 for integer, 105 -> "105" for string ID, "true" -> true
// for boolean, a JSON-encoded string for an object/array) guided by schema. If nothing changed, raw is returned byte-for-byte.
func CoerceScalarArguments(schema map[string]any, raw json.RawMessage) (json.RawMessage, bool) {
	if schema == nil || len(bytes.TrimSpace(raw)) == 0 {
		return raw, false
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var root any
	if err := dec.Decode(&root); err != nil {
		return raw, false
	}
	var trailing any
	if dec.Decode(&trailing) != io.EOF {
		return raw, false
	}
	coerced, changed := coerceValueBySchema(NormalizeSchema(schema), root, 0)
	if !changed {
		return raw, false
	}
	out, err := json.Marshal(coerced)
	if err != nil {
		return raw, false
	}
	return json.RawMessage(out), true
}

func coerceValueBySchema(s map[string]any, v any, depth int) (any, bool) {
	if s == nil || v == nil || depth > 48 {
		return v, false
	}
	wantType, _ := s["type"].(string)
	switch val := v.(type) {
	case string:
		trimmed := strings.TrimSpace(val)
		switch wantType {
		case "integer":
			if iv, err := strconv.ParseInt(trimmed, 10, 64); err == nil {
				return json.Number(strconv.FormatInt(iv, 10)), true
			}
		case "number":
			if fv, err := strconv.ParseFloat(trimmed, 64); err == nil && !math.IsNaN(fv) && !math.IsInf(fv, 0) {
				return json.Number(trimmed), true
			}
		case "boolean":
			if strings.EqualFold(trimmed, "true") {
				return true, true
			}
			if strings.EqualFold(trimmed, "false") {
				return false, true
			}
		case "object", "array":
			// Models sometimes JSON-encode a container argument as a string.
			dec := json.NewDecoder(strings.NewReader(trimmed))
			dec.UseNumber()
			var parsed any
			if dec.Decode(&parsed) != nil {
				break
			}
			var trailing any
			if dec.Decode(&trailing) != io.EOF {
				break
			}
			_, isObject := parsed.(map[string]any)
			_, isArray := parsed.([]any)
			if (wantType == "object" && isObject) || (wantType == "array" && isArray) {
				coerced, _ := coerceValueBySchema(s, parsed, depth+1)
				return coerced, true
			}
		}
	case json.Number:
		if wantType == "string" {
			return val.String(), true
		}
	case map[string]any:
		props, _ := s["properties"].(map[string]any)
		changed := false
		for k, childVal := range val {
			if childSchema, ok := props[k].(map[string]any); ok {
				if nv, c := coerceValueBySchema(childSchema, childVal, depth+1); c {
					val[k] = nv
					changed = true
				}
			}
		}
		return val, changed
	case []any:
		itemSchema, ok := s["items"].(map[string]any)
		if !ok {
			return val, false
		}
		changed := false
		for i, elem := range val {
			if nv, c := coerceValueBySchema(itemSchema, elem, depth+1); c {
				val[i] = nv
				changed = true
			}
		}
		return val, changed
	}
	return v, false
}
