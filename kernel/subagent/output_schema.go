package subagent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"

	"xbai/hook"
	"xbai/tool"
)

const defaultOutputSchemaRepairs = 2

// ExtractJSONPayload extracts one valid JSON value from text, accepting either
// raw JSON or a Markdown fenced code block (```json ... ``` or ``` ... ```).
func ExtractJSONPayload(text string) (json.RawMessage, error) {
	trimmed := strings.TrimSpace(text)
	if trimmed == "" {
		return nil, errors.New("output is empty; expected JSON matching output_schema")
	}
	if raw, ok := parseSingleJSON(trimmed); ok {
		return raw, nil
	}
	for _, block := range extractCodeBlocks(trimmed) {
		if raw, ok := parseSingleJSON(block); ok {
			return raw, nil
		}
	}
	return nil, errors.New("output does not contain a valid single JSON value")
}

// ValidateStructuredOutput extracts and validates JSON output against schema.
func ValidateStructuredOutput(schema map[string]any, text string) (json.RawMessage, error) {
	if len(schema) == 0 {
		return nil, nil
	}
	raw, err := ExtractJSONPayload(text)
	if err != nil {
		return nil, err
	}
	if err := tool.ValidateInput(schema, raw); err != nil {
		return nil, err
	}
	return raw, nil
}

// OutputSchemaPrompt returns the child prompt addendum describing the required JSON Schema.
func OutputSchemaPrompt(schema map[string]any) string {
	if len(schema) == 0 {
		return ""
	}
	raw, err := json.Marshal(schema)
	if err != nil {
		return ""
	}
	return "\n\n[required structured output contract]\nYour final answer MUST be valid JSON strictly conforming to this JSON Schema (return ONLY the JSON value with no surrounding prose):\n" + string(raw)
}

// WrapHooksWithOutputSchema composes a Stop hook that validates the child's final
// answer against schema, triggering bounded self-repair turns when invalid.
func WrapHooksWithOutputSchema(base *hook.Hooks, schema map[string]any, maxRepairs int) *hook.Hooks {
	if len(schema) == 0 {
		return base
	}
	if maxRepairs <= 0 {
		maxRepairs = defaultOutputSchemaRepairs
	}
	var mu sync.Mutex
	repairs := 0
	var wrapped hook.Hooks
	if base != nil {
		wrapped = *base
	}
	prevStop := wrapped.Stop
	wrapped.Stop = func(ctx context.Context, req hook.StopRequest) hook.StopDecision {
		if _, err := ValidateStructuredOutput(schema, req.Final); err != nil {
			mu.Lock()
			attempt := repairs
			repairs++
			mu.Unlock()
			if attempt >= maxRepairs {
				return hook.StopDecision{
					Err: fmt.Errorf("subagent output failed output_schema validation after %d repair(s): %w", attempt, err),
				}
			}
			return hook.StopDecision{
				Continue: true,
				Context: fmt.Sprintf(
					"Your final answer failed output_schema validation: %v. Output ONLY a single valid JSON value matching the required schema (repair %d/%d).",
					err, attempt+1, maxRepairs,
				),
			}
		}
		if prevStop != nil {
			return prevStop(ctx, req)
		}
		return hook.StopDecision{}
	}
	return &wrapped
}

func parseSingleJSON(s string) (json.RawMessage, bool) {
	b := bytes.TrimSpace([]byte(s))
	if len(b) == 0 {
		return nil, false
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, false
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return nil, false
	}
	return json.RawMessage(b), true
}

func extractCodeBlocks(text string) []string {
	var blocks []string
	rest := text
	for {
		start := strings.Index(rest, "```")
		if start < 0 {
			break
		}
		after := rest[start+3:]
		nl := strings.IndexByte(after, '\n')
		if nl < 0 {
			break
		}
		body := after[nl+1:]
		end := strings.Index(body, "```")
		if end < 0 {
			break
		}
		blocks = append(blocks, strings.TrimSpace(body[:end]))
		rest = body[end+3:]
	}
	return blocks
}
