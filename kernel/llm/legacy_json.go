package llm

import "encoding/json"

// Historical snapshots used input_schema and block messages. These readers
// convert data into the canonical model; they do not load a legacy executor.
func (t *ToolSpec) UnmarshalJSON(raw []byte) error {
	type plain ToolSpec
	var value struct {
		plain
		Legacy map[string]any `json:"input_schema"`
	}
	if err := json.Unmarshal(raw, &value); err != nil {
		return err
	}
	*t = ToolSpec(value.plain)
	if t.Parameters == nil {
		t.Parameters = value.Legacy
	}
	return nil
}
func (u *TokenUsage) UnmarshalJSON(raw []byte) error {
	type plain TokenUsage
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil {
		return err
	}
	if fields["input"] != nil || fields["output"] != nil || fields["cache_read"] != nil || fields["cache_write"] != nil {
		var native plain
		if err := json.Unmarshal(raw, &native); err != nil {
			return err
		}
		*u = TokenUsage(native)
		return nil
	}
	var old struct {
		Input  int `json:"input_tokens"`
		Output int `json:"output_tokens"`
		Read   int `json:"cache_read_tokens"`
		Write  int `json:"cache_write_tokens"`
	}
	if err := json.Unmarshal(raw, &old); err != nil {
		return err
	}
	*u = TokenUsage{Input: old.Input, Output: old.Output, CacheRead: old.Read, CacheWrite: old.Write}
	u.Total = u.TotalInput() + u.Output
	return nil
}
