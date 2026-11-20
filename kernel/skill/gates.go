package skill

import (
	"encoding/json"
	"strings"
)

func (t *loadSkillTool) SkillIdentities(args string) []string {
	var in struct {
		ID   string `json:"id"`
		Name string `json:"name"`
	}
	if json.Unmarshal([]byte(args), &in) != nil || t.registry == nil {
		return nil
	}
	key := in.ID
	if key == "" {
		key = in.Name
	}
	t.registry.mu.RLock()
	defer t.registry.mu.RUnlock()
	s, err := findSkill(t.registry.all, key)
	if err != nil {
		return nil
	}
	return []string{s.ID, s.Name}
}
func metaStrings(value any) []string {
	var out []string
	switch v := value.(type) {
	case string:
		out = []string{v}
	case []string:
		out = v
	case []any:
		for _, s := range v {
			if text, ok := s.(string); ok {
				out = append(out, text)
			}
		}
	}
	return out
}
func serverPrefix(value string) string {
	var b strings.Builder
	for _, r := range strings.TrimSpace(value) {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '_' || r == '-' {
			b.WriteRune(r)
		} else {
			b.WriteByte('_')
		}
	}
	s := strings.Trim(b.String(), "_-")
	if len(s) > 63 {
		s = s[:63]
	}
	return s + "_"
}

// ToolGates interprets operator-loaded skill metadata; it can only narrow tools
// already mounted by the host. Server IDs use the native MCP prefix convention.
func (r *Registry) ToolGates(names []string) map[string][]string {
	result := map[string][]string{}
	if r == nil {
		return result
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	for _, s := range r.all {
		exact := metaStrings(s.Meta["unlock_tools"])
		servers := metaStrings(s.Meta["mcps"])
		for _, name := range names {
			match := false
			for _, candidate := range exact {
				if name == candidate {
					match = true
				}
			}
			for _, server := range servers {
				prefix := serverPrefix(server)
				if strings.HasPrefix(name, prefix) {
					match = true
				}
			}
			if match {
				result[name] = append(result[name], s.ID, s.Name)
			}
		}
	}
	return result
}
