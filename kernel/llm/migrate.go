package llm

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"

	"xbai/config"
	"xbai/modelcatalog"
)

// MigrateOptions controls optional behaviors during cross-model transcript
// migration. Zero value applies safe, deterministic defaults for wire replay.
type MigrateOptions struct {
	// PreserveThinkingText folds plaintext thinking from foreign models into a
	// visible <prior_reasoning> prefix instead of dropping it silently.
	PreserveThinkingText bool
	// DowngradeImages overrides automatic model-catalog vision detection when non-nil.
	DowngradeImages *bool
}

type toolIDWireSpec struct {
	maxLen int
	strict bool // strictly [A-Za-z0-9_-]; false also permits '.'
}

func targetWireSpec(cfg config.LLMConfig) toolIDWireSpec {
	provider := config.CanonicalProvider(cfg.Provider)
	wire := strings.ToLower(strings.TrimSpace(cfg.WireAPI))
	if wire == "" {
		wire = config.ProviderDefaultWireAPI(provider)
	}
	switch wire {
	case "anthropic_messages":
		return toolIDWireSpec{maxLen: 64, strict: true}
	case "google_generative":
		return toolIDWireSpec{maxLen: 64, strict: true}
	case "responses":
		return toolIDWireSpec{maxLen: 64, strict: true}
	default:
		// OpenAI Chat Completions and compatible gateways enforce a 40-char cap
		// on tool_call_id and reject delimiter characters such as '|' or ':'.
		return toolIDWireSpec{maxLen: 40, strict: true}
	}
}

func validToolCallID(id string, spec toolIDWireSpec) bool {
	if id == "" || len(id) > spec.maxLen {
		return false
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '-'
		if !ok && !spec.strict && c == '.' {
			ok = true
		}
		if !ok {
			return false
		}
	}
	return true
}

func rewriteToolCallID(oldID string, spec toolIDWireSpec, used map[string]struct{}) string {
	var clean strings.Builder
	for i := 0; i < len(oldID); i++ {
		c := oldID[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '-' {
			clean.WriteByte(c)
		} else {
			clean.WriteByte('_')
		}
	}
	base := strings.Trim(clean.String(), "_")
	if base == "" {
		base = "call"
	}
	sum := sha256.Sum256([]byte(oldID))
	suffix := hex.EncodeToString(sum[:4]) // 8 hex chars
	maxPrefix := spec.maxLen - len("tc_") - 1 - len(suffix)
	if maxPrefix < 1 {
		maxPrefix = 1
	}
	if len(base) > maxPrefix {
		base = base[:maxPrefix]
	}
	candidate := "tc_" + base + "_" + suffix
	if len(candidate) > spec.maxLen {
		candidate = candidate[:spec.maxLen]
	}
	for salt := 0; ; salt++ {
		if _, exists := used[candidate]; !exists {
			used[candidate] = struct{}{}
			return candidate
		}
		h := sha256.Sum256([]byte(fmt.Sprintf("%s#%d", oldID, salt)))
		altSuffix := hex.EncodeToString(h[:4])
		candidate = "tc_" + base + "_" + altSuffix
		if len(candidate) > spec.maxLen {
			candidate = candidate[:spec.maxLen]
		}
	}
}

// MigrateMessages prepares a provider-neutral transcript for transmission to
// target. It preserves exact signed protocol replay when target matches the
// message's origin and valid wire IDs, while safely normalizing across model
// switches:
//  1. Rewrites incompatible tool call IDs deterministically while preserving
//     exact tool_use <-> tool_result pairing across ToolCalls, ToolCallID,
//     Results, and DocumentState.Records.
//  2. Drops foreign opaque Protocol blocks and foreign thinking signatures /
//     redacted thinking parts (optionally preserving plaintext thinking text).
//  3. Downgrades native VisionImage attachments to readable placeholders when
//     the target model does not support vision.
func MigrateMessages(messages []ChatMessage, target config.LLMConfig, opts ...MigrateOptions) []ChatMessage {
	var opt MigrateOptions
	if len(opts) > 0 {
		opt = opts[0]
	}
	out := CloneMessages(messages)
	spec := targetWireSpec(target)
	origin := protocolOrigin(target)
	thinkingDisabled := strings.EqualFold(strings.TrimSpace(target.ThinkingType), "disabled")
	downgradeImages := target.DisableVision || !modelcatalog.SupportsVision(target.Provider, target.Model)
	if opt.DowngradeImages != nil {
		downgradeImages = *opt.DowngradeImages
	}

	// Pass 1: collect all existing IDs and assign deterministic replacements
	// only for IDs that violate the target wire constraints.
	usedIDs := make(map[string]struct{})
	idMap := make(map[string]string)
	register := func(id string) {
		if id == "" {
			return
		}
		if validToolCallID(id, spec) {
			usedIDs[id] = struct{}{}
		}
	}
	for i := range out {
		for _, tc := range out[i].ToolCalls {
			register(tc.ID)
		}
		register(out[i].ToolCallID)
		for _, res := range out[i].Results {
			register(res.ID)
		}
		if out[i].State != nil {
			for _, part := range out[i].State.Records {
				if part.Type == BlockToolUse {
					register(part.ID)
				}
				if part.Type == BlockToolResult {
					register(part.ToolUseID)
				}
			}
		}
	}
	mapID := func(id string) (string, bool) {
		if id == "" || validToolCallID(id, spec) {
			return id, false
		}
		if mapped, ok := idMap[id]; ok {
			return mapped, true
		}
		mapped := rewriteToolCallID(id, spec, usedIDs)
		idMap[id] = mapped
		return mapped, true
	}

	// Pass 2: apply ID mapping, thinking/protocol sanitization, and image downgrade.
	for i := range out {
		m := &out[i]
		idChanged := false
		for j := range m.ToolCalls {
			if mapped, changed := mapID(m.ToolCalls[j].ID); changed {
				m.ToolCalls[j].ID = mapped
				idChanged = true
			}
		}
		if mapped, changed := mapID(m.ToolCallID); changed {
			m.ToolCallID = mapped
			idChanged = true
		}
		for j := range m.Results {
			if mapped, changed := mapID(m.Results[j].ID); changed {
				m.Results[j].ID = mapped
				idChanged = true
			}
		}
		if m.State != nil {
			for j := range m.State.Records {
				p := &m.State.Records[j]
				if p.Type == BlockToolUse {
					if mapped, changed := mapID(p.ID); changed {
						p.ID = mapped
						idChanged = true
					}
				}
				if p.Type == BlockToolResult {
					if mapped, changed := mapID(p.ToolUseID); changed {
						p.ToolUseID = mapped
						idChanged = true
					}
				}
			}
		}

		// Protocol origin & fingerprint check.
		foreignOrigin := false
		if m.Protocol != nil {
			if idChanged || thinkingDisabled || m.Protocol.Origin != origin || m.Protocol.Fingerprint != fingerprint(*m) {
				foreignOrigin = m.Protocol.Origin != origin
				m.Protocol = nil
			}
		}

		// Downgrade foreign or disabled thinking blocks recorded in State.
		if m.State != nil && len(m.State.Records) > 0 && (foreignOrigin || thinkingDisabled || m.Protocol == nil) {
			var priorThoughts []string
			filtered := make([]Part, 0, len(m.State.Records))
			mutated := false
			for _, part := range m.State.Records {
				if part.Type == BlockThinking {
					// Keep same-origin unsigned thinking intact only if thinking is not disabled
					// and no foreign signature is present.
					if !thinkingDisabled && !foreignOrigin && part.Signature == "" && part.Thinking != "" {
						filtered = append(filtered, part)
						continue
					}
					mutated = true
					if opt.PreserveThinkingText && strings.TrimSpace(part.Thinking) != "" {
						priorThoughts = append(priorThoughts, strings.TrimSpace(part.Thinking))
					}
					continue
				}
				filtered = append(filtered, part)
			}
			if mutated {
				m.State.Records = filtered
				m.State.Key = ""
				if len(priorThoughts) > 0 {
					prefix := "<prior_reasoning>\n" + strings.Join(priorThoughts, "\n\n") + "\n</prior_reasoning>"
					if !strings.Contains(m.Content, prefix) {
						if strings.TrimSpace(m.Content) == "" {
							m.Content = prefix
						} else {
							m.Content = prefix + "\n\n" + m.Content
						}
					}
				}
			}
		}

		// Downgrade images when target model is text-only or vision is disabled.
		if downgradeImages && len(m.Images) > 0 {
			modelLabel := strings.TrimSpace(target.Model)
			if modelLabel == "" {
				modelLabel = "target model"
			}
			placeholders := make([]string, 0, len(m.Images))
			for _, img := range m.Images {
				mime := strings.TrimSpace(img.MIME)
				if mime == "" {
					mime = "application/octet-stream"
				}
				placeholders = append(placeholders, fmt.Sprintf("[image omitted: %s, %d bytes — %s does not support vision]", mime, len(img.Data), modelLabel))
			}
			note := strings.Join(placeholders, "\n")
			if strings.TrimSpace(m.Content) == "" {
				m.Content = note
			} else {
				m.Content += "\n" + note
			}
			m.Images = nil
			m.Protocol = nil
		}
	}
	return out
}
