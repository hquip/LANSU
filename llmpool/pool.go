package llmpool

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"hash/fnv"
	"iter"
	"log"
	"regexp"
	"strconv"
	"strings"
	"sync/atomic"

	"xbai/config"
	"xbai/llm"
	"xbai/modelcatalog"
)

// PricingCatalogVersion identifies the versioned offline price table used to
// compute split cache/input/output cost estimates for served pool members.
const PricingCatalogVersion = "modelcatalog-v1"

// ServedCostRecord records the final member that served a Pool call, its
// versioned pricing table metadata, whether fallback occurred, whether the
// provider omitted usage (falling back to local estimation), and split costs.
type ServedCostRecord struct {
	MemberID       int64          `json:"member_id"`
	ProfileName    string         `json:"profile_name"`
	Model          string         `json:"model"`
	Format         string         `json:"format"`
	PricingVersion string         `json:"pricing_version"`
	UsedFallback   bool           `json:"used_fallback"`
	UsageMissing   bool           `json:"usage_missing"`
	Usage          llm.TokenUsage `json:"usage"`
	Pricing        config.Pricing    `json:"pricing"`
	Cost           llm.CostBreakdown `json:"cost"`
}

// Member is one LLM profile in the chain, already built into a provider (wrapped
// with the recorder by the caller, so a failed attempt is still recorded under
// its own profile name).
type Member struct {
	ID       int64  // llm_profiles.id
	Name     string // profile name, for logs / UI
	Model    string
	Format   string // "anthropic" | "openai"
	Priority int    // the profile's configured priority (display only)
	Active   bool   // is_default (display only)
	// Rank is the ordering key the caller assigned: higher goes first, and members
	// sharing a Rank take turns leading (load-spreading across duplicate keys).
	// The caller encodes "active profile heads the chain" as a Rank above every
	// user-settable priority, so this type needs no policy of its own.
	Rank int
	// WindowTokens is the profile's context window in tokens. A member whose
	// window can't hold the request is skipped rather than made to fail on it.
	WindowTokens int
	// MaxTokens is the profile's configured per-reply output cap in tokens.
	MaxTokens int
	Prov      llm.RequestProvider
}

// RankActive is the Rank the caller gives the chain head (the active profile, or
// an explicitly bound one) so it always outranks any configured priority.
const RankActive = int(^uint(0)>>1) - 1

// ErrExhausted is returned when every member of the chain failed.
var ErrExhausted = errors.New("LLM 轮询：所有配置均不可用")

// Pool is an llm.Provider that fails over across an ordered chain of members.
// It is safe for concurrent use: members are immutable after construction and
// all mutable state lives in the shared Registry.
type Pool struct {
	members    []*Member // in chain order (active first, then priority DESC)
	health     *Registry
	rr         atomic.Uint64 // rotates the starting point within an equal-priority group
	lastServed atomic.Pointer[ServedCostRecord]
	// OnServed optionally receives the final served member's usage/cost snapshot
	// (including fallback flag and estimated fallback when provider omits usage).
	OnServed func(ServedCostRecord)
}

// LastServed returns a copy of the most recent served member's accounting record.
func (p *Pool) LastServed() *ServedCostRecord {
	if p == nil {
		return nil
	}
	rec := p.lastServed.Load()
	if rec == nil {
		return nil
	}
	cp := *rec
	return &cp
}

func (p *Pool) recordServed(m *Member, usedFallback bool, req llm.CompletionRequest, usage llm.TokenUsage, outputText string) {
	if p == nil || m == nil {
		return
	}
	usageMissing := usage.Input == 0 && usage.Output == 0 && usage.CacheRead == 0 && usage.CacheWrite == 0
	effective := usage
	if usageMissing {
		effective.Input = estimateTokens(req)
		effective.Output = llm.EstimateTokens(outputText)
	}
	var pricing config.Pricing
	if info, ok := modelcatalog.Resolve(strings.TrimSpace(m.Model)); ok {
		pricing = config.Pricing{
			InputPerMillion:      info.InputPrice,
			OutputPerMillion:     info.OutputPrice,
			CacheReadPerMillion:  info.CacheReadPrice,
			CacheWritePerMillion: info.CacheWritePrice,
		}
	}
	rec := ServedCostRecord{
		MemberID:       m.ID,
		ProfileName:    m.Name,
		Model:          strings.TrimSpace(m.Model),
		Format:         strings.TrimSpace(m.Format),
		PricingVersion: PricingCatalogVersion,
		UsedFallback:   usedFallback,
		UsageMissing:   usageMissing,
		Usage:          effective,
		Pricing:        pricing,
		Cost:           llm.CalculateUsageCost(effective, pricing),
	}
	p.lastServed.Store(&rec)
	if p.OnServed != nil {
		p.OnServed(rec)
	}
}

// New builds a Pool over members (already in chain order). Returns nil when the
// chain is empty. A single-member chain is still a valid Pool — it just behaves
// exactly like the bare provider.
func New(members []*Member, health *Registry) *Pool {
	if len(members) == 0 {
		return nil
	}
	if health == nil {
		health = NewRegistry(nil, nil)
	}
	return &Pool{members: members, health: health}
}

// Members returns the chain in order (read-only).
func (p *Pool) Members() []*Member { return p.members }

// Head returns the first member of the chain.
func (p *Pool) Head() *Member { return p.members[0] }

// RouteBudgets implements llm.RouteBudgeter for all currently reachable
// (non-tripped) pool members, falling back to the chain head when every member
// is cooling down — matching order().
func (p *Pool) RouteBudgets() []llm.RouteBudget {
	if p == nil || len(p.members) == 0 {
		return nil
	}
	var candidates []*Member
	for _, m := range p.members {
		if p.health != nil && p.health.IsOpen(m.ID) {
			continue
		}
		candidates = append(candidates, m)
	}
	if len(candidates) == 0 {
		candidates = p.members[:1]
	}
	out := make([]llm.RouteBudget, 0, len(candidates))
	for _, m := range candidates {
		rb := llm.RouteBudget{
			Model:               strings.TrimSpace(m.Model),
			ContextWindowTokens: m.WindowTokens,
			MaxTokens:           m.MaxTokens,
		}
		if (rb.ContextWindowTokens <= 0 || rb.Model == "" || rb.MaxTokens <= 0) && m.Prov != nil {
			if inner, ok := m.Prov.(llm.RouteBudgeter); ok {
				if innerBudgets := inner.RouteBudgets(); len(innerBudgets) > 0 {
					if rb.Model == "" {
						rb.Model = innerBudgets[0].Model
					}
					if rb.ContextWindowTokens <= 0 {
						rb.ContextWindowTokens = innerBudgets[0].ContextWindowTokens
					}
					if rb.MaxTokens <= 0 {
						rb.MaxTokens = innerBudgets[0].MaxTokens
					}
				}
			}
		}
		if rb.ContextWindowTokens > 0 || rb.Model != "" {
			out = append(out, rb)
		}
	}
	return out
}

// Stream implements llm.Provider with failover.
//
// The one hard rule: a member may only be abandoned BEFORE it has yielded any
// event. Once text or a tool_use has reached the caller, re-sending the same
// request to another model would duplicate output and corrupt the conversation
// history — so a mid-stream failure is surfaced as-is and left to the agent
// harness's resume logic. Fortunately the failures this exists for (402 no
// credit, 401 bad key, 429, 5xx) all surface during request establishment,
// before the body is read, so they always land in the safe window.
func poolStreamEventCommitsOutput(ev llm.StreamEvent) bool {
	switch ev.Type {
	case llm.SETextDelta, llm.SEThinkingDelta, llm.SEThinkingSignature, llm.SEToolUseStart, llm.SEToolInputJSON, llm.SEToolArgsStreamDelta, llm.SEMessageStop:
		return true
	case llm.SEMessageDelta:
		return strings.TrimSpace(ev.StopReason) != ""
	default:
		return false
	}
}

func (p *Pool) Stream(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	order := p.order(req)
	return func(yield func(llm.StreamEvent, error) bool) {
		var lastErr error
		for i, m := range order {
			emitted := false
			var pending []llm.StreamEvent
			var failed error
			acc := llm.NewAccumulator()
			for ev, err := range m.Prov.Stream(ctx, req) {
				if err != nil {
					if !emitted && shouldFailover(ctx, err) {
						failed = err
						break // safe window: no visible output reached the caller yet
					}
					for _, buffered := range pending {
						if !yield(buffered, nil) {
							return
						}
					}
					pending = nil
					emitted = true
					_ = yield(ev, err)
					return // terminal error already handed to the caller
				}
				acc.Add(ev)
				if !emitted && !poolStreamEventCommitsOutput(ev) {
					pending = append(pending, ev)
					continue
				}
				if !emitted {
					emitted = true
					for _, buffered := range pending {
						if !yield(buffered, nil) {
							return
						}
					}
					pending = nil
				}
				if !yield(ev, nil) {
					return // caller stopped consuming (cancel / early exit)
				}
			}
			if failed == nil {
				for _, buffered := range pending {
					if !yield(buffered, nil) {
						return
					}
				}
				p.health.Pass(m.ID) // completed (or failed in a non-failover way)
				p.recordServed(m, i > 0, req, acc.Usage, acc.Message().Text())
				return
			}
			lastErr = failed
			hard := isHardFailure(failed)
			if p.health.Trip(m.ID, trimErr(failed), hard) {
				log.Printf("[llmpool] 配置 %q(%s) 已熔断：%s", m.Name, m.Model, trimErr(failed))
			}
			if i+1 < len(order) {
				n := order[i+1]
				log.Printf("[llmpool] LLM 故障转移：%q(%s) → %q(%s)，原因：%s",
					m.Name, m.Model, n.Name, n.Model, trimErr(failed))
			}
		}
		if lastErr == nil {
			lastErr = ErrExhausted
		}
		log.Printf("[llmpool] 轮询链已耗尽(%d 个配置全部失败)，最后错误：%s", len(order), trimErr(lastErr))
		yield(llm.StreamEvent{}, fmt.Errorf("%w：%v", ErrExhausted, lastErr))
	}
}

// Complete implements llm.Provider with failover for non-streaming calls. A
// non-streaming request is atomic — it never delivers partial output — so every
// failover-eligible failure lands in the safe window and the next member can be
// tried without risk of duplicated output. Mirrors Stream's health-tripping and
// chain-exhaustion behavior.
func (p *Pool) Complete(ctx context.Context, req llm.CompletionRequest) (llm.ChatMessage, string, llm.TokenUsage, error) {
	order := p.order(req)
	var lastErr error
	for i, m := range order {
		msg, sr, usage, err := m.Prov.Complete(ctx, req)
		if err == nil {
			p.health.Pass(m.ID)
			p.recordServed(m, i > 0, req, usage, msg.Text())
			return msg, sr, usage, nil
		}
		if !shouldFailover(ctx, err) {
			// Non-failover error (e.g. ctx cancel, deterministic 4xx): surface as-is
			// without tripping health or erasing prior failure history.
			return llm.ChatMessage{}, "", llm.TokenUsage{}, err
		}
		lastErr = err
		hard := isHardFailure(err)
		if p.health.Trip(m.ID, trimErr(err), hard) {
			log.Printf("[llmpool] 配置 %q(%s) 已熔断：%s", m.Name, m.Model, trimErr(err))
		}
		if i+1 < len(order) {
			n := order[i+1]
			log.Printf("[llmpool] LLM 故障转移：%q(%s) → %q(%s)，原因：%s",
				m.Name, m.Model, n.Name, n.Model, trimErr(err))
		}
	}
	if lastErr == nil {
		lastErr = ErrExhausted
	}
	log.Printf("[llmpool] 轮询链已耗尽(%d 个配置全部失败)，最后错误：%s", len(order), trimErr(lastErr))
	return llm.ChatMessage{}, "", llm.TokenUsage{}, fmt.Errorf("%w：%v", ErrExhausted, lastErr)
}

// order picks the members to try, in order: skip those in a cooling-off window
// and those whose context window can't hold this request, then rotate within each
// equal-priority group so same-priority profiles share the load. Never returns an
// empty slice — if everything is filtered out, the head of the chain is tried
// anyway, since stalling the engine is worse than one more failed request.
func (p *Pool) order(req llm.CompletionRequest) []*Member {
	est := estimateTokens(req)
	var open []*Member
	for _, m := range p.members {
		if p.health.IsOpen(m.ID) {
			continue
		}
		if m.WindowTokens > 0 && est > m.WindowTokens {
			continue // would 400 on length — not a useful failover target
		}
		open = append(open, m)
	}
	if len(open) == 0 {
		return p.members[:1] // last resort: probe the head rather than stall
	}
	return rotateGroups(open, p.groupOffset(req))
}

// groupOffset keeps equal-ranked members sticky per session static prompt prefix
// (so multi-turn conversations reuse upstream prompt KV caches on the same key/host)
// while falling back to atomic round-robin for stateless/empty-system calls.
func (p *Pool) groupOffset(req llm.CompletionRequest) uint64 {
	sys := req.System
	if req.DynamicBoundary > 0 && req.DynamicBoundary <= len(sys) {
		sys = sys[:req.DynamicBoundary]
	}
	hasStatic := false
	for _, block := range sys {
		if strings.TrimSpace(block) != "" {
			hasStatic = true
			break
		}
	}
	if !hasStatic {
		return p.rr.Add(1) - 1
	}
	h := fnv.New64a()
	for _, block := range sys {
		_, _ = h.Write([]byte(block))
		_, _ = h.Write([]byte{0})
	}
	if len(req.Messages) > 0 {
		// Include the initial user prompt so distinct tasks sharing the same
		// static system prompt spread across duplicate equal-rank keys while
		// every turn within one task stays pinned to the same key.
		_, _ = h.Write([]byte(req.Messages[0].Text()))
	}
	return h.Sum64()
}

// rotateGroups rotates each run of equal-ranked members by n, so profiles sharing
// a priority take turns going first (free load-spreading across duplicate keys).
// The chain head has its own Rank and always stays at the front.
func rotateGroups(in []*Member, n uint64) []*Member {
	out := make([]*Member, 0, len(in))
	for i := 0; i < len(in); {
		j := i + 1
		for j < len(in) && in[j].Rank == in[i].Rank {
			j++
		}
		g := in[i:j]
		if len(g) > 1 {
			off := int(n % uint64(len(g)))
			for k := range g {
				out = append(out, g[(k+off)%len(g)])
			}
		} else {
			out = append(out, g...)
		}
		i = j
	}
	return out
}

// statusRe pulls the HTTP status out of SDK error text, covering both legacy
// "<prefix>: status <code>: <body>" and host-failover "model HTTP <code>: ..."
// formats.
var statusRe = regexp.MustCompile(`(?i)\b(?:status|http)\s+(\d{3})\b`)

// statusOf returns the HTTP status carried by err, or 0 if it isn't one.
func statusOf(err error) int {
	if err == nil {
		return 0
	}
	var httpErr *llm.HTTPFailure
	if errors.As(err, &httpErr) && httpErr.Status > 0 {
		return httpErr.Status
	}
	m := statusRe.FindStringSubmatch(err.Error())
	if m == nil {
		return 0
	}
	code, _ := strconv.Atoi(m[1])
	return code
}

// shouldFailover reports whether err justifies trying the next profile.
//
// Never fails over on context cancellation — that's the user stopping a task or a
// task-level timeout, and burning a backup key on it would both waste credit and
// pollute the run's termination diagnosis. Never on 400 either: a malformed or
// over-long request fails identically everywhere.
func shouldFailover(ctx context.Context, err error) bool {
	if err == nil {
		return false
	}
	if ctx.Err() != nil || errors.Is(err, context.Canceled) {
		return false
	}
	// A per-request stream first-byte timeout while the caller's outer ctx is
	// still live means this upstream stalled with zero output; allow failover
	// to the next healthy profile in the chain.
	if errors.Is(err, context.DeadlineExceeded) && !llm.IsStreamFirstByteTimeout(err) {
		return false
	}
	switch code := statusOf(err); {
	case code == 0:
		return true // no status → transport-level failure (reset / DNS / timeout)
	case code == 400:
		// Profile/gateway-specific model/account rejections (e.g. relay model rules)
		// should fail over rather than aborting healthy backup profiles.
		return isProfileSpecificBadRequest(err)
	case code == 401, code == 402, code == 403, code == 404, code == 408, code == 429:
		return true
	case code >= 500:
		return true
	}
	return false
}

func isProfileSpecificBadRequest(err error) bool {
	if err == nil {
		return false
	}
	s := strings.ToLower(err.Error())
	for _, marker := range []string{
		"not allowed for any account",
		"model rules",
		"model_not_found",
		"is not supported",
		"unsupported model",
		"invalid model",
		"channel not found",
		"no available channel",
	} {
		if strings.Contains(s, marker) {
			return true
		}
	}
	return false
}

// isHardFailure reports whether the failure is deterministic (the profile will
// keep failing until a human fixes it) rather than transient. Hard failures open
// the breaker on the first occurrence.
func isHardFailure(err error) bool {
	if err == nil {
		return false
	}
	if isProfileSpecificBadRequest(err) {
		return true
	}
	switch statusOf(err) {
	case 401, 402, 403, 404:
		return true
	}
	s := strings.ToLower(err.Error())
	for _, marker := range []string{"model_not_found", "is not supported", "invalid_api_key", "insufficient_quota", "quota_exceeded"} {
		if strings.Contains(s, marker) {
			return true
		}
	}
	return false
}

// trimErr shortens an error for logs/UI — provider bodies can be long.
func trimErr(err error) string {
	s := strings.TrimSpace(strings.ReplaceAll(err.Error(), "\n", " "))
	if len(s) > 300 {
		s = s[:300] + "…"
	}
	return s
}

// estimateTokens roughly sizes a request so members whose context window clearly
// can't hold it are skipped. Deliberately crude (~3.5 chars/token) and biased to
// over-estimate slightly; it only needs to tell "fits" from "nowhere near".
func estimateTokens(req llm.CompletionRequest) int {
	n := 0
	for _, s := range req.System {
		n += len(s)
	}
	for _, m := range req.Messages {
		n += blocksLen(llm.Parts(m))
	}
	for _, t := range req.Tools {
		n += len(t.Name) + len(t.Description)
		if len(t.Parameters) > 0 {
			if raw, err := json.Marshal(t.Parameters); err == nil {
				n += len(raw)
			} else {
				n += len(t.Parameters) * 120
			}
		}
	}
	return n * 2 / 7 // ≈ len/3.5
}

func blocksLen(bs []llm.Part) int {
	n := 0
	for _, b := range bs {
		n += len(b.Text) + len(b.Thinking) + len(b.Input) + len(b.Name)
		if len(b.Content) > 0 {
			n += blocksLen(b.Content)
		}
	}
	return n
}
