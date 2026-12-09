package harness

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"sync"
)

// ErrAborted is attached as the cancellation cause when ControlQueue.Abort stops
// an active harness or session turn.
var ErrAborted = errors.New("session aborted")

// ErrControlQueueFull is returned when a checked enqueue exceeds maxQueuedControlItems.
var ErrControlQueueFull = errors.New("control queue is full")

// DeliveryMode selects whether queued steering or follow-up inputs are drained
// one message per checkpoint or concatenated/batched all at once.
type DeliveryMode string

const (
	DeliveryOneAtATime DeliveryMode = "one-at-a-time"
	DeliveryAll        DeliveryMode = "all"
)

const maxQueuedControlItems = 64

// ControlItem represents one durable queued steering or follow-up input with a
// stable idempotency ID and optional execution metadata (thinking level, branch/run binding).
type ControlItem struct {
	ID            string `json:"id"`
	Text          string `json:"text"`
	ThinkingLevel string `json:"thinking_level,omitempty"`
	BranchID      string `json:"branch_id,omitempty"`
	RunID         string `json:"run_id,omitempty"`
	// Claimed marks an item handed to the run named by BranchID/RunID but not
	// yet acknowledged. It stays durable until AckCtx or ReconcileClaimsCtx.
	Claimed bool `json:"claimed,omitempty"`
}

// ControlOwner identifies the branch and run that claims queued items.
type ControlOwner struct {
	BranchID string
	RunID    string
}

type controlItemEnvelope struct {
	Marker        int    `json:"__xbai_q"`
	ID            string `json:"id"`
	Text          string `json:"text"`
	ThinkingLevel string `json:"thinking_level,omitempty"`
	BranchID      string `json:"branch_id,omitempty"`
	RunID         string `json:"run_id,omitempty"`
	Claimed       bool   `json:"claimed,omitempty"`
}

func newControlItemID() string {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "ci-fallback"
	}
	return "ci-" + hex.EncodeToString(b[:])
}

func encodeControlItem(item ControlItem) string {
	if item.ID == "" && item.ThinkingLevel == "" && item.BranchID == "" && item.RunID == "" && !item.Claimed {
		return item.Text
	}
	raw, err := json.Marshal(controlItemEnvelope{
		Marker:        1,
		ID:            item.ID,
		Text:          item.Text,
		ThinkingLevel: item.ThinkingLevel,
		BranchID:      item.BranchID,
		RunID:         item.RunID,
		Claimed:       item.Claimed,
	})
	if err != nil {
		return item.Text
	}
	return string(raw)
}

func decodeControlItem(raw string) ControlItem {
	trimmed := strings.TrimSpace(raw)
	if strings.HasPrefix(trimmed, "{") && strings.Contains(trimmed, `"__xbai_q"`) {
		var env controlItemEnvelope
		if json.Unmarshal([]byte(trimmed), &env) == nil && env.Marker == 1 {
			id := strings.TrimSpace(env.ID)
			if id == "" {
				id = newControlItemID()
			}
			return ControlItem{
				ID:            id,
				Text:          strings.TrimSpace(env.Text),
				ThinkingLevel: strings.TrimSpace(env.ThinkingLevel),
				BranchID:      strings.TrimSpace(env.BranchID),
				RunID:         strings.TrimSpace(env.RunID),
				Claimed:       env.Claimed,
			}
		}
	}
	return ControlItem{
		ID:   newControlItemID(),
		Text: trimmed,
	}
}

func encodeControlItems(items []ControlItem) []string {
	if len(items) == 0 {
		return nil
	}
	out := make([]string, 0, len(items))
	for _, it := range items {
		if strings.TrimSpace(it.Text) == "" {
			continue
		}
		out = append(out, encodeControlItem(it))
	}
	return out
}

func decodeControlItems(raws []string) []ControlItem {
	if len(raws) == 0 {
		return nil
	}
	out := make([]ControlItem, 0, len(raws))
	for _, r := range raws {
		it := decodeControlItem(r)
		if it.Text == "" {
			continue
		}
		out = append(out, it)
	}
	return out
}

func controlItemTexts(items []ControlItem) []string {
	if len(items) == 0 {
		return nil
	}
	out := make([]string, len(items))
	for i, it := range items {
		out[i] = it.Text
	}
	return out
}

// ControlSnapshot reports the live control-queue state without exposing internal slices.
type ControlSnapshot struct {
	Running         bool          `json:"running"`
	PendingSteer    []string      `json:"pending_steer,omitempty"`
	PendingFollowUp []string      `json:"pending_follow_up,omitempty"`
	SteerItems      []ControlItem `json:"steer_items,omitempty"`
	FollowUpItems   []ControlItem `json:"follow_up_items,omitempty"`
	AbortReason     string        `json:"abort_reason,omitempty"`
	PersistErrors   int64         `json:"persist_errors,omitempty"`
	LastPersistErr  string        `json:"last_persist_err,omitempty"`
}

// ControlQueue provides thread-safe mid-run steering, post-turn follow-up
// queueing, durable store-first persistence, and cancellation for a Runner or
// session.Session.
type ControlQueue struct {
	// storeMu serializes durable Load/Save mutations for THIS conversation so
	// concurrent writes cannot reorder, without blocking Snapshot/Pending/Abort
	// or other conversations' locks.
	storeMu        sync.Mutex
	mu             sync.Mutex
	steer          []ControlItem
	followUp       []ControlItem
	steerMode      DeliveryMode
	followUpMode   DeliveryMode
	store          ControlStore
	storeLoaded    bool
	persistErrors  int64
	lastPersistErr string
	running        bool
	cancel         context.CancelCauseFunc
	abortPending   bool
	abortReason    string
}

// NewControlQueue creates a ControlQueue with default delivery policies
// (steering: all pending corrections at the next safe checkpoint; follow-up:
// one queued user turn at a time after the current turn finishes).
func NewControlQueue() *ControlQueue {
	return &ControlQueue{
		steerMode:    DeliveryAll,
		followUpMode: DeliveryOneAtATime,
	}
}

func (q *ControlQueue) recordPersistErr(err error) {
	q.mu.Lock()
	if err != nil {
		q.persistErrors++
		q.lastPersistErr = err.Error()
	} else {
		q.lastPersistErr = ""
	}
	q.mu.Unlock()
}

// WithStore attaches a persistent ControlStore and restores any previously
// saved steer/follow-up items (prepended ahead of any in-memory items).
func (q *ControlQueue) WithStore(store ControlStore) error {
	return q.WithStoreContext(context.Background(), store)
}

// WithStoreContext attaches store and loads persisted items using ctx.
// If loading or persisting the merged queue fails, it records the error and
// returns it explicitly so callers never silently mask storage faults.
func (q *ControlQueue) WithStoreContext(ctx context.Context, store ControlStore) error {
	if q == nil || store == nil {
		return nil
	}
	q.storeMu.Lock()
	defer q.storeMu.Unlock()
	return q.attachStoreLocked(ctx, store, false)
}

// EnsureStoreContext attaches store once (or retries if a previous load failed)
// without repeating DB reads on every request once loaded.
func (q *ControlQueue) EnsureStoreContext(ctx context.Context, store ControlStore) error {
	if q == nil || store == nil {
		return nil
	}
	q.storeMu.Lock()
	defer q.storeMu.Unlock()
	if q.storeLoaded && q.store != nil {
		return nil
	}
	return q.attachStoreLocked(ctx, store, true)
}

func (q *ControlQueue) attachStoreLocked(ctx context.Context, store ControlStore, onlyIfUnloaded bool) error {
	if onlyIfUnloaded && q.storeLoaded && q.store != nil {
		return nil
	}
	loadedSteerRaw, loadedFollowRaw, err := loadControlStore(ctx, store)
	if err != nil {
		q.mu.Lock()
		q.store = store
		q.persistErrors++
		q.lastPersistErr = err.Error()
		q.mu.Unlock()
		return err
	}
	loadedSteer := decodeControlItems(loadedSteerRaw)
	loadedFollow := decodeControlItems(loadedFollowRaw)

	q.mu.Lock()
	mergedSteer := mergeControlItems(loadedSteer, q.steer)
	mergedFollow := mergeControlItems(loadedFollow, q.followUp)
	needSave := len(q.steer) > 0 || len(q.followUp) > 0
	q.mu.Unlock()

	if needSave {
		if saveErr := saveControlStore(ctx, store, encodeControlItems(mergedSteer), encodeControlItems(mergedFollow)); saveErr != nil {
			q.recordPersistErr(saveErr)
			return saveErr
		}
	}

	q.mu.Lock()
	q.store = store
	q.storeLoaded = true
	q.steer = mergedSteer
	q.followUp = mergedFollow
	q.lastPersistErr = ""
	q.mu.Unlock()
	return nil
}

func mergeControlItems(loaded, existing []ControlItem) []ControlItem {
	seen := make(map[string]bool, len(loaded)+len(existing))
	out := make([]ControlItem, 0, len(loaded)+len(existing))
	for _, list := range [][]ControlItem{loaded, existing} {
		for _, it := range list {
			if it.ID != "" && seen[it.ID] {
				continue
			}
			if it.ID != "" {
				seen[it.ID] = true
			}
			out = append(out, it)
		}
	}
	if len(out) > maxQueuedControlItems {
		out = out[len(out)-maxQueuedControlItems:]
	}
	return out
}

// SetModes configures delivery modes for steer and follow-up draining.
func (q *ControlQueue) SetModes(steer, followUp DeliveryMode) {
	if q == nil {
		return
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	if steer == DeliveryOneAtATime || steer == DeliveryAll {
		q.steerMode = steer
	}
	if followUp == DeliveryOneAtATime || followUp == DeliveryAll {
		q.followUpMode = followUp
	}
}

// Steer enqueues a steering message to be injected at the next tool boundary or
// before the next model turn. Returns the updated steer queue length (unchanged
// when durable persistence fails).
func (q *ControlQueue) Steer(text string) int {
	n, _ := q.SteerCtx(context.Background(), text)
	return n
}

// SteerCtx durably enqueues a steering message, committing to any configured
// ControlStore before mutating in-memory state. Returns an error on queue full
// or persistence failure without accepting the item in memory.
func (q *ControlQueue) SteerCtx(ctx context.Context, text string) (int, error) {
	return q.SteerItemCtx(ctx, ControlItem{Text: text})
}

// SteerItemCtx durably enqueues a structured steering ControlItem.
func (q *ControlQueue) SteerItemCtx(ctx context.Context, item ControlItem) (int, error) {
	if q == nil {
		return 0, nil
	}
	item.Text = strings.TrimSpace(item.Text)
	if item.Text == "" {
		return 0, nil
	}
	if strings.TrimSpace(item.ID) == "" {
		item.ID = newControlItemID()
	}
	q.storeMu.Lock()
	defer q.storeMu.Unlock()

	q.mu.Lock()
	store := q.store
	curSteer := append([]ControlItem(nil), q.steer...)
	curFollow := append([]ControlItem(nil), q.followUp...)
	q.mu.Unlock()

	for _, existing := range curSteer {
		if existing.ID == item.ID {
			return len(curSteer), nil
		}
	}
	if len(curSteer) >= maxQueuedControlItems {
		return len(curSteer), ErrControlQueueFull
	}
	nextSteer := append(curSteer, item)
	if store != nil {
		if err := saveControlStore(ctx, store, encodeControlItems(nextSteer), encodeControlItems(curFollow)); err != nil {
			q.recordPersistErr(err)
			return len(curSteer), err
		}
	}
	q.mu.Lock()
	q.steer = nextSteer
	q.lastPersistErr = ""
	n := len(q.steer)
	q.mu.Unlock()
	return n, nil
}

// FollowUp enqueues a follow-up message to execute automatically once the
// current run reaches a normal final answer. Returns the updated queue length
// (unchanged when durable persistence fails).
func (q *ControlQueue) FollowUp(text string) int {
	n, _ := q.FollowUpCtx(context.Background(), text)
	return n
}

// FollowUpCtx durably enqueues a follow-up message, committing to any configured
// ControlStore before mutating in-memory state.
func (q *ControlQueue) FollowUpCtx(ctx context.Context, text string) (int, error) {
	return q.FollowUpItemCtx(ctx, ControlItem{Text: text})
}

// FollowUpItemCtx durably enqueues a structured follow-up ControlItem.
func (q *ControlQueue) FollowUpItemCtx(ctx context.Context, item ControlItem) (int, error) {
	if q == nil {
		return 0, nil
	}
	item.Text = strings.TrimSpace(item.Text)
	if item.Text == "" {
		return 0, nil
	}
	if strings.TrimSpace(item.ID) == "" {
		item.ID = newControlItemID()
	}
	q.storeMu.Lock()
	defer q.storeMu.Unlock()

	q.mu.Lock()
	store := q.store
	curSteer := append([]ControlItem(nil), q.steer...)
	curFollow := append([]ControlItem(nil), q.followUp...)
	q.mu.Unlock()

	for _, existing := range curFollow {
		if existing.ID == item.ID {
			return len(curFollow), nil
		}
	}
	if len(curFollow) >= maxQueuedControlItems {
		return len(curFollow), ErrControlQueueFull
	}
	nextFollow := append(curFollow, item)
	if store != nil {
		if err := saveControlStore(ctx, store, encodeControlItems(curSteer), encodeControlItems(nextFollow)); err != nil {
			q.recordPersistErr(err)
			return len(curFollow), err
		}
	}
	q.mu.Lock()
	q.followUp = nextFollow
	q.lastPersistErr = ""
	n := len(q.followUp)
	q.mu.Unlock()
	return n, nil
}

// HasSteer reports whether at least one steering message is waiting.
func (q *ControlQueue) HasSteer() bool {
	if q == nil {
		return false
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	return len(q.steer) > 0
}

// HasFollowUp reports whether at least one follow-up message is waiting.
func (q *ControlQueue) HasFollowUp() bool {
	if q == nil {
		return false
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	return len(q.followUp) > 0
}

// PeekFollowUp returns the oldest queued follow-up item without deleting it so
// callers can commit/start the next turn and then call AckFollowUpCtx.
func (q *ControlQueue) PeekFollowUp() (ControlItem, bool) {
	if q == nil {
		return ControlItem{}, false
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	if len(q.followUp) == 0 {
		return ControlItem{}, false
	}
	return q.followUp[0], true
}

// AckFollowUpCtx durably removes the acknowledged follow-up item by stable ID.
func (q *ControlQueue) AckFollowUpCtx(ctx context.Context, id string) error {
	return q.AckCtx(ctx, id)
}

// AckCtx durably removes the steer or follow-up items with the given IDs.
// Unknown IDs are ignored, so acknowledging twice is a no-op.
func (q *ControlQueue) AckCtx(ctx context.Context, ids ...string) error {
	if q == nil {
		return nil
	}
	drop := make(map[string]bool, len(ids))
	for _, id := range ids {
		if id = strings.TrimSpace(id); id != "" {
			drop[id] = true
		}
	}
	if len(drop) == 0 {
		return nil
	}
	return q.removeItemsCtx(ctx, func(it ControlItem) bool { return drop[it.ID] })
}

// ReconcileClaimsCtx acknowledges claimed items that applied reports as already
// present in the checkpointed transcript. Claimed items that were not applied
// stay queued so a later run on the same branch can claim them again.
func (q *ControlQueue) ReconcileClaimsCtx(ctx context.Context, applied func(ControlItem) bool) error {
	if q == nil || applied == nil {
		return nil
	}
	return q.removeItemsCtx(ctx, func(it ControlItem) bool { return it.Claimed && applied(it) })
}

func (q *ControlQueue) removeItemsCtx(ctx context.Context, drop func(ControlItem) bool) error {
	q.storeMu.Lock()
	defer q.storeMu.Unlock()

	q.mu.Lock()
	store := q.store
	nextSteer, steerChanged := filterControlItems(q.steer, drop)
	nextFollow, followChanged := filterControlItems(q.followUp, drop)
	q.mu.Unlock()
	if !steerChanged && !followChanged {
		return nil
	}
	if store != nil {
		if err := saveControlStore(ctx, store, encodeControlItems(nextSteer), encodeControlItems(nextFollow)); err != nil {
			q.recordPersistErr(err)
			return err
		}
	}
	q.mu.Lock()
	q.steer = nextSteer
	q.followUp = nextFollow
	q.lastPersistErr = ""
	q.mu.Unlock()
	return nil
}

func filterControlItems(items []ControlItem, drop func(ControlItem) bool) ([]ControlItem, bool) {
	out := make([]ControlItem, 0, len(items))
	for _, it := range items {
		if !drop(it) {
			out = append(out, it)
		}
	}
	return out, len(out) != len(items)
}

// ClaimSteerCtx durably marks pending steering items as claimed by owner and
// returns them without removing them. Ack them once the transcript holding
// them is checkpointed.
func (q *ControlQueue) ClaimSteerCtx(ctx context.Context, owner ControlOwner, mode ...DeliveryMode) ([]ControlItem, error) {
	return q.claimCtx(ctx, false, owner, mode...)
}

// ClaimFollowUpCtx durably marks pending follow-up items as claimed by owner
// and returns them without removing them.
func (q *ControlQueue) ClaimFollowUpCtx(ctx context.Context, owner ControlOwner, mode ...DeliveryMode) ([]ControlItem, error) {
	return q.claimCtx(ctx, true, owner, mode...)
}

// claimable reports whether owner may take it: items bound to another branch
// are never taken, and items this run already claimed are in flight. A claim
// left by another run on the same branch is stale (that run died before ack).
func claimable(it ControlItem, owner ControlOwner) bool {
	if owner.BranchID != "" && it.BranchID != "" && it.BranchID != owner.BranchID {
		return false
	}
	return !it.Claimed || it.RunID != owner.RunID
}

func (q *ControlQueue) claimCtx(ctx context.Context, followUp bool, owner ControlOwner, mode ...DeliveryMode) ([]ControlItem, error) {
	if q == nil {
		return nil, nil
	}
	owner.BranchID = strings.TrimSpace(owner.BranchID)
	owner.RunID = strings.TrimSpace(owner.RunID)
	q.storeMu.Lock()
	defer q.storeMu.Unlock()

	q.mu.Lock()
	m := q.steerMode
	if followUp {
		m = q.followUpMode
	}
	if len(mode) > 0 && mode[0] != "" {
		m = mode[0]
	}
	store := q.store
	nextSteer := append([]ControlItem(nil), q.steer...)
	nextFollow := append([]ControlItem(nil), q.followUp...)
	q.mu.Unlock()

	target := nextSteer
	if followUp {
		target = nextFollow
	}
	var claimed []ControlItem
	for i := range target {
		if !claimable(target[i], owner) {
			continue
		}
		target[i].Claimed = true
		if owner.BranchID != "" {
			target[i].BranchID = owner.BranchID
		}
		target[i].RunID = owner.RunID
		claimed = append(claimed, target[i])
		if m == DeliveryOneAtATime {
			break
		}
	}
	if len(claimed) == 0 {
		return nil, nil
	}
	if store != nil {
		if err := saveControlStore(ctx, store, encodeControlItems(nextSteer), encodeControlItems(nextFollow)); err != nil {
			q.recordPersistErr(err)
			return nil, err
		}
	}
	q.mu.Lock()
	q.steer = nextSteer
	q.followUp = nextFollow
	q.lastPersistErr = ""
	q.mu.Unlock()
	return claimed, nil
}

// DrainSteer removes and returns pending steering messages according to mode
// (or the queue's configured default when mode is empty).
func (q *ControlQueue) DrainSteer(mode ...DeliveryMode) []string {
	out, _ := q.DrainSteerCtx(context.Background(), mode...)
	return out
}

// DrainSteerCtx durably removes and returns pending steering messages.
func (q *ControlQueue) DrainSteerCtx(ctx context.Context, mode ...DeliveryMode) ([]string, error) {
	if q == nil {
		return nil, nil
	}
	q.storeMu.Lock()
	defer q.storeMu.Unlock()

	q.mu.Lock()
	if len(q.steer) == 0 {
		q.mu.Unlock()
		return nil, nil
	}
	m := q.steerMode
	if len(mode) > 0 && mode[0] != "" {
		m = mode[0]
	}
	store := q.store
	curSteer := append([]ControlItem(nil), q.steer...)
	curFollow := append([]ControlItem(nil), q.followUp...)
	q.mu.Unlock()

	drained, remain := splitControlItems(curSteer, m)
	if store != nil {
		if err := saveControlStore(ctx, store, encodeControlItems(remain), encodeControlItems(curFollow)); err != nil {
			q.recordPersistErr(err)
			return nil, err
		}
	}
	q.mu.Lock()
	q.steer = remain
	q.lastPersistErr = ""
	q.mu.Unlock()
	return controlItemTexts(drained), nil
}

// DrainFollowUp removes and returns pending follow-up messages according to mode
// (or the queue's configured default when mode is empty).
func (q *ControlQueue) DrainFollowUp(mode ...DeliveryMode) []string {
	out, _ := q.DrainFollowUpCtx(context.Background(), mode...)
	return out
}

// DrainFollowUpCtx durably removes and returns pending follow-up messages.
func (q *ControlQueue) DrainFollowUpCtx(ctx context.Context, mode ...DeliveryMode) ([]string, error) {
	items, err := q.DrainFollowUpItemsCtx(ctx, mode...)
	if err != nil {
		return nil, err
	}
	return controlItemTexts(items), nil
}

// DrainFollowUpItemsCtx durably removes and returns pending follow-up ControlItems.
func (q *ControlQueue) DrainFollowUpItemsCtx(ctx context.Context, mode ...DeliveryMode) ([]ControlItem, error) {
	if q == nil {
		return nil, nil
	}
	q.storeMu.Lock()
	defer q.storeMu.Unlock()

	q.mu.Lock()
	if len(q.followUp) == 0 {
		q.mu.Unlock()
		return nil, nil
	}
	m := q.followUpMode
	if len(mode) > 0 && mode[0] != "" {
		m = mode[0]
	}
	store := q.store
	curSteer := append([]ControlItem(nil), q.steer...)
	curFollow := append([]ControlItem(nil), q.followUp...)
	q.mu.Unlock()

	drained, remain := splitControlItems(curFollow, m)
	if store != nil {
		if err := saveControlStore(ctx, store, encodeControlItems(curSteer), encodeControlItems(remain)); err != nil {
			q.recordPersistErr(err)
			return nil, err
		}
	}
	q.mu.Lock()
	q.followUp = remain
	q.lastPersistErr = ""
	q.mu.Unlock()
	return drained, nil
}

func splitControlItems(items []ControlItem, mode DeliveryMode) (drained, remain []ControlItem) {
	if len(items) == 0 {
		return nil, nil
	}
	if mode == DeliveryOneAtATime {
		return []ControlItem{items[0]}, append([]ControlItem(nil), items[1:]...)
	}
	return append([]ControlItem(nil), items...), nil
}

// Pending returns current (steerCount, followUpCount).
func (q *ControlQueue) Pending() (int, int) {
	if q == nil {
		return 0, 0
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	return len(q.steer), len(q.followUp)
}

// Snapshot returns a point-in-time copy of running status and queued inputs.
func (q *ControlQueue) Snapshot() ControlSnapshot {
	if q == nil {
		return ControlSnapshot{}
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	return ControlSnapshot{
		Running:         q.running,
		PendingSteer:    controlItemTexts(q.steer),
		PendingFollowUp: controlItemTexts(q.followUp),
		SteerItems:      append([]ControlItem(nil), q.steer...),
		FollowUpItems:   append([]ControlItem(nil), q.followUp...),
		AbortReason:     q.abortReason,
		PersistErrors:   q.persistErrors,
		LastPersistErr:  q.lastPersistErr,
	}
}

// Clear empties both steer and follow-up queues.
func (q *ControlQueue) Clear() {
	_ = q.ClearCtx(context.Background())
}

// ClearCtx durably empties both steer and follow-up queues, returning any
// persistence error without falsely discarding in-memory items when DB delete fails.
func (q *ControlQueue) ClearCtx(ctx context.Context) error {
	if q == nil {
		return nil
	}
	q.storeMu.Lock()
	defer q.storeMu.Unlock()

	q.mu.Lock()
	store := q.store
	q.mu.Unlock()

	if store != nil {
		if err := saveControlStore(ctx, store, nil, nil); err != nil {
			q.recordPersistErr(err)
			return err
		}
	}
	q.mu.Lock()
	q.steer = nil
	q.followUp = nil
	q.lastPersistErr = ""
	q.mu.Unlock()
	return nil
}

// ClearSteer empties only the steer queue.
func (q *ControlQueue) ClearSteer() {
	_ = q.ClearSteerCtx(context.Background())
}

// ClearSteerCtx durably empties only the steer queue.
func (q *ControlQueue) ClearSteerCtx(ctx context.Context) error {
	if q == nil {
		return nil
	}
	q.storeMu.Lock()
	defer q.storeMu.Unlock()

	q.mu.Lock()
	store := q.store
	curFollow := append([]ControlItem(nil), q.followUp...)
	if len(q.steer) == 0 {
		q.mu.Unlock()
		return nil
	}
	q.mu.Unlock()

	if store != nil {
		if err := saveControlStore(ctx, store, nil, encodeControlItems(curFollow)); err != nil {
			q.recordPersistErr(err)
			return err
		}
	}
	q.mu.Lock()
	q.steer = nil
	q.lastPersistErr = ""
	q.mu.Unlock()
	return nil
}

// ClearFollowUp empties only the follow-up queue.
func (q *ControlQueue) ClearFollowUp() {
	_ = q.ClearFollowUpCtx(context.Background())
}

// ClearFollowUpCtx durably empties only the follow-up queue.
func (q *ControlQueue) ClearFollowUpCtx(ctx context.Context) error {
	if q == nil {
		return nil
	}
	q.storeMu.Lock()
	defer q.storeMu.Unlock()

	q.mu.Lock()
	store := q.store
	curSteer := append([]ControlItem(nil), q.steer...)
	if len(q.followUp) == 0 {
		q.mu.Unlock()
		return nil
	}
	q.mu.Unlock()

	if store != nil {
		if err := saveControlStore(ctx, store, encodeControlItems(curSteer), nil); err != nil {
			q.recordPersistErr(err)
			return err
		}
	}
	q.mu.Lock()
	q.followUp = nil
	q.lastPersistErr = ""
	q.mu.Unlock()
	return nil
}

// Abort cancels the currently bound run (if any) and returns true if an active
// run was signaled.
func (q *ControlQueue) Abort(reason string) bool {
	if q == nil {
		return false
	}
	reason = strings.TrimSpace(reason)
	q.mu.Lock()
	q.abortReason = reason
	cancel := q.cancel
	running := q.running
	if running && cancel == nil {
		q.abortPending = true
	}
	q.mu.Unlock()
	if cancel != nil {
		cause := error(ErrAborted)
		if reason != "" {
			cause = &abortError{reason: reason}
		}
		cancel(cause)
		return true
	}
	return running
}

// IsRunning reports whether a run is currently attached to this queue.
func (q *ControlQueue) IsRunning() bool {
	if q == nil {
		return false
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	return q.running
}

// BindContext attaches a cancellable child context to the queue for one run's
// lifetime and returns (derivedCtx, release). Calling Abort signals derivedCtx.
func (q *ControlQueue) BindContext(parent context.Context) (context.Context, func()) {
	if q == nil {
		return parent, func() {}
	}
	if parent == nil {
		parent = context.Background()
	}
	ctx, cancel := context.WithCancelCause(parent)
	q.mu.Lock()
	prevCancel := q.cancel
	prevRunning := q.running
	q.cancel = cancel
	q.running = true
	pendingAbort := q.abortPending
	reason := q.abortReason
	q.abortPending = false
	if !pendingAbort {
		q.abortReason = ""
	}
	q.mu.Unlock()
	if pendingAbort {
		cause := error(ErrAborted)
		if reason != "" {
			cause = &abortError{reason: reason}
		}
		cancel(cause)
	}
	var once sync.Once
	return ctx, func() {
		once.Do(func() {
			cancel(nil)
			q.mu.Lock()
			q.cancel = prevCancel
			q.running = prevRunning
			q.mu.Unlock()
		})
	}
}

type abortError struct{ reason string }

func (e *abortError) Error() string { return ErrAborted.Error() + ": " + e.reason }
func (e *abortError) Unwrap() error { return ErrAborted }
