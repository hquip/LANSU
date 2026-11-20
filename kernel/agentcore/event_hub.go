package agentcore

import "sync"

var globalEventHub = newEventHub()

type eventHub struct {
	mu   sync.Mutex
	subs map[string]map[chan Event]struct{}
	all  map[chan Event]struct{}
}

func newEventHub() *eventHub {
	return &eventHub{subs: map[string]map[chan Event]struct{}{}, all: map[chan Event]struct{}{}}
}

func SubscribeEvents(threadID string) (chan Event, func()) {
	return globalEventHub.subscribe(safeID(threadID))
}

func SubscribeAllEvents() (chan Event, func()) {
	return globalEventHub.subscribe("")
}

func publishEvent(ev Event) {
	globalEventHub.publish(ev)
}

func (h *eventHub) subscribe(threadID string) (chan Event, func()) {
	ch := make(chan Event, 128)
	var unsubscribe sync.Once
	h.mu.Lock()
	if threadID == "" {
		h.all[ch] = struct{}{}
	} else {
		if h.subs[threadID] == nil {
			h.subs[threadID] = map[chan Event]struct{}{}
		}
		h.subs[threadID][ch] = struct{}{}
	}
	h.mu.Unlock()
	return ch, func() {
		unsubscribe.Do(func() {
			h.mu.Lock()
			if threadID == "" {
				delete(h.all, ch)
			} else if set := h.subs[threadID]; set != nil {
				delete(set, ch)
				if len(set) == 0 {
					delete(h.subs, threadID)
				}
			}
			close(ch)
			h.mu.Unlock()
		})
	}
}

func (h *eventHub) publish(ev Event) {
	h.mu.Lock()
	for ch := range h.all {
		select {
		case ch <- ev:
		default:
		}
	}
	for ch := range h.subs[safeID(ev.ThreadID)] {
		select {
		case ch <- ev:
		default:
		}
	}
	h.mu.Unlock()
}
