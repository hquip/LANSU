package hook

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"time"

	"lansu/captureengine/internal/model"
)

const sessionHistoryLimit = 128

func copySession(s *Session) *Session {
	if s == nil {
		return nil
	}
	out := *s
	out.Hooks = append([]string(nil), s.Hooks...)
	out.cancel = nil
	out.done = nil
	out.stopRequested = false
	return &out
}

// Session includes a bounded terminal history so an async load/attach failure
// cannot vanish between two wx status polls.
func (m *Manager) Session(id string) (*Session, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if s := m.sessions[id]; s != nil {
		return copySession(s), true
	}
	if s := m.history[id]; s != nil {
		return copySession(s), true
	}
	return nil, false
}

func (m *Manager) History() []*Session {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]*Session, 0, len(m.historyOrder))
	for _, id := range m.historyOrder {
		if s := m.history[id]; s != nil {
			out = append(out, copySession(s))
		}
	}
	return out
}

func (m *Manager) observe(id string, dm driverMsg) {
	m.mu.Lock()
	s := m.sessions[id]
	if s == nil {
		m.mu.Unlock()
		return
	}
	if dm.Redirected > s.Redirected {
		s.Redirected = dm.Redirected
	}
	if len(dm.Hooks) > 0 {
		s.Hooks = append([]string(nil), dm.Hooks...)
	} else if len(dm.Hooked) > 0 {
		s.Hooks = append([]string(nil), dm.Hooked...)
	}
	switch dm.Event {
	case "loaded":
		s.DriverLoaded = true
	case "ready":
		s.AgentReady = true
	case "error":
		s.Error = boundedDiagnostic(dm.Msg)
		s.Ready = false
		s.State = "error"
	case "wxredirect":
		switch dm.Stage {
		case "ready":
			s.AgentReady = true
		case "error":
			s.Error = boundedDiagnostic(dm.Msg)
			s.Ready = false
			s.State = "error"
		case "diagnostic":
			s.Diagnostic = boundedDiagnostic(dm.Msg)
		}
	}
	if !s.stopRequested && s.Error == "" {
		s.Ready = s.DriverLoaded && s.AgentReady
		if s.Ready {
			s.State = "ready"
		} else if s.DriverLoaded {
			s.State = "loaded"
		}
	}
	pid := s.PID
	m.mu.Unlock()
	if dm.Event == "wxredirect" && m.st != nil {
		m.st.Publish(model.Event{Source: model.SourceHook, Kind: "wxredirect_" + nonEmpty(dm.Stage, "message"), Data: map[string]any{"session": id, "pid": pid, "message": dm.Msg, "redirected": dm.Redirected}})
	}
}

// CallRPC invokes an exported function of a loaded agent through the driver's
// stdin channel. Detaching a Frida session leaves in-process state alone, so
// anything reversible (a pointer patch, a hook) must be undone through here
// while the session is still alive.
func (m *Manager) CallRPC(sid, method string, args []any) (json.RawMessage, error) {
	m.mu.Lock()
	sess := m.sessions[sid]
	var w io.Writer
	if sess != nil {
		w = sess.stdin
	}
	m.mu.Unlock()
	if sess == nil {
		return nil, fmt.Errorf("session %s not found", sid)
	}
	if w == nil {
		return nil, fmt.Errorf("session %s has no command channel", sid)
	}
	if args == nil {
		args = []any{}
	}

	m.rpcMu.Lock()
	m.rpcSeq++
	id := m.rpcSeq
	wait := make(chan rpcReply, 1)
	if m.rpcWait == nil {
		m.rpcWait = map[int]chan rpcReply{}
	}
	m.rpcWait[id] = wait
	m.rpcMu.Unlock()
	defer func() {
		m.rpcMu.Lock()
		delete(m.rpcWait, id)
		m.rpcMu.Unlock()
	}()

	payload, err := json.Marshal(map[string]any{"id": id, "method": method, "args": args})
	if err != nil {
		return nil, err
	}
	if _, err := w.Write(append(payload, '\n')); err != nil {
		return nil, fmt.Errorf("write rpc %s: %w", method, err)
	}

	select {
	case reply := <-wait:
		if !reply.OK {
			return nil, fmt.Errorf("%s", nonEmpty(reply.Msg, "agent rpc failed"))
		}
		return reply.Result, nil
	case <-time.After(10 * time.Second):
		return nil, fmt.Errorf("rpc %s timed out", method)
	}
}

// resolveRPC hands a driver reply to the goroutine blocked in CallRPC.
func (m *Manager) resolveRPC(id int, reply rpcReply) {
	if id == 0 {
		return
	}
	m.rpcMu.Lock()
	ch := m.rpcWait[id]
	m.rpcMu.Unlock()
	if ch == nil {
		return
	}
	select {
	case ch <- reply:
	default:
	}
}

func boundedDiagnostic(value string) string {	value = strings.TrimSpace(value)
	if len(value) > 4096 {
		return value[len(value)-4096:]
	}
	return value
}

func (m *Manager) pumpStderr(id string, r io.Reader) {
	scan := bufio.NewScanner(r)
	scan.Buffer(make([]byte, 0, 4096), 64<<10)
	for scan.Scan() {
		m.mu.Lock()
		if s := m.sessions[id]; s != nil {
			s.Diagnostic = boundedDiagnostic(s.Diagnostic + "\n" + scan.Text())
		}
		m.mu.Unlock()
	}
}

func (m *Manager) finish(id string, exitErr error) {
	m.mu.Lock()
	s := m.sessions[id]
	if s == nil {
		m.mu.Unlock()
		return
	}
	if s.Error != "" {
		s.State = "error"
	} else if s.stopRequested {
		s.State = "stopped"
	} else {
		s.State = "error"
		if exitErr != nil {
			s.Error = "hook driver exited: " + exitErr.Error()
		} else {
			s.Error = "hook driver exited without a requested detach"
		}
		if !s.Ready {
			s.Error += " (agent was not ready)"
		}
		if s.Diagnostic != "" {
			s.Error = boundedDiagnostic(s.Error + ": " + s.Diagnostic)
		}
	}
	s.Ready = false
	s.Ended = time.Now().UTC()
	if m.history == nil {
		m.history = map[string]*Session{}
	}
	m.history[id] = copySession(s)
	m.historyOrder = append(m.historyOrder, id)
	for len(m.historyOrder) > sessionHistoryLimit {
		delete(m.history, m.historyOrder[0])
		m.historyOrder = m.historyOrder[1:]
	}
	delete(m.sessions, id)
	m.mu.Unlock()
}

func waitSessions(sessions []*Session, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for _, s := range sessions {
		if s.done == nil {
			continue
		}
		remaining := time.Until(deadline)
		if remaining <= 0 {
			return fmt.Errorf("timed out waiting for this manager's hook drivers to exit")
		}
		timer := time.NewTimer(remaining)
		select {
		case <-s.done:
			timer.Stop()
		case <-timer.C:
			return fmt.Errorf("timed out waiting for hook driver %s", s.ID)
		}
	}
	return nil
}

func (m *Manager) stopAll(closeManager bool) error {
	m.launchMu.Lock()
	defer m.launchMu.Unlock()
	m.mu.Lock()
	if closeManager {
		m.closed = true
	}
	sessions := make([]*Session, 0, len(m.sessions))
	for _, s := range m.sessions {
		s.stopRequested = true
		s.Ready = false
		s.State = "stopping"
		sessions = append(sessions, s)
	}
	// A worker can have recorded its terminal session while still publishing
	// its final event/removing only its own temp directory. Close waits for it.
	for id, done := range m.workers {
		if m.sessions[id] == nil {
			sessions = append(sessions, &Session{ID: id, done: done})
		}
	}
	m.mu.Unlock()
	for _, s := range sessions {
		if s.cancel != nil {
			s.cancel()
		}
	}
	return waitSessions(sessions, 5*time.Second)
}

func (m *Manager) DetachAll() error { return m.stopAll(false) }
func (m *Manager) StopAll() error   { return m.DetachAll() }
func (m *Manager) Close() error     { return m.stopAll(true) }

// CLI console messages are JSON-lines too. Do not rely on Frida's human REPL
// "message: {...}" formatting to infer script load or readiness.
const cliMessageShim = `(function(){
 var alphabet='ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
 send=function(payload,data){
  var ev=payload&&typeof payload==='object'?payload:{event:'message',msg:String(payload)};
  if(data){var a=new Uint8Array(data),b='';for(var i=0;i<a.length;i+=3){var x=a[i],y=i+1<a.length?a[i+1]:0,z=i+2<a.length?a[i+2]:0;b+=alphabet[x>>2]+alphabet[((x&3)<<4)|(y>>4)]+(i+1<a.length?alphabet[((y&15)<<2)|(z>>6)]:'=')+(i+2<a.length?alphabet[z&63]:'=');}ev.data_b64=b;}
  console.log(JSON.stringify(ev));
 };
})();
`
