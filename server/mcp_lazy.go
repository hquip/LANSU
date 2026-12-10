package server

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"lansu/db"
	"xbai/llm"
	"xbai/permission"
	"xbai/scope"
	actool "xbai/tool"
)

const lazyMCPDialTimeout = 45 * time.Second

// lazyMCPServer defers spawning/connecting an MCP server until one of its tools
// is actually discovered (SearchExtraTools) or invoked (ExecuteExtraTool/Call),
// or warmed up asynchronously when its gating Skill is loaded.
type lazyMCPServer struct {
	cfg  *db.MCPServer
	dial func(context.Context, *db.MCPServer) (mcpClient, error)

	lifeCtx    context.Context
	lifeCancel context.CancelFunc

	mu         sync.Mutex
	closed     bool
	connected  bool
	connecting chan struct{}
	client     mcpClient
	tools      map[string]actool.Tool
}

func newLazyMCPServer(cfg *db.MCPServer, dial func(context.Context, *db.MCPServer) (mcpClient, error)) *lazyMCPServer {
	if dial == nil {
		dial = connectMCP
	}
	lifeCtx, lifeCancel := context.WithCancel(context.Background())
	return &lazyMCPServer{
		cfg:        cfg,
		dial:       dial,
		lifeCtx:    lifeCtx,
		lifeCancel: lifeCancel,
	}
}

// Warmup kicks off a non-blocking background connection so a skill-gated MCP
// server is already ready by the time the model calls SearchExtraTools or runs
// a tool on the next turn.
func (s *lazyMCPServer) Warmup() {
	s.mu.Lock()
	if s.closed || s.connected || s.connecting != nil {
		s.mu.Unlock()
		return
	}
	s.mu.Unlock()
	go func() {
		ctx, cancel := context.WithTimeout(s.lifeCtx, lazyMCPDialTimeout)
		defer cancel()
		_ = s.ensureConnected(ctx)
	}()
}

func (s *lazyMCPServer) ensureConnected(ctx context.Context) error {
	for {
		s.mu.Lock()
		if s.closed {
			s.mu.Unlock()
			return errors.New("mcp server closed")
		}
		if s.connected {
			s.mu.Unlock()
			return nil
		}
		if s.connecting != nil {
			ch := s.connecting
			s.mu.Unlock()
			select {
			case <-ch:
				continue
			case <-ctx.Done():
				return ctx.Err()
			}
		}
		ch := make(chan struct{})
		s.connecting = ch
		s.mu.Unlock()

		dialCtx, cancel := context.WithTimeout(ctx, lazyMCPDialTimeout)
		cl, err := s.dial(dialCtx, s.cfg)
		var ts []actool.Tool
		if err == nil {
			ts, err = cl.Tools(dialCtx)
			if err != nil {
				_ = cl.Close()
				cl = nil
			}
		}
		cancel()

		s.mu.Lock()
		s.connecting = nil
		if s.closed {
			close(ch)
			s.mu.Unlock()
			if cl != nil {
				_ = cl.Close()
			}
			return errors.New("mcp server closed")
		}
		if err != nil {
			close(ch)
			s.mu.Unlock()
			return fmt.Errorf("lazy mcp %s connect: %w", s.cfg.Name, err)
		}
		toolMap := make(map[string]actool.Tool, len(ts))
		for _, t := range ts {
			toolMap[t.Spec().Name] = t
		}
		s.client = cl
		s.tools = toolMap
		s.connected = true
		close(ch)
		s.mu.Unlock()
		return nil
	}
}

func (s *lazyMCPServer) liveTool(name string) actool.Tool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.connected {
		return nil
	}
	return s.tools[name]
}

func (s *lazyMCPServer) resolveTool(ctx context.Context, name string) (actool.Tool, error) {
	if err := s.ensureConnected(ctx); err != nil {
		return nil, err
	}
	s.mu.Lock()
	t := s.tools[name]
	s.mu.Unlock()
	if t == nil {
		return nil, fmt.Errorf("mcp tool %q not exported by server %q", name, s.cfg.Name)
	}
	return t, nil
}

func (s *lazyMCPServer) Close() error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	s.lifeCancel()
	cl := s.client
	s.client = nil
	s.mu.Unlock()
	if cl != nil {
		return cl.Close()
	}
	return nil
}

// lazyMCPTool exposes a cached MCP tool's name and description without spawning
// the backing MCP process until ResolveSpec or Call is actually needed.
type lazyMCPTool struct {
	srv  *lazyMCPServer
	name string
	desc string
}

var (
	_ actool.Tool         = (*lazyMCPTool)(nil)
	_ actool.LazySpecTool = (*lazyMCPTool)(nil)
)

func (t *lazyMCPTool) Spec() llm.ToolSpec {
	if live := t.srv.liveTool(t.name); live != nil {
		return live.Spec()
	}
	return llm.ToolSpec{
		Name:        t.name,
		Description: t.desc,
		Parameters:  map[string]any{"type": "object"},
	}
}

func (t *lazyMCPTool) ResolveSpec(ctx context.Context) (llm.ToolSpec, error) {
	live, err := t.srv.resolveTool(ctx, t.name)
	if err != nil {
		return llm.ToolSpec{}, err
	}
	return live.Spec(), nil
}

func (*lazyMCPTool) Active() bool { return false }

func (t *lazyMCPTool) EffectsFor(args string) permission.Effects {
	if live := t.srv.liveTool(t.name); live != nil {
		return actool.ToolEffects(live, args)
	}
	return permission.Effects{permission.EffectUnknown}
}

func (t *lazyMCPTool) IsConcurrencySafe(args string) bool {
	if live := t.srv.liveTool(t.name); live != nil {
		return actool.ConcurrencySafe(live, args)
	}
	return false
}

func (t *lazyMCPTool) Inspect(ctx context.Context, args string, pc permission.PolicyContext) permission.CheckResult {
	if live := t.srv.liveTool(t.name); live != nil {
		return actool.Inspect(ctx, live, args, pc)
	}
	return permission.Permit()
}

func (t *lazyMCPTool) Call(ctx context.Context, args string, sc scope.Scope) (string, error) {
	live, err := t.srv.resolveTool(ctx, t.name)
	if err != nil {
		return "", err
	}
	return live.Call(ctx, args, sc)
}
