package permission

import (
	"context"
	"fmt"
	"sync"
)

type PlanApprover func(context.Context, string) (bool, error)

// Planning is session-local and shared with children. Approval only changes
// the read-only stage; it never modifies scope, active authorization or policy.
type Planning struct {
	mu       sync.RWMutex
	readonly bool
	Approve  PlanApprover
	persist  func(bool) error
}

func NewPlanning(start bool, approve PlanApprover) *Planning {
	return &Planning{readonly: start, Approve: approve}
}
func (p *Planning) InPlan() bool {
	if p == nil {
		return false
	}
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.readonly
}
func (p *Planning) Enter() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.persist != nil {
		if err := p.persist(true); err != nil {
			return err
		}
	}
	p.readonly = true
	return nil
}
func (p *Planning) Exit(ctx context.Context, plan string) error {
	if !p.InPlan() {
		return fmt.Errorf("not in planning mode")
	}
	if p.Approve == nil {
		return fmt.Errorf("explicit plan approval handler is required")
	}
	approved, err := p.Approve(ctx, plan)
	if err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if !approved {
		return fmt.Errorf("execution plan was not approved")
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.persist != nil {
		if err := p.persist(false); err != nil {
			return err
		}
	}
	p.readonly = false
	return nil
}
func (p *Planning) Check(effects Effects, active bool) error {
	if p.InPlan() && (active || !IsReadOnly(effects)) {
		return fmt.Errorf("planning mode permits passive read-only tools; approve the plan before execution")
	}
	return nil
}
