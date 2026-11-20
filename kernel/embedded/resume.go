package embedded

import "xbai/internal/cli"

// ValidateResume checks the exact workspace/config archive used by Run. It does
// not call a model, load skills or initialize MCP. RequireResume must also be set
// on the subsequent Run to enforce restoration after this preflight.
func ValidateResume(p Params) error {
	return cliapp.ValidateRunResume(cliapp.ResumeValidationOptions{Workspace: p.Workspace, Config: p.Config, Session: p.Session, Profile: p.Profile, Approval: p.Approval, Provider: p.Provider, Model: p.Model, BaseURL: p.BaseURL, APIKey: p.APIKey})
}
