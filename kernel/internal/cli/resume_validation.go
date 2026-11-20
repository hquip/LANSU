package cliapp

import "io"

type ResumeValidationOptions struct {
	Workspace, Config, Session, Profile, Approval string
	Provider, Model, BaseURL, APIKey              string
}

// ValidateRunResume performs the same local configuration/session validation as
// run, without loading instructions, skills, MCP transports or a model. Hosts
// use it before accepting a draft; run and Engine.Run still enforce restoration
// again when executing, so passing this preflight never permits a fresh fallback.
func ValidateRunResume(p ResumeValidationOptions) error {
	a := &App{Out: io.Discard, Err: io.Discard}
	f := &flags{cwd: p.Workspace, config: p.Config, sessionID: p.Session, profile: p.Profile, approval: p.Approval, provider: p.Provider, model: p.Model, baseURL: p.BaseURL, apiKey: p.APIKey, requireResume: true, noMCP: true, noSkills: true}
	st, err := a.loadState(f, false)
	if err != nil {
		return err
	}
	if st.mcp != nil {
		defer st.mcp.Close()
	}
	_, err = prepareRunResume(st, f, "")
	return err
}
