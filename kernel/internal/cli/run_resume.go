package cliapp

import (
	"errors"
	"fmt"
	"path/filepath"
	"strings"

	xbai "xbai/agentcore"
	pentestplan "xbai/plan"
)

func prepareRunResume(st *state, f *flags, resumeID string) (string, error) {
	resumeID = strings.TrimSpace(resumeID)
	if st == nil || f == nil {
		return resumeID, nil
	}
	if f.requireResume {
		sessionID := strings.TrimSpace(f.sessionID)
		if sessionID == "" {
			return "", errors.New("required resume session is missing")
		}
		if resumeID != "" && resumeID != sessionID {
			return "", errors.New("required resume session does not match requested session")
		}
		resumeID = sessionID
	}
	if resumeID == "" && strings.TrimSpace(f.sessionID) != "" && sessionExists(st, f.sessionID) {
		// An explicit --session pointing at an existing thread is the same
		// continuation operation as `resume`; restore its security boundary
		// before choosing tools or deciding whether the strict Gate applies.
		resumeID = strings.TrimSpace(f.sessionID)
	}
	if resumeID == "" {
		return "", nil
	}
	if err := xbai.ValidateSessionID(resumeID); err != nil {
		return "", err
	}
	if !sessionExists(st, resumeID) {
		return "", fmt.Errorf("session %q not found; use `x-bai sessions` to list saved sessions", resumeID)
	}
	session, sessionErr := xbai.LoadSession(st.sessionDir, resumeID)
	if sessionErr != nil {
		return "", fmt.Errorf("load resumed session %q: %w", resumeID, sessionErr)
	}
	if session.Purpose == "penetration_test" {
		if _, err := pentestplan.NewStore(filepath.Join(st.dataDir, "pentest_plans")).Load(resumeID); err != nil {
			return "", fmt.Errorf("resumed penetration-test session %q has no valid coverage plan: %w", resumeID, err)
		}
	}
	if err := restorePentestResume(st, f, resumeID); err != nil {
		return "", err
	}
	if session.Purpose == "security_code_audit" {
		f.codeAuditMode = true
		f.profile = xbai.CLIProfilePentest
		st.cfg.Runtime.ToolProfile = xbai.CLIProfilePentest
	}
	return resumeID, nil
}
