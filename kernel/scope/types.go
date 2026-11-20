package scope

// Scope carries optional network authorization information for tools that
// operate on remote targets. Coding tools use the workspace policy instead.
type Scope struct {
	AllowedDomains  []string `json:"allowed_domains,omitempty" yaml:"allowed_domains,omitempty"`
	AllowedURLs     []string `json:"allowed_urls,omitempty" yaml:"allowed_urls,omitempty"`
	ExcludedTargets []string `json:"excluded_targets,omitempty" yaml:"excluded_targets,omitempty"`
	ActiveAllowed   bool     `json:"active_allowed" yaml:"active_allowed"`
}

// Task contains the model-routing context needed by the reusable engine.
type Task struct {
	ID       string   `json:"id,omitempty"`
	Input    string   `json:"input,omitempty"`
	Question string   `json:"question,omitempty"`
	Stages   []string `json:"stages,omitempty"`
}
