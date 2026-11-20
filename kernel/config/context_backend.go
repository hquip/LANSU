package config

// ArchivedContext selects xbai range archives; "noa" is a persisted legacy alias.
func ArchivedContext(name string) bool { return name == "adaptive" || name == "noa" }
