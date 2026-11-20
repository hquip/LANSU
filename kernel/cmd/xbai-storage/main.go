package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"
	"xbai/transcript"
)

func main() {
	if e := run(); e != nil {
		fmt.Fprintln(os.Stderr, e)
		os.Exit(1)
	}
}
func run() error {
	if len(os.Args) < 2 {
		return fmt.Errorf("usage: xbai-storage repair|prune --root CHILD_TRANSCRIPT_DIR [--apply]")
	}
	fs := flag.NewFlagSet("storage", flag.ContinueOnError)
	root := fs.String("root", "", "private child transcript store")
	id := fs.String("session", "", "session ID for repair")
	parent := fs.String("parent", "", "expected parent ID for repair")
	apply := fs.Bool("apply", false, "apply the repair/cleanup (default: preview)")
	days := fs.Int("ttl-days", 0, "completed independent transcript retention")
	quota := fs.Int64("max-mb", 0, "transcript quota MiB")
	keep := fs.String("keep", "", "comma-separated protected IDs")
	if e := fs.Parse(os.Args[2:]); e != nil {
		return e
	}
	if *root == "" {
		return fmt.Errorf("--root is required")
	}
	if *days < 0 || *days > 36500 || *quota < 0 {
		return fmt.Errorf("invalid retention policy")
	}
	s := transcript.NewStore(*root)
	var result any
	var e error
	switch os.Args[1] {
	case "repair":
		result, e = s.RepairTail(*id, *parent, *apply)
	case "prune":
		if *days == 0 && *quota == 0 {
			return fmt.Errorf("prune requires --ttl-days or --max-mb")
		}
		result, e = s.Prune(transcript.RetentionPolicy{TTL: time.Duration(*days) * 24 * time.Hour, MaxBytes: *quota << 20, KeepIDs: strings.Split(*keep, ",")}, *apply)
	default:
		return fmt.Errorf("unknown storage action")
	}
	if e != nil {
		return e
	}
	return json.NewEncoder(os.Stdout).Encode(result)
}
