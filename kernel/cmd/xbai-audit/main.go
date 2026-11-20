package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"time"
	"xbai/audit"
)

func main() {
	if e := run(); e != nil {
		fmt.Fprintln(os.Stderr, e)
		os.Exit(1)
	}
}
func run() error {
	root := flag.String("root", ".", "source workspace (never executes source)")
	output := flag.String("output", "audit-report.json", "JSON findings path")
	sarif := flag.String("sarif-out", "", "optional SARIF 2.1.0 export")
	input := flag.String("import-sarif", "", "local SARIF file to normalize")
	flag.Parse()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	var r audit.Report
	var e error
	if *input != "" {
		f, err := os.Open(*input)
		if err != nil {
			return err
		}
		st, err := f.Stat()
		f.Close()
		if err != nil {
			return err
		}
		if st.Size() > 8<<20 {
			return fmt.Errorf("SARIF input exceeds 8 MiB")
		}
		b, err := os.ReadFile(*input)
		if err != nil {
			return err
		}
		r, e = audit.ImportSARIF(*root, b)
	} else {
		r, e = audit.Scan(ctx, *root)
	}
	if e != nil {
		return e
	}
	b, e := json.MarshalIndent(r, "", "  ")
	if e != nil {
		return e
	}
	if e = os.WriteFile(*output, b, 0600); e != nil {
		return e
	}
	if *sarif != "" {
		b, e = audit.ExportSARIF(r)
		if e != nil {
			return e
		}
		if e = os.WriteFile(*sarif, b, 0600); e != nil {
			return e
		}
	}
	fmt.Printf("files=%d suspected=%d report=%s\n", r.Files, len(r.Findings), *output)
	return nil
}
