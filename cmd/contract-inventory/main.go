package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"

	"lansu/recon/contract"
)

func main() {
	if err := run(os.Args[1:], os.Stdin, os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(args []string, stdin io.Reader, stdout io.Writer) error {
	flags := flag.NewFlagSet("contract-inventory", flag.ContinueOnError)
	format := flags.String("format", "", "openapi, swagger, graphql, postman, wsdl or js (structured documents auto-detect)")
	location := flags.String("graphql-location", "", "declared GraphQL transport location (not fetched)")
	summary := flags.Bool("summary", false, "only show the count and up to five endpoints")
	if err := flags.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return nil
		}
		return err
	}
	if flags.NArg() > 1 {
		return fmt.Errorf("expected at most one local file; use - or no file for stdin")
	}
	input := stdin
	if file := flags.Arg(0); file != "" && file != "-" {
		f, err := os.Open(file)
		if err != nil {
			return err
		}
		defer f.Close()
		input = f
	}
	data, err := io.ReadAll(io.LimitReader(input, contract.MaxInputBytes+1))
	if err != nil {
		return err
	}
	endpoints, err := contract.Parse(data, contract.Format(*format), *location)
	if err != nil {
		return err
	}
	if !*summary {
		return json.NewEncoder(stdout).Encode(endpoints)
	}
	type entry struct {
		Method string `json:"method"`
		Path   string `json:"path"`
		Base   string `json:"base,omitempty"`
	}
	result := struct {
		Count   int     `json:"count"`
		Preview []entry `json:"preview"`
	}{len(endpoints), make([]entry, 0, 5)}
	for _, ep := range endpoints[:min(len(endpoints), 5)] {
		result.Preview = append(result.Preview, entry{ep.Method, ep.Path, ep.Base})
	}
	return json.NewEncoder(stdout).Encode(result)
}
