package research

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"regexp"
)

var envName = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,127}$`)

func RunHelper(ctx context.Context, mode string, input io.Reader, output io.Writer) error {
	decoder := json.NewDecoder(io.LimitReader(input, (1<<20)+1))
	decoder.UseNumber()
	decoder.DisallowUnknownFields()
	if mode == "sign" {
		var args struct {
			Mode      string         `json:"mode"`
			Params    map[string]any `json:"params"`
			Body      string         `json:"body"`
			Timestamp string         `json:"timestamp"`
			Nonce     string         `json:"nonce"`
			SecretEnv string         `json:"secret_env"`
		}
		if err := decoder.Decode(&args); err != nil {
			return errors.New("invalid signing vector")
		}
		if args.SecretEnv == "" {
			args.SecretEnv = "LANSU_SIGNING_KEY"
		}
		if !envName.MatchString(args.SecretEnv) {
			return errors.New("invalid secret environment reference")
		}
		if len(args.SecretEnv) < 14 || args.SecretEnv[:14] != "LANSU_SIGNING_" {
			return errors.New("signing keys must use an explicit LANSU_SIGNING_ environment reference")
		}
		key, ok := os.LookupEnv(args.SecretEnv)
		if !ok || key == "" {
			return errors.New("signing key environment reference is unavailable")
		}
		var result SignatureResult
		var err error
		switch args.Mode {
		case "md5":
			result, err = SignSuffixExample(args.Params, key)
		case "hmac":
			result = SignHMACExample(args.Body, key, args.Timestamp, args.Nonce)
		default:
			return errors.New("mode must explicitly select md5 or hmac example")
		}
		if err != nil {
			return err
		}
		return json.NewEncoder(output).Encode(result)
	}
	if mode == "race-fixture" {
		var args FixtureRequest
		if decoder.Decode(&args) != nil {
			return errors.New("invalid loopback fixture")
		}
		result, err := RunLocalFixture(ctx, args)
		if err != nil {
			return err
		}
		return json.NewEncoder(output).Encode(result)
	}
	return errors.New("choose sign or race-fixture")
}
