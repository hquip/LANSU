package dex

import "fmt"

// ParseError reports malformed data encountered by the lazy DEX accessors.
// Their existing signatures do not return errors, so callers must recover this
// error at their operation boundary. The scan package does this for each unit.
type ParseError struct {
	Offset int
	Detail string
}

func (e *ParseError) Error() string {
	return fmt.Sprintf("dex: malformed data at offset %#x: %s", e.Offset, e.Detail)
}

func malformed(off int, detail string) *ParseError {
	return &ParseError{Offset: off, Detail: detail}
}
