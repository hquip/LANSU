package selfupdate

import (
	"os"
	"testing"
)

func TestMain(m *testing.M) { Repo = "test-owner/lansu"; os.Exit(m.Run()) }
