package actions

import (
	"os"
	"testing"

	"github.com/AxeForging/aigate/internal/testhome"
)

func TestMain(m *testing.M) { os.Exit(testhome.Main(m, nil)) }
