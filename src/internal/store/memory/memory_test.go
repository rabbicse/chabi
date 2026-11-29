package memory_test

import (
	"testing"

	"github.com/rabbicse/keyora/src/internal/store"
	"github.com/rabbicse/keyora/src/internal/store/memory"
	"github.com/rabbicse/keyora/src/internal/store/storetest"
)

func TestConformance(t *testing.T) {
	storetest.Run(t, func(*testing.T) store.Store { return memory.New() })
}
