package cachetest_test

import (
	"testing"

	"github.com/rabbicse/chabi/src/internal/cache/cachetest"
)

func TestMemoryConformance(t *testing.T) { cachetest.Run(t, cachetest.NewMemory()) }
