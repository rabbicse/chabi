package opaque

import (
	"github.com/rabbicse/chabi/src/internal/pake"
	"github.com/rabbicse/chabi/src/internal/server"
)

// Extension provides the password-proof server to a Chabi binary.
func Extension() server.Extension {
	return server.Extension{Name: "opaque", OPAQUE: pake.Factory(New)}
}
