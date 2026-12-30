package webhook

import (
	"net/netip"

	"github.com/rabbicse/chabi/src/internal/netguard"
)

// Public reports whether the server may call a. The address table is
// netguard's, shared with every other request to an address someone else chose.
func Public(a netip.Addr) bool { return netguard.Public(a) }
