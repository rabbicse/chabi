package webauthn

import "github.com/rabbicse/chabi/src/internal/server"

// Extension provides the WebAuthn verifier to a Chabi binary.
func Extension() server.Extension {
	return server.Extension{Name: "webauthn", WebAuthn: New()}
}
