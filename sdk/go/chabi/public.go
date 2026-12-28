package chabi

import (
	"context"
	"errors"
)

// PublicClient is the client of a public application, one that runs on a user's device and
// so cannot keep a secret: a command line tool, a desktop program. It says which application
// it is by its client ID alone, and signs a user in with the authorization code flow and
// PKCE (the S256 method of RFC 7636) or with Login.
//
// It can be used by several goroutines at once. It keeps no tokens: Session does.
type PublicClient struct{ *authAPI }

// NewPublicClient makes a client. It calls nothing yet.
func NewPublicClient(config ClientConfig) (*PublicClient, error) {
	api, err := newAuthAPI(config)
	if err != nil {
		return nil, err
	}
	// The whole of it: no header and no secret.
	api.identify = func() (map[string]string, string) { return map[string]string{"client_id": api.clientID}, "" }
	api.checkBody = func(text []byte) error {
		if namesClientSecret(text) {
			return errors.New("chabi: the public client does not send a client secret: one belongs on a server, never in a program that runs on a user's device")
		}
		return nil
	}
	return &PublicClient{api}, nil
}

// SignInWithPKCE is Authorize and ExchangeCode in one call, with a PKCE pair of its own that
// never leaves it: PKCE in the request must be empty.
//
// The error is ErrMFARequired when the user has MFA: call it again with MFA in place of
// Credentials. After a wrong code (CodeInvalidMFACode) the same token can be tried again
// with another code. A failure after a code was accepted, in the exchange for example, means
// starting again with Credentials. The token of a new device is lost then, although Chabi has
// recorded the device, and remembers it when RememberDevice was set: the user does the second
// step again and has one device more in the list. An application that tracks devices should
// call Authorize, keep Authorization.Device, and then call ExchangeCode.
func (c *PublicClient) SignInWithPKCE(ctx context.Context, r AuthorizeRequest) (*Tokens, error) {
	if r.PKCE.Verifier.Reveal() != "" || r.PKCE.Challenge != "" || r.PKCE.Method != "" {
		return nil, errors.New("chabi: SignInWithPKCE makes its own PKCE pair; leave AuthorizeRequest.PKCE empty")
	}
	r.PKCE = NewPKCE()
	authorization, err := c.Authorize(ctx, r)
	if err != nil {
		return nil, err
	}
	tokens, err := c.ExchangeCode(ctx, CodeExchange{Code: authorization.Code, RedirectURI: r.RedirectURI, Verifier: r.PKCE.Verifier})
	if err != nil {
		return nil, err
	}
	// Chabi names the device in the authorization and not with the tokens, and shows the
	// token of a new one only once: without this it would be lost here.
	if tokens.Device == nil {
		tokens.Device = authorization.Device
	}
	return tokens, nil
}

// Session makes a session that refreshes and signs out with this client. Its clock is the
// client's when SessionConfig.Now is not set.
func (c *PublicClient) Session(config SessionConfig) (*Session, error) {
	if config.Now == nil {
		config.Now = c.now
	}
	return NewSession(c, config)
}
