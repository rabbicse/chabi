//go:build live

package live

import (
	"errors"
	"io/fs"
	"net"
	"net/url"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/rabbicse/chabi/sdk/go/chabi"
)

// environment is a running Chabi and the applications in it.
type environment struct {
	url, issuer, jwksURL      string
	clientID, otherClientID   string
	pkceClientID              string
	pkceRedirect, webRedirect string
	insecure                  bool

	secret     chabi.Secret // of app
	adminKey   chabi.Secret
	app, other *chabi.ConfidentialClient
}

// settings are those of examples/.env, as examples/setup.sh writes it, with the CHABI_*
// variables of the process on top, also an empty one. A setting that is missing fails the
// test: there is no skip here, which would look like a pass.
func settings(t *testing.T) environment {
	t.Helper()
	const file = "../../../examples/.env"
	values := map[string]string{}
	text, err := os.ReadFile(file)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		t.Fatal(err)
	}
	for _, line := range slices.Concat(strings.Split(string(text), "\n"), os.Environ()) {
		name, value, found := strings.Cut(strings.TrimSpace(line), "=")
		if found && strings.HasPrefix(name, "CHABI_") {
			values[name] = value
		}
	}
	get := func(name string) string {
		if values[name] == "" {
			t.Fatalf("%s is not set: start Chabi and run examples/setup.sh, which writes %s", name, file)
		}
		return values[name]
	}
	e := environment{
		url: strings.TrimRight(get("CHABI_URL"), "/"), issuer: values["CHABI_ISSUER"],
		clientID: get("CHABI_CLIENT_ID"), otherClientID: get("CHABI_OTHER_CLIENT_ID"), pkceClientID: get("CHABI_PKCE_CLIENT_ID"),
		pkceRedirect: get("CHABI_PKCE_REDIRECT_URI"), webRedirect: get("CHABI_VERIFY_REDIRECT_URI"),
	}
	if e.issuer == "" {
		e.issuer = e.url
	}
	e.jwksURL = e.url + "/.well-known/jwks.json"
	at, err := url.Parse(e.url)
	if err != nil {
		t.Fatal("CHABI_URL is not a URL")
	}
	e.insecure = at.Hostname() != "localhost" && !net.ParseIP(at.Hostname()).IsLoopback()
	e.secret = chabi.NewSecret(get("CHABI_CLIENT_SECRET"))
	e.adminKey = chabi.NewSecret(get("CHABI_ADMIN_KEY"))
	e.app = e.confidential(t, e.clientID, e.secret)
	e.other = e.confidential(t, e.otherClientID, chabi.NewSecret(get("CHABI_OTHER_CLIENT_SECRET")))
	return e
}

func (e environment) config(clientID string) chabi.ClientConfig {
	return chabi.ClientConfig{BaseURL: e.url, Issuer: e.issuer, ClientID: clientID, AllowInsecureHTTP: e.insecure}
}

func (e environment) confidential(t *testing.T, clientID string, secret chabi.Secret) *chabi.ConfidentialClient {
	t.Helper()
	return must(chabi.NewConfidentialClient(e.config(clientID), secret))(t)
}

// verifier accepts the tokens of one application.
func (e environment) verifier(t *testing.T, clientID string) *chabi.Verifier {
	t.Helper()
	return must(chabi.NewVerifier(chabi.VerifierConfig{
		Issuer: e.issuer, Audience: []string{clientID}, JWKSURL: e.jwksURL, AllowInsecureHTTP: e.insecure,
	}))(t)
}

func must[T any](result T, err error) func(*testing.T) T {
	return func(t *testing.T) T {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		return result
	}
}
