package service_test

import (
	"encoding/json"
	"reflect"
	"testing"
	"time"

	"github.com/rabbicse/chabi/src/internal/service"
)

func TestIntrospectionCarriesTheStandardFields(t *testing.T) {
	w := newWorld(t, nil)
	w.register("ada@example.com")
	user := w.login("ada@example.com")
	machine, err := w.Svc.ClientCredentials(ctx, w.app, meta)
	must(t, err)

	for name, access := range map[string]string{
		"user_token":               user.AccessToken,
		"client_credentials_token": machine.AccessToken,
	} {
		t.Run(name, func(t *testing.T) {
			c := w.claims(access)
			in, err := w.Svc.Introspect(ctx, w.app, access)
			must(t, err)
			if !in.Active {
				t.Fatalf("introspection: %+v", in)
			}
			if !reflect.DeepEqual(in.Audience, []string{w.app.ClientID}) {
				t.Errorf("aud = %#v, want [%q]", in.Audience, w.app.ClientID)
			}
			if in.IssuedAt == 0 || in.NotBefore != in.IssuedAt {
				t.Errorf("nbf = %d, iat = %d", in.NotBefore, in.IssuedAt)
			}
			if in.TokenID == "" || in.TokenID != c.ID {
				t.Errorf("jti = %q, want %q", in.TokenID, c.ID)
			}
			if in.TokenType != "Bearer" {
				t.Errorf("token_type = %q, want Bearer", in.TokenType)
			}

			// aud is an array on the wire, even with one audience.
			raw, err := json.Marshal(in)
			must(t, err)
			var wire struct {
				Aud       []string `json:"aud"`
				Nbf       int64    `json:"nbf"`
				Jti       string   `json:"jti"`
				TokenType string   `json:"token_type"`
			}
			must(t, json.Unmarshal(raw, &wire))
			if !reflect.DeepEqual(wire.Aud, []string{w.app.ClientID}) || wire.Nbf != in.NotBefore || wire.Jti != c.ID || wire.TokenType != "Bearer" {
				t.Errorf("wire answer: %s", raw)
			}
		})
	}
}

// An inactive answer says nothing but "inactive": the added fields must not
// leak a token type or an empty audience into it.
func TestInactiveIntrospectionIsEmpty(t *testing.T) {
	cases := map[string]func(t *testing.T, w *world, tok *service.Tokens) (asker *world, token string){
		"revoked_session": func(t *testing.T, w *world, tok *service.Tokens) (*world, string) {
			must(t, w.Svc.Logout(ctx, w.app, tok.RefreshToken, meta))
			return w, tok.AccessToken
		},
		"another_tenant": func(t *testing.T, w *world, tok *service.Tokens) (*world, string) {
			_, app, secret := w.newTenant("globex")
			other := *w
			other.app, other.secret = app, secret
			return &other, tok.AccessToken
		},
		"expired": func(t *testing.T, w *world, tok *service.Tokens) (*world, string) {
			w.Clock.Advance(time.Duration(w.app.AccessTokenTTL)*time.Second + time.Minute)
			return w, tok.AccessToken
		},
		"garbage": func(t *testing.T, w *world, tok *service.Tokens) (*world, string) {
			return w, "not a token"
		},
	}
	for name, setup := range cases {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t, nil)
			w.register("ada@example.com")
			tok := w.login("ada@example.com")
			// The token is active before the case makes it inactive.
			in, err := w.Svc.Introspect(ctx, w.app, tok.AccessToken)
			must(t, err)
			if !in.Active {
				t.Fatalf("fresh token is not active: %+v", in)
			}

			asker, token := setup(t, w, tok)
			in, err = w.Svc.Introspect(ctx, asker.app, token)
			must(t, err)
			if !reflect.DeepEqual(*in, service.Introspection{}) {
				t.Errorf("inactive answer carries values: %+v", *in)
			}
			raw, err := json.Marshal(in)
			must(t, err)
			if string(raw) != `{"active":false}` {
				t.Errorf("inactive answer = %s, want {\"active\":false}", raw)
			}
		})
	}
}
