package chabi

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log/slog"
	"strings"
	"testing"
	"time"
)

// holder and hider are an application's own structs with an SDK value inside. fmt calls
// the value's methods in the first and cannot in the second.
type holder struct{ Value any }
type hider struct{ value any }

// printed is v in every form fmt and log/slog give it, by the name of the form.
func printed(v any) map[string]string {
	forms := map[string]string{}
	for _, verb := range []string{"%v", "%+v", "%#v", "%q", "%s", "%x", "%X", "% x", "%d"} {
		forms[verb] = fmt.Sprintf(verb, v)
	}
	var text, encoded bytes.Buffer
	slog.New(slog.NewTextHandler(&text, nil)).Info("m", "value", v)
	slog.New(slog.NewJSONHandler(&encoded, nil)).Info("m", "value", v)
	forms["slog text"], forms["slog JSON"] = text.String(), encoded.String()
	return forms
}

// noMarker checks that none of the markers is in text: as it is, or as the bytes that fmt
// writes for a []byte or for a verb such as %x.
func noMarker(t *testing.T, where, text string, markers ...string) {
	t.Helper()
	for _, marker := range markers {
		b := []byte(marker)
		for _, form := range []string{
			marker,
			fmt.Sprintf("%x", b), fmt.Sprintf("%X", b), fmt.Sprintf("% x", b),
			strings.Trim(fmt.Sprintf("%d", b), "[]"),
			strings.TrimSuffix(strings.TrimPrefix(fmt.Sprintf("%#v", b), "[]byte{"), "}"),
		} {
			if strings.Contains(text, form) {
				t.Errorf("%s: %s is in %s", where, marker, text)
				break
			}
		}
	}
}

// secretBearing are the values of the SDK that hold a secret, each secret marked with
// "MARKER". Every type that gets a secret has a line here.
func secretBearing() map[string]any {
	device := Device{ID: "device-1", Token: "DEVICE-MARKER"}
	tokens := Tokens{
		AccessToken: "ACCESS-MARKER", TokenType: "Bearer", ExpiresIn: 15 * time.Minute, ExpiresAt: time.Unix(1_800_000_000, 0),
		RefreshToken: "REFRESH-MARKER", RefreshExpiresIn: 720 * time.Hour, SessionID: "session-1", Scope: "openid",
		IDToken: "ID-MARKER", Device: &device, User: &User{ID: "user-1"}, Raw: json.RawMessage(`{"access_token":"RAW-MARKER"}`),
	}
	authorization := Authorization{
		Code: "CODE-MARKER", State: "STATE-MARKER", RedirectURI: "https://app.example.com/cb",
		RedirectTo: "https://app.example.com/cb?code=CODE-MARKER", Issuer: "https://id.example.com", ExpiresIn: time.Minute,
		Device: &device, Raw: json.RawMessage(`{"code":"RAW-MARKER"}`),
	}
	return map[string]any{
		"Device": device, "*Device": &device,
		"Tokens": tokens, "*Tokens": &tokens,
		"Authorization": authorization, "*Authorization": &authorization,
	}
}

func TestNoValuePrintsASecret(t *testing.T) {
	for name, v := range secretBearing() {
		for form, text := range printed(v) {
			noMarker(t, name+", "+form, text, "MARKER")
		}
		for form, text := range printed(holder{v}) {
			// slog's JSON handler writes a struct with json.Marshal, which does write the
			// tokens: a backend that seals them into its own storage needs that.
			if form != "slog JSON" {
				noMarker(t, name+" in an exported field, "+form, text, "MARKER")
			}
		}
		// fmt cannot call a method of what is in an unexported field. A pointer, which is
		// how the SDK returns its results, is printed as an address there, except by %s and
		// %q: fmt follows it to say that the verb is wrong. The doc comment of Tokens says so.
		if strings.HasPrefix(name, "*") {
			for form, text := range printed(hider{v}) {
				if form != "%s" && form != "%q" {
					noMarker(t, name+" in an unexported field, "+form, text, "MARKER")
				}
			}
		}
	}

	// What is left is of use in a log.
	tokens := secretBearing()["*Tokens"]
	for form, text := range map[string]string{"%v": fmt.Sprintf("%v", tokens), "slog JSON": printed(tokens)["slog JSON"]} {
		if !strings.Contains(text, "session-1") {
			t.Errorf("%s does not name the session: %s", form, text)
		}
	}
	// A nil result can be printed.
	if got := fmt.Sprintf("%v", (*Tokens)(nil)); got != "<nil>" {
		t.Errorf("a nil *Tokens prints as %q", got)
	}
}

func TestTokensCanBeStoredAsJSON(t *testing.T) {
	tokens := secretBearing()["Tokens"].(Tokens)
	encoded, err := json.Marshal(&tokens)
	if err != nil {
		t.Fatal(err)
	}
	var back Tokens
	if err := json.Unmarshal(encoded, &back); err != nil {
		t.Fatal(err)
	}
	if back.AccessToken != tokens.AccessToken || back.RefreshToken != tokens.RefreshToken || !back.ExpiresAt.Equal(tokens.ExpiresAt) ||
		back.ExpiresIn != tokens.ExpiresIn || back.Device.Token != tokens.Device.Token || string(back.Raw) != string(tokens.Raw) {
		t.Error("the tokens did not survive json.Marshal and json.Unmarshal")
	}
}
