package chabi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// holder and hider are an application's own structs with an SDK value inside. fmt calls
// the value's methods in the first and cannot in the second.
type holder struct{ Value any }
type hider struct{ value any }

// The same with fields of the types themselves, which fmt treats differently from an any.
type typedHolder struct {
	Secret         Secret
	SecretPtr      *Secret
	Tokens         Tokens
	TokensPtr      *Tokens
	Device         Device
	DevicePtr      *Device
	Authorization  Authorization
	List           []Tokens
	ByName         map[string]*Tokens
	SecretsByName  map[string]Secret
	Authorizations []*Authorization
}
type typedHider struct {
	secret         Secret
	secretPtr      *Secret
	tokens         Tokens
	tokensPtr      *Tokens
	device         Device
	devicePtr      *Device
	authorization  Authorization
	list           []Tokens
	byName         map[string]*Tokens
	secretsByName  map[string]Secret
	authorizations []*Authorization
}

// allVerbs are every letter as a verb, plain and with each flag. Those that fmt does not
// know matter as much as the others: it prints the value to say so.
var allVerbs = func() (verbs []string) {
	for _, flag := range []string{"", "+", "#", " ", "0", "-", "40", ".3"} {
		for c := 'A'; c <= 'z'; c++ {
			if c <= 'Z' || c >= 'a' {
				verbs = append(verbs, "%"+flag+string(c))
			}
		}
	}
	return append(verbs, "%!")
}()

// usualVerbs are enough for an error, which is text by the time it is printed.
var usualVerbs = []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%X", "% x", "%d", "%p", "%t", "%w"}

// printed is v in every form fmt and log/slog give it, by the name of the form.
func printed(v any) map[string]string { return printedWith(v, allVerbs) }

func printedWith(v any, verbs []string) map[string]string {
	forms := map[string]string{}
	for _, verb := range verbs {
		forms[verb] = fmt.Sprintf(verb, v)
		forms["Errorf "+verb] = fmt.Errorf(verb, v).Error() // the one that knows %w
	}
	forms["Sprint"] = fmt.Sprint(v)
	var text, encoded bytes.Buffer
	// Without a time, whose digits could be those of a marker.
	record := slog.NewRecord(time.Time{}, slog.LevelInfo, "m", 0)
	record.Add("value", v)
	slog.NewTextHandler(&text, nil).Handle(context.Background(), record)
	slog.NewJSONHandler(&encoded, nil).Handle(context.Background(), record)
	forms["slog text"], forms[slogJSON] = text.String(), encoded.String()
	return forms
}

const slogJSON = "slog JSON"

// formsOf is a marker as it is and as fmt writes its bytes. It is kept: a test asks often.
func formsOf(marker string) []string {
	if forms, found := markerForms.Load(marker); found {
		return forms.([]string)
	}
	b := []byte(marker)
	forms := []string{
		marker,
		fmt.Sprintf("%x", b), fmt.Sprintf("%X", b), fmt.Sprintf("% x", b), fmt.Sprintf("% X", b),
		strings.Trim(fmt.Sprintf("%d", b), "[]"),
		strings.Trim(fmt.Sprintf("%o", b), "[]"),
		strings.Trim(fmt.Sprintf("%b", b), "[]"),
		strings.TrimSuffix(strings.TrimPrefix(fmt.Sprintf("%#v", b), "[]byte{"), "}"),
	}
	markerForms.Store(marker, forms)
	return forms
}

var markerForms sync.Map

// noMarker checks that none of the markers is in text: as it is, or as the bytes that fmt
// writes for a []byte or for a verb such as %x.
func noMarker(t *testing.T, where, text string, markers ...string) {
	t.Helper()
	for _, marker := range markers {
		for _, form := range formsOf(marker) {
			if strings.Contains(text, form) {
				t.Errorf("%s: %s is in %.200s", where, marker, text)
				break
			}
		}
	}
}

// secretBearing are the values of the SDK that hold a secret, each secret marked with
// "MARKER". Every type that gets a secret has a line here.
func secretBearing() map[string]any {
	secret := NewSecret("SECRET-MARKER")
	device := Device{ID: "device-1", Token: NewSecret("DEVICE-MARKER")}
	tokens := Tokens{
		AccessToken: NewSecret("ACCESS-MARKER"), TokenType: "Bearer", ExpiresIn: 15 * time.Minute, ExpiresAt: time.Unix(1_800_000_000, 0),
		RefreshToken: NewSecret("REFRESH-MARKER"), RefreshExpiresIn: 720 * time.Hour, SessionID: "session-1", Scope: "openid",
		IDToken: NewSecret("ID-MARKER"), Device: &device, User: &User{ID: "user-1"}, Raw: NewSecret(`{"access_token":"RAW-MARKER"}`),
	}
	authorization := Authorization{
		Code: NewSecret("CODE-MARKER"), State: NewSecret("STATE-MARKER"), RedirectURI: "https://app.example.com/cb",
		RedirectTo: NewSecret("https://app.example.com/cb?code=CODE-MARKER"), Issuer: "https://id.example.com", ExpiresIn: time.Minute,
		Device: &device, Raw: NewSecret(`{"code":"RAW-MARKER"}`),
	}
	pkce := PKCE{Verifier: NewSecret("VERIFIER-MARKER"), Challenge: "challenge-1", Method: "S256"}
	store := NewMemoryStore()
	if err := store.Save(context.Background(), NewSecret("STORED-MARKER")); err != nil {
		panic(err)
	}
	registration := Registration{Email: "ada@example.com", Password: NewSecret("PASSWORD-MARKER"), Name: "Ada"}
	sent := SentInvitation{Invitation: Invitation{ID: "invitation-1"}, Token: NewSecret("INVITATION-MARKER"), Raw: NewSecret(`{"token":"RAW-MARKER"}`)}
	acceptance := InvitationAcceptance{Token: NewSecret("INVITATION-MARKER"), Password: NewSecret("PASSWORD-MARKER"), Name: new("Ada")}
	credentials := Credentials{Email: "ada@example.com", Password: NewSecret("PASSWORD-MARKER"), DeviceToken: NewSecret("DEVICE-MARKER")}
	step := MFAStep{Token: NewSecret("MFA-MARKER"), Code: NewSecret("CODE-MARKER"), DeviceToken: NewSecret("DEVICE-MARKER")}
	authorize := AuthorizeRequest{RedirectURI: "https://app.example.com/cb", PKCE: pkce, Credentials: &credentials, MFA: &step, Nonce: "nonce-1"}
	exchange := CodeExchange{Code: NewSecret("CODE-MARKER"), RedirectURI: "https://app.example.com/cb", Verifier: NewSecret("VERIFIER-MARKER")}
	options := RequestOptions{Body: map[string]any{"password": NewSecret("PASSWORD-MARKER")}, Bearer: NewSecret("ACCESS-MARKER")}
	session, err := NewSession(emptyAPI{}, SessionConfig{Store: store})
	if err == nil {
		err = session.Adopt(context.Background(), &tokens)
	}
	if err != nil {
		panic(err)
	}
	session.leftover = NewSecret("LEFTOVER-MARKER")
	client, err := NewConfidentialClient(ClientConfig{BaseURL: "https://id.example.com", ClientID: "app"}, NewSecret("CLIENT-MARKER"))
	if err != nil {
		panic(err)
	}
	gate, err := NewRefreshGate(func(context.Context, Secret) (*Tokens, error) { return &tokens, nil }, RefreshGateConfig{})
	if err == nil {
		_, err = gate.Refresh(context.Background(), NewSecret("OLD-MARKER"), "session-1")
	}
	if err != nil {
		panic(err)
	}
	gate.Forget("") // waits for its lock: %w prints the fields, whatever the type says
	return map[string]any{
		"ConfidentialClient": *client, "*ConfidentialClient": client,
		"Secret": secret, "*Secret": &secret,
		"Device": device, "*Device": &device,
		"Tokens": tokens, "*Tokens": &tokens,
		"Authorization": authorization, "*Authorization": &authorization,
		"PKCE": pkce, "*PKCE": &pkce, "TokenStore": store, "*Session": session, "*RefreshGate": gate,
		"Registration": registration, "*Registration": &registration, "Credentials": credentials, "*Credentials": &credentials,
		"SentInvitation": sent, "*SentInvitation": &sent, "InvitationAcceptance": acceptance, "*InvitationAcceptance": &acceptance,
		"MFAStep": step, "*MFAStep": &step, "AuthorizeRequest": authorize, "*AuthorizeRequest": &authorize,
		"CodeExchange": exchange, "*CodeExchange": &exchange, "RequestOptions": options, "*RequestOptions": &options,
	}
}

func TestNoValuePrintsASecret(t *testing.T) {
	values := secretBearing()
	secret, device := values["Secret"].(Secret), values["Device"].(Device)
	tokens, authorization := values["Tokens"].(Tokens), values["Authorization"].(Authorization)
	for name, v := range values {
		for form, text := range printed(v) {
			noMarker(t, name+", "+form, text, "MARKER")
		}
	}
	containers := map[string]any{
		"[]Secret": []Secret{secret}, "*[]Secret": &[]Secret{secret}, "[1]*Secret": [1]*Secret{&secret},
		"map of Secret": map[string]Secret{"k": secret}, "map of *Secret": map[string]*Secret{"k": &secret},
		"[]Tokens": []Tokens{tokens}, "[]*Tokens": []*Tokens{&tokens},
		"map of Tokens": map[string]Tokens{"k": tokens}, "map of *Tokens": map[string]*Tokens{"k": &tokens},
		"typed exported fields": typedHolder{
			secret, &secret, tokens, &tokens, device, &device, authorization, []Tokens{tokens},
			map[string]*Tokens{"k": &tokens}, map[string]Secret{"k": secret}, []*Authorization{&authorization},
		},
		"typed unexported fields": typedHider{
			secret, &secret, tokens, &tokens, device, &device, authorization, []Tokens{tokens},
			map[string]*Tokens{"k": &tokens}, map[string]Secret{"k": secret}, []*Authorization{&authorization},
		},
	}
	for name, v := range values {
		containers[name+" in an exported field"] = holder{v}
		containers[name+" in an unexported field"] = hider{v}
		containers[name+" in an unexported field of a pointer"] = &hider{v}
		containers[name+" two structs down"] = hider{holder{v}}
	}
	for name, v := range containers {
		for form, text := range printed(v) {
			if form != slogJSON { // see TestSlogsJSONHandlerWritesWhatJSONMarshalDoes
				noMarker(t, name+", "+form, text, "MARKER")
			}
		}
	}

	// Errors that wrap one of them, whichever verb was used for it.
	for name, v := range values {
		for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%w", "%p", "%d", "%t"} {
			inner := fmt.Errorf("sign-in: "+verb, v)
			for _, err := range []error{inner, fmt.Errorf("outer: %w", inner), errors.Join(inner, errors.New("x"))} {
				for form, text := range printedWith(err, usualVerbs) {
					noMarker(t, name+" in an error by "+verb+", "+form, text, "MARKER")
				}
			}
		}
	}

	// What is left is of use in a log.
	for form, text := range map[string]string{"%v": fmt.Sprintf("%v", &tokens), slogJSON: printed(&tokens)[slogJSON]} {
		if !strings.Contains(text, "session-1") {
			t.Errorf("%s does not name the session: %s", form, text)
		}
	}
}

// A known limit, stated in the comments of Secret and Tokens: slog's JSON handler writes a
// struct, slice or map with json.Marshal, which writes the secrets, because a token store
// needs that. slog asks only the value it was given for a LogValue.
func TestSlogsJSONHandlerWritesWhatJSONMarshalDoes(t *testing.T) {
	values := secretBearing()
	tokens := values["*Tokens"].(*Tokens)
	for name, v := range map[string]any{
		"a struct": holder{tokens}, "a slice": []*Tokens{tokens}, "a map": map[string]*Tokens{"k": tokens}, "a struct with a Secret": holder{values["Secret"]},
	} {
		if text := printed(v)[slogJSON]; !strings.Contains(text, "MARKER") {
			t.Errorf("%s: the limit is gone; correct the comments: %s", name, text)
		}
	}
	// What the comments advise.
	noMarker(t, "the value itself", printed(tokens)[slogJSON], "MARKER")
}

func TestNilAndZeroValuesArePrintedSafely(t *testing.T) {
	var none Secret
	if none.Reveal() != "" || NewSecret("").Reveal() != "" {
		t.Error("an empty Secret is not empty")
	}
	for name, v := range map[string]any{
		"a zero Secret": none, "a nil *Secret": (*Secret)(nil), "zero Tokens": Tokens{}, "a nil *Tokens": (*Tokens)(nil),
		"a nil *Device": (*Device)(nil), "a nil *Authorization": (*Authorization)(nil), "a nil *Error": (*Error)(nil),
		"a nil *PKCE": (*PKCE)(nil), "a zero PKCE": PKCE{}, "a nil *Credentials": (*Credentials)(nil), "zero RequestOptions": RequestOptions{},
		"a nil *Session": (*Session)(nil), "a nil *RefreshGate": (*RefreshGate)(nil),
	} {
		forms := printed(v)
		if forms["%v"] == "" || forms["slog text"] == "" {
			t.Errorf("%s prints as nothing", name)
		}
		if name == "a nil *Error" && (strings.Contains(forms["slog text"], "panicked") || strings.Contains(forms[slogJSON], "panicked")) {
			t.Errorf("%s: LogValue panicked", name)
		}
	}
	if got := fmt.Sprintf("%v", (*Tokens)(nil)); got != "<nil>" {
		t.Errorf("a nil *Tokens prints as %q", got)
	}
}

func TestASecretIsRevealedOnlyOnRequest(t *testing.T) {
	s := NewSecret("SECRET-MARKER")
	if s.Reveal() != "SECRET-MARKER" {
		t.Error("Reveal does not give the value")
	}
	for name, text := range map[string]string{
		"String": s.String(), "GoString": s.GoString(), "LogValue": s.LogValue().String(), "%v": fmt.Sprintf("%v", s), "%q": fmt.Sprintf("%q", s),
		"%d": fmt.Sprintf("%d", s), "a zero one": fmt.Sprintf("%s", Secret{}),
	} {
		if text != redacted {
			t.Errorf("%s gives %q, want the fixed text", name, text)
		}
	}
}

func TestASecretInJSON(t *testing.T) {
	type store struct {
		S Secret  `json:"s"`
		P *Secret `json:"p"`
	}
	for _, value := range []string{"", "plain", `quotes " and \ and <&>`, "\u00e9\n"} {
		s := NewSecret(value)
		encoded, err := json.Marshal(store{s, &s})
		if err != nil {
			t.Fatal(err)
		}
		plain, _ := json.Marshal(map[string]string{"s": value, "p": value})
		var a, b any
		json.Unmarshal(encoded, &a)
		json.Unmarshal(plain, &b)
		if fmt.Sprint(a) != fmt.Sprint(b) {
			t.Errorf("a Secret is not written as a JSON string: %q", value)
		}
		var back store
		if err := json.Unmarshal(encoded, &back); err != nil || back.S.Reveal() != value || back.P.Reveal() != value {
			t.Errorf("%q did not survive the round trip: %v", value, err)
		}
	}
	// Reading into one leaves its copies alone.
	first := NewSecret("first")
	second := first
	if err := json.Unmarshal([]byte(`"second"`), &second); err != nil || first.Reveal() != "first" || second.Reveal() != "second" {
		t.Error("reading into a copy changed the first")
	}
	// null is no value, as in a string field of a struct that is read anew.
	if err := json.Unmarshal([]byte("null"), &second); err != nil || second.Reveal() != "" {
		t.Errorf("null gave a value, or %v", err)
	}
	for _, text := range []string{"7", `{"x":"MARKER"}`, `["MARKER"]`, "true"} {
		if err := json.Unmarshal([]byte(text), new(Secret)); err == nil {
			t.Errorf("%s was read as a Secret", text)
		} else {
			noMarker(t, text, err.Error(), "MARKER")
		}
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
	if back.AccessToken.Reveal() != "ACCESS-MARKER" || back.RefreshToken.Reveal() != "REFRESH-MARKER" || back.IDToken.Reveal() != "ID-MARKER" ||
		!back.ExpiresAt.Equal(tokens.ExpiresAt) || back.ExpiresIn != tokens.ExpiresIn || back.Device.Token.Reveal() != "DEVICE-MARKER" ||
		back.Raw.Reveal() != tokens.Raw.Reveal() {
		t.Error("the tokens did not survive json.Marshal and json.Unmarshal")
	}
}

// A body is the application's own value, and its passwords may be plain strings. fmt does
// not ask RequestOptions for %w and %p; their comment says so.
func TestTheBodyOfRequestOptionsIsNotPrinted(t *testing.T) {
	options := RequestOptions{Body: map[string]string{"password": "BODY-MARKER"}}
	verbs := slices.DeleteFunc(slices.Clone(allVerbs), func(verb string) bool { return strings.HasSuffix(verb, "w") || strings.HasSuffix(verb, "p") })
	for name, v := range map[string]any{"RequestOptions": options, "*RequestOptions": &options} {
		for form, text := range printedWith(v, verbs) {
			noMarker(t, name+", "+form, text, "MARKER")
		}
	}
	noMarker(t, "in an exported field", fmt.Sprintf("%+v", holder{options}), "MARKER")
}
