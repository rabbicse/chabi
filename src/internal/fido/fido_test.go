package fido_test

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/rabbicse/chabi/src/internal/fido"
)

func TestReportedDiscoverable(t *testing.T) {
	for _, c := range []struct {
		response     string
		rk, reported bool
	}{
		{`{"clientExtensionResults":{"credProps":{"rk":false}}}`, false, true},
		{`{"clientExtensionResults":{"credProps":{"rk":true}}}`, true, true},
		{`{}`, false, false},
		{`{"clientExtensionResults":{}}`, false, false},
		{`{"clientExtensionResults":{"credProps":{}}}`, false, false},
		{`{"clientExtensionResults":{"credProps":{"rk":null}}}`, false, false},
		{`{"clientExtensionResults":{"credProps":{"rk":"false"}}}`, false, false},
		{`{"clientExtensionResults":{"credProps":{"rk":true}}`, false, false},
		{``, false, false},
	} {
		if rk, reported := fido.ReportedDiscoverable([]byte(c.response)); rk != c.rk || reported != c.reported {
			t.Errorf("%q: got (%v, %v), want (%v, %v)", c.response, rk, reported, c.rk, c.reported)
		}
	}
}

// Security key (MFA) options set no extensions, so their JSON must not grow
// the member passkey options use.
func TestCreationOptionsExtensions(t *testing.T) {
	var o fido.CreationOptions
	b, err := json.Marshal(o)
	if err != nil || strings.Contains(string(b), "extensions") {
		t.Fatalf("%s, %v", b, err)
	}
	o.Extensions = &struct {
		CredProps bool `json:"credProps"`
	}{CredProps: true}
	b, err = json.Marshal(o)
	if err != nil || !strings.Contains(string(b), `"extensions":{"credProps":true}`) {
		t.Fatalf("%s, %v", b, err)
	}
}
