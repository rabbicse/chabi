package domain

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestInvitationStatusAt(t *testing.T) {
	expires := time.Date(2030, 1, 1, 12, 0, 0, 0, time.UTC)
	for _, c := range []struct {
		status string
		now    time.Time
		want   string
	}{
		{InvitationPending, expires.Add(-time.Millisecond), InvitationPending},
		{InvitationPending, expires, InvitationExpired},
		{InvitationPending, expires.Add(time.Hour), InvitationExpired},
		{InvitationAccepted, expires.Add(time.Hour), InvitationAccepted},
		{InvitationRevoked, expires.Add(time.Hour), InvitationRevoked},
	} {
		i := &Invitation{Status: c.status, ExpiresAt: expires}
		if got := i.StatusAt(c.now); got != c.want {
			t.Errorf("%s at %v: got %s, want %s", c.status, c.now.Sub(expires), got, c.want)
		}
	}
}

// The token hash and the field values are not in the JSON of an invitation.
func TestInvitationJSONHasNoSecrets(t *testing.T) {
	b, err := json.Marshal(&Invitation{ID: "i1", TokenHash: "the-hash", Fields: map[string]json.RawMessage{"f": json.RawMessage(`"the-value"`)}})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), "i1") || strings.Contains(string(b), "the-hash") || strings.Contains(string(b), "the-value") {
		t.Errorf("JSON = %s", b)
	}
}
