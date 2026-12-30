package server

import (
	"context"
	"strings"
	"testing"

	"github.com/rabbicse/chabi/src/internal/service"
)

// CHABI_INVITATION_URL reaches the invitation mail, which the log mailer shows.
func TestInvitationURLIsWired(t *testing.T) {
	r := run(t, map[string]string{"CHABI_INVITATION_URL": "https://{tenant}.example.com/i?t={token}"})
	root := service.Meta{ActorType: "root", ActorID: "admin-key"}
	tn, err := r.svc.CreateTenant(context.Background(), service.TenantInput{Slug: ptr("acme"), Name: ptr("Acme")}, root)
	must(t, err)
	_, _, err = r.svc.CreateInvitation(context.Background(), tn.ID, service.InvitationInput{Email: "grace@example.com"}, root)
	must(t, err)
	var mails []map[string]any
	eventually(t, "the mail", func() bool {
		mails = r.log.with("email not sent (log mailer, development only)")
		return len(mails) > 0
	})
	if body := mails[0]["body"].(string); !strings.Contains(body, "\nhttps://acme.example.com/i?t=chi_") {
		t.Errorf("the mail has no link: %q", body)
	}
	must(t, r.stop())
}
