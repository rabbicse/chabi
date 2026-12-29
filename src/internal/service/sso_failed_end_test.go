package service_test

import (
	"testing"

	"github.com/rabbicse/chabi/src/internal/store"
)

// The user turns MFA on or off, and ending their shared sign-ins fails. The
// security stamp still refuses the shared sign-ins, and the failure is audited.
// What the user is told, and which sessions stay open, differs:
//
//   - turned on: the user gets the recovery codes and no error, because they
//     are shown only once. Every other session is revoked all the same.
//   - turned off: the user gets the error. The other sessions stay open, those
//     from the shared sign-ins included.
//
// TestSecurityChangeReportsAFailedEnd has the other changes. Single sign-on is
// not ready to use.
func TestMFAChangeWithAFailedEnd(t *testing.T) {
	cases := map[string]struct {
		mfa bool
		// change makes the change while ending shared sign-ins fails.
		change  func(sc *scene) error
		reports bool
		reason  string
		revoked []string
	}{
		"turned on": {change: func(sc *scene) error {
			w, p := sc.w, sc.caller()
			setup, err := w.Svc.BeginTOTP(ctx, p, password, meta)
			must(w.t, err)
			codes, err := w.Svc.ConfirmTOTP(ctx, p, totp(setupSecret(w.t, setup), w), meta)
			if err == nil && len(codes) == 0 {
				w.t.Fatal("MFA was turned on without recovery codes")
			}
			return err
		}, reason: "mfa_enabled", revoked: adaAllButCall},
		"turned off by the user": {mfa: true, change: func(sc *scene) error {
			return sc.w.Svc.DisableMFA(ctx, sc.caller(), password, totp(sc.secret, sc.w), meta)
		}, reports: true, reason: "mfa_disabled"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			sc := newScene(t, c.mfa)
			w := sc.w
			w.st.failEnd = true
			if err := c.change(sc); (err != nil) != c.reports {
				t.Fatalf("the change answered error %v, want an error: %v", err, c.reports)
			}
			w.st.failEnd = false
			sc.check(t, nil, c.revoked, true)
			_, err := w.use(sc.token1)
			wantSSOCode(t, err, "login_required")
			list, _, err := w.Store.ListAuditEvents(ctx, w.tenant.ID, store.AuditFilter{Type: "sso.ended"}, store.Page{})
			must(t, err)
			for _, e := range list {
				if e.TargetID == w.user.ID && e.Metadata["reason"] == c.reason && e.Metadata["incomplete"] == "true" {
					return
				}
			}
			t.Fatal("the failure was not audited")
		})
	}
}
