package service_test

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/service"
	"github.com/rabbicse/chabi/src/internal/store"
	"github.com/rabbicse/chabi/src/internal/store/memory"
	"github.com/rabbicse/chabi/src/internal/testutil"
)

// removingStore removes a session's device just before the session is stored,
// once, as a removal or eviction running at that moment would.
type removingStore struct {
	store.Store
	mu  sync.Mutex
	arm bool
	hit int
}

func (s *removingStore) CreateSession(ctx context.Context, x *domain.Session) error {
	s.mu.Lock()
	fire := s.arm && x.DeviceID != ""
	s.arm = s.arm && !fire
	s.mu.Unlock()
	if fire {
		s.hit++
		if _, err := s.Store.DeleteDevice(ctx, x.TenantID, x.UserID, x.DeviceID, x.CreatedAt); err != nil {
			return err
		}
	}
	return s.Store.CreateSession(ctx, x)
}

// A device removed between the sign-in finding it and the session being
// stored does not fail the sign-in: the session goes on a new device.
func TestSignInSurvivesItsDeviceBeingRemoved(t *testing.T) {
	st := &removingStore{Store: memory.New()}
	w := &world{Env: testutil.NewEnv(t, st, nil), t: t}
	w.tenant, w.app, w.secret = w.newTenant("acme")
	u := w.register("ada@example.com")
	first, _, err := w.Svc.Login(ctx, w.app, u.Email, password, meta)
	must(t, err)

	st.arm = true
	tok, _, err := w.Svc.Login(ctx, w.app, u.Email, password, withDevice(first.Device.Token))
	must(t, err)
	if st.hit != 1 || tok.Device == nil || tok.Device.ID == first.Device.ID || tok.Device.Token == "" {
		t.Fatalf("want the session on a new device, got %+v", tok.Device)
	}
	if w.session(tok.SessionID).DeviceID != tok.Device.ID {
		t.Fatal("the session is not on the new device")
	}

	// The same in the authorization code flow.
	app, _, err := w.Svc.CreateApplication(ctx, w.tenant.ID, service.ApplicationInput{Name: ptr("spa"), Type: ptr(domain.AppPublic),
		RedirectURIs: &[]string{"https://app.example.com/cb"}, TrackDevices: ptr(true)}, meta)
	must(t, err)
	sum := sha256.Sum256([]byte(strings.Repeat("v", 43)))
	req := service.AuthorizeRequest{ClientID: app.ClientID, RedirectURI: "https://app.example.com/cb",
		CodeChallenge: base64.RawURLEncoding.EncodeToString(sum[:]), CodeChallengeMethod: "S256"}
	st.arm = true
	az, err := w.Svc.AuthorizeWithPassword(ctx, req, u.Email, password, "", withDevice(tok.Device.Token))
	must(t, err)
	if st.hit != 2 || az.Device == nil || az.Device.ID == tok.Device.ID || az.Device.Token == "" {
		t.Fatalf("want the code's session on a new device, got %+v", az.Device)
	}
}

// A remembered device removed between the trust check and the session being
// stored (a lost phone, removed just then) must not carry a sign-in that
// skipped MFA onto a new device: the sign-in asks for the MFA step instead.
func TestSkippedMFADoesNotSurviveItsDeviceBeingRemoved(t *testing.T) {
	st := &removingStore{Store: memory.New()}
	w := newMFAWorldOn(t, st)
	_, err := w.Svc.UpdateTenant(ctx, w.tenant.ID, service.TenantInput{MFARememberDays: ptr(7)}, meta)
	must(t, err)

	for _, flow := range []string{"login", "authorize"} {
		t.Run(flow, func(t *testing.T) {
			w.t = t
			remembered := w.remember("")
			if !w.skips(remembered.Device.Token) {
				t.Fatal("the device was not remembered")
			}
			sessions, hit := w.sessions(), st.hit
			st.arm = true

			var mfaToken string
			var app *domain.Application
			var req service.AuthorizeRequest
			if flow == "login" {
				tok, u, err := w.Svc.Login(ctx, w.app, w.user.Email, password, withDevice(remembered.Device.Token))
				mfaToken = challengeFrom(t, tok == nil && u == nil, err)
			} else {
				app, _, err = w.Svc.CreateApplication(ctx, w.tenant.ID, service.ApplicationInput{Name: ptr("spa"), Type: ptr(domain.AppPublic),
					RedirectURIs: &[]string{"https://app.example.com/cb"}, TrackDevices: ptr(true)}, meta)
				must(t, err)
				sum := sha256.Sum256([]byte(strings.Repeat("v", 43)))
				req = service.AuthorizeRequest{ClientID: app.ClientID, RedirectURI: "https://app.example.com/cb",
					CodeChallenge: base64.RawURLEncoding.EncodeToString(sum[:]), CodeChallengeMethod: "S256"}
				az, err := w.Svc.AuthorizeWithPassword(ctx, req, w.user.Email, password, "", withDevice(remembered.Device.Token))
				mfaToken = challengeFrom(t, az == nil, err)
			}
			if st.hit != hit+1 {
				t.Fatal("the device was not removed in the window")
			}
			if w.sessions() != sessions {
				t.Fatal("a session was opened without the MFA step")
			}

			// The MFA step finishes the sign-in, on a new device that is not trusted.
			w.Clock.Advance(time.Minute)
			var device *service.DeviceGrant
			if flow == "login" {
				tok, _, err := w.Svc.LoginMFA(ctx, w.app, mfaToken, w.code(), withDevice(remembered.Device.Token))
				must(t, err)
				device = tok.Device
			} else {
				az, err := w.Svc.AuthorizeWithMFA(ctx, req, mfaToken, w.code(), "", withDevice(remembered.Device.Token))
				must(t, err)
				device = az.Device
			}
			if device == nil || device.ID == remembered.Device.ID || device.Token == "" {
				t.Fatalf("want a new device, got %+v", device)
			}
			if d := w.device(w.tenant.ID, w.user.ID, device.ID); d.TrustedUntil != nil {
				t.Fatal("the new device was trusted without being remembered at an MFA step")
			}
			if w.skips(device.Token) {
				t.Fatal("the new device skips MFA")
			}
			w.Clock.Advance(time.Minute)
		})
	}
}
