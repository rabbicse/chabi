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

// Where racingStore strikes.
const (
	atLookup  = "lookup"  // removes the device as a sign-in looks its token up
	atTouch   = "touch"   // removes the device as a sign-in records its use
	atSession = "session" // removes the device just before the session is stored
	atCode    = "code"    // removes the session's device and refuses the authorization code
	refuse    = "refuse"  // refuses the session with ErrNotFound, the device untouched
)

// racingStore does one of the above, once, as a removal or eviction running
// at that moment would. skip lets that many matching calls through first.
type racingStore struct {
	store.Store
	mu   sync.Mutex
	at   string
	skip int
	hit  int
}

func (s *racingStore) arm(at string, skip int) {
	s.mu.Lock()
	s.at, s.skip = at, skip
	s.mu.Unlock()
}

// fire reports whether this call is the one to strike.
func (s *racingStore) fire(at string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.at != at {
		return false
	}
	if s.skip > 0 {
		s.skip--
		return false
	}
	s.at = ""
	s.hit++
	return true
}

func (s *racingStore) GetDeviceByHash(ctx context.Context, hash string) (*domain.Device, error) {
	if s.fire(atLookup) {
		if d, err := s.Store.GetDeviceByHash(ctx, hash); err == nil {
			if _, err := s.Store.DeleteDevice(ctx, d.TenantID, d.UserID, d.ID, d.LastSeenAt); err != nil {
				return nil, err
			}
		}
	}
	return s.Store.GetDeviceByHash(ctx, hash)
}

func (s *racingStore) TouchDevice(ctx context.Context, tenantID, userID, id string, seen time.Time, ip, ua string) error {
	if s.fire(atTouch) {
		if _, err := s.Store.DeleteDevice(ctx, tenantID, userID, id, seen); err != nil {
			return err
		}
	}
	return s.Store.TouchDevice(ctx, tenantID, userID, id, seen, ip, ua)
}

func (s *racingStore) CreateSession(ctx context.Context, x *domain.Session) error {
	if x.DeviceID != "" && s.fire(atSession) {
		if _, err := s.Store.DeleteDevice(ctx, x.TenantID, x.UserID, x.DeviceID, x.CreatedAt); err != nil {
			return err
		}
	}
	if s.fire(refuse) {
		return domain.ErrNotFound
	}
	return s.Store.CreateSession(ctx, x)
}

func (s *racingStore) CreateAuthorizationCode(ctx context.Context, c *domain.AuthorizationCode) error {
	if s.fire(atCode) {
		sess, err := s.Store.GetSession(ctx, c.SessionID)
		if err != nil {
			return err
		}
		if _, err := s.Store.DeleteDevice(ctx, sess.TenantID, sess.UserID, sess.DeviceID, c.CreatedAt); err != nil {
			return err
		}
		return domain.ErrNotFound
	}
	return s.Store.CreateAuthorizationCode(ctx, c)
}

func spaRequest(t *testing.T, w *world) (*domain.Application, service.AuthorizeRequest) {
	t.Helper()
	app, _, err := w.Svc.CreateApplication(ctx, w.tenant.ID, service.ApplicationInput{Name: ptr("spa"), Type: ptr(domain.AppPublic),
		RedirectURIs: &[]string{"https://app.example.com/cb"}, TrackDevices: ptr(true)}, meta)
	must(t, err)
	sum := sha256.Sum256([]byte(strings.Repeat("v", 43)))
	return app.Application, service.AuthorizeRequest{ClientID: app.ClientID, RedirectURI: "https://app.example.com/cb",
		CodeChallenge: base64.RawURLEncoding.EncodeToString(sum[:]), CodeChallengeMethod: "S256"}
}

// A device removed between the sign-in finding it and the session being
// stored does not fail the sign-in: the session goes on a new device.
func TestSignInSurvivesItsDeviceBeingRemoved(t *testing.T) {
	for _, at := range []string{atLookup, atTouch, atSession} {
		t.Run(at, func(t *testing.T) {
			st := &racingStore{Store: memory.New()}
			w := &world{Env: testutil.NewEnv(t, st, nil), t: t}
			w.tenant, w.app, w.secret = w.newTenant("acme")
			u := w.register("ada@example.com")
			first, _, err := w.Svc.Login(ctx, w.app, u.Email, password, meta)
			must(t, err)

			st.arm(at, 0)
			tok, _, err := w.Svc.Login(ctx, w.app, u.Email, password, withDevice(first.Device.Token))
			must(t, err)
			if st.hit != 1 || tok.Device == nil || tok.Device.ID == first.Device.ID || tok.Device.Token == "" {
				t.Fatalf("want the session on a new device, got %+v", tok.Device)
			}
			if w.session(tok.SessionID).DeviceID != tok.Device.ID {
				t.Fatal("the session is not on the new device")
			}

			// The same in the authorization code flow.
			_, req := spaRequest(t, w)
			st.arm(at, 0)
			az, err := w.Svc.AuthorizeWithPassword(ctx, req, u.Email, password, "", withDevice(tok.Device.Token))
			must(t, err)
			if st.hit != 2 || az.Device == nil || az.Device.ID == tok.Device.ID || az.Device.Token == "" {
				t.Fatalf("want the code's session on a new device, got %+v", az.Device)
			}
		})
	}
}

// A refused session is retried only if its device is really gone. Anything
// else that is not found fails the sign-in without making another device.
func TestSignInRetriesOnlyForAVanishedDevice(t *testing.T) {
	st := &racingStore{Store: memory.New()}
	w := &world{Env: testutil.NewEnv(t, st, nil), t: t}
	w.tenant, w.app, w.secret = w.newTenant("acme")
	u := w.register("ada@example.com")
	first, _, err := w.Svc.Login(ctx, w.app, u.Email, password, meta)
	must(t, err)
	w.login(u.Email) // a second device, so that a third would send an email

	devices, mails := len(w.devices(u)), w.newDeviceMails(u.Email)
	st.arm(refuse, 0)
	_, _, err = w.Svc.Login(ctx, w.app, u.Email, password, withDevice(first.Device.Token))
	wantErr(t, err, domain.ErrNotFound)
	if st.hit != 1 || len(w.devices(u)) != devices || w.newDeviceMails(u.Email) != mails {
		t.Fatal("a refusal that was not about the device made a new device")
	}

	// A code refused after its session was stored is not retried: that would
	// store a second session.
	_, req := spaRequest(t, w)
	_, sessions, err := w.Store.ListSessions(ctx, w.tenant.ID, store.SessionFilter{UserID: u.ID}, store.Page{})
	must(t, err)
	st.arm(atCode, 0)
	_, err = w.Svc.AuthorizeWithPassword(ctx, req, u.Email, password, "", withDevice(first.Device.Token))
	wantErr(t, err, domain.ErrNotFound)
	_, after, err := w.Store.ListSessions(ctx, w.tenant.ID, store.SessionFilter{UserID: u.ID}, store.Page{})
	must(t, err)
	if st.hit != 2 || after != sessions+1 {
		t.Fatalf("%d sessions were stored, want 1", after-sessions)
	}
}

// A remembered device removed after the trust check and before the session is
// stored (a lost phone, removed just then) must not carry a sign-in that
// skipped MFA onto a new device: the sign-in asks for the MFA step instead,
// exactly as if the device had never been remembered.
func TestSkippedMFADoesNotSurviveItsDeviceBeingRemoved(t *testing.T) {
	// The trust check looks the token up once before the sign-in uses it.
	strikes := map[string]int{atLookup: 1, atTouch: 0, atSession: 0}
	for _, at := range []string{atLookup, atTouch, atSession} {
		for _, flow := range []string{"login", "authorize"} {
			t.Run(at+"/"+flow, func(t *testing.T) {
				st := &racingStore{Store: memory.New()}
				w := newMFAWorldOn(t, st)
				_, err := w.Svc.UpdateTenant(ctx, w.tenant.ID, service.TenantInput{MFARememberDays: ptr(7)}, meta)
				must(t, err)
				remembered := w.remember("")
				w.Clock.Advance(time.Minute)
				lastLogin := w.lastLogin()
				sessions, skipped := w.sessions(), w.events("user.mfa.skipped")

				st.arm(at, strikes[at])
				var mfaToken string
				var req service.AuthorizeRequest
				if flow == "login" {
					tok, u, err := w.Svc.Login(ctx, w.app, w.user.Email, password, withDevice(remembered.Device.Token))
					mfaToken = challengeFrom(t, tok == nil && u == nil, err)
				} else {
					_, req = spaRequest(t, w.world)
					az, err := w.Svc.AuthorizeWithPassword(ctx, req, w.user.Email, password, "", withDevice(remembered.Device.Token))
					mfaToken = challengeFrom(t, az == nil, err)
				}
				if st.hit != 1 {
					t.Fatal("the device was not removed in the window")
				}
				if w.sessions() != sessions {
					t.Fatal("a session was opened without the MFA step")
				}
				// It is a plain MFA challenge: no skip is recorded, and the user has not signed in.
				if w.events("user.mfa.skipped") != skipped || !w.lastLogin().Equal(lastLogin) {
					t.Fatalf("a refused skip was recorded as a sign-in (skips %d, last sign-in %v)",
						w.events("user.mfa.skipped")-skipped, w.lastLogin())
				}

				// The MFA step finishes the sign-in, on a new device that is not trusted.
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
			})
		}
	}
}

// A skip that does open a session is recorded, and counts as a sign-in.
func TestSkippedMFAIsRecordedOnceTheSessionIsOpen(t *testing.T) {
	w := newRememberWorld(t)
	remembered := w.remember("")
	w.Clock.Advance(time.Hour)
	skipped := w.events("user.mfa.skipped")
	if !w.skips(remembered.Device.Token) {
		t.Fatal("the device was not remembered")
	}
	if w.events("user.mfa.skipped") != skipped+1 || !w.lastLogin().Equal(w.Clock.Now()) {
		t.Fatalf("skips %d, last sign-in %v", w.events("user.mfa.skipped")-skipped, w.lastLogin())
	}
}

func (w *mfaWorld) lastLogin() time.Time {
	w.t.Helper()
	u, err := w.Store.GetUser(ctx, w.tenant.ID, w.user.ID)
	must(w.t, err)
	if u.LastLoginAt == nil {
		return time.Time{}
	}
	return *u.LastLoginAt
}

// A refresh on an application that has stopped tracking devices leaves the
// session's device alone.
func TestRefreshLeavesTheDeviceAloneWhenTheAppStopsTracking(t *testing.T) {
	w := newWorld(t, nil)
	u := w.register("ada@example.com")
	tok := w.login(u.Email)
	app, err := w.Svc.UpdateApplication(ctx, w.tenant.ID, w.app.ID, service.ApplicationInput{TrackDevices: ptr(false)}, meta)
	must(t, err)
	before := w.device(w.tenant.ID, u.ID, tok.Device.ID)
	w.Clock.Advance(time.Hour)
	m := meta
	m.IP = "198.51.100.8"
	_, err = w.Svc.Refresh(ctx, app.Application, tok.RefreshToken, m)
	must(t, err)
	if d := w.device(w.tenant.ID, u.ID, tok.Device.ID); !d.LastSeenAt.Equal(before.LastSeenAt) || d.LastIP != before.LastIP {
		t.Fatalf("refresh touched the device of an app that no longer tracks devices: %+v", d)
	}
}

// Asking for the MFA step because the remembered device vanished resets the
// count of wrong passwords, as any MFA challenge after the right password does.
func TestVanishedDeviceChallengeResetsWrongPasswords(t *testing.T) {
	strikes := map[string]int{atLookup: 1, atTouch: 0, atSession: 0}
	for _, at := range []string{atLookup, atTouch, atSession} {
		t.Run(at, func(t *testing.T) {
			st := &racingStore{Store: memory.New()}
			w := newMFAWorldOn(t, st)
			_, err := w.Svc.UpdateTenant(ctx, w.tenant.ID, service.TenantInput{MFARememberDays: ptr(7)}, meta)
			must(t, err)
			remembered := w.remember("")
			_, _, err = w.Svc.Login(ctx, w.app, w.user.Email, "wrong password!", meta)
			wantErr(t, err, domain.ErrInvalidCredentials)
			if n := w.storedUser().FailedLogins; n != 1 {
				t.Fatalf("%d wrong passwords counted, want 1", n)
			}

			st.arm(at, strikes[at])
			tok, u, err := w.Svc.Login(ctx, w.app, w.user.Email, password, withDevice(remembered.Device.Token))
			challengeFrom(t, tok == nil && u == nil, err)
			if st.hit != 1 {
				t.Fatal("the device was not removed in the window")
			}
			if n := w.storedUser().FailedLogins; n != 0 {
				t.Fatalf("%d wrong passwords still counted after the right one, want 0", n)
			}
		})
	}
}

// The same as TestSkippedMFADoesNotSurviveItsDeviceBeingRemoved, for an
// OPAQUE sign-in.
func TestSkippedMFADoesNotSurviveItsDeviceBeingRemovedOPAQUE(t *testing.T) {
	strikes := map[string]int{atLookup: 1, atTouch: 0, atSession: 0}
	for _, at := range []string{atLookup, atTouch, atSession} {
		t.Run(at, func(t *testing.T) {
			p, st := &stubPake{}, &racingStore{Store: memory.New()}
			env := testutil.NewEnv(t, st, func(o *service.Options) {
				withMFA(o)
				o.OPAQUE, o.OPAQUEKey = p, opaqueKey
			})
			ow := &opaqueWorld{world: &world{Env: env, t: t}, pake: p}
			ow.tenant, ow.app, ow.secret = ow.newTenant("acme")
			w := &mfaWorld{world: ow.world}
			w.user = w.register("ada@example.com")
			w.p = w.principal(w.login(w.user.Email))
			w.enrol()
			_, err := w.Svc.UpdateTenant(ctx, w.tenant.ID, service.TenantInput{MFARememberDays: ptr(7)}, meta)
			must(t, err)
			rec := ow.registerOPAQUE(w.user)
			signIn := func(m service.Meta) (*service.Tokens, *service.UserView, error) {
				s, err := w.Svc.OPAQUELoginStart(ctx, w.app, w.user.Email, ke1, m)
				must(t, err)
				return w.Svc.OPAQUELoginFinish(ctx, w.app, s.LoginID, proof(rec.Record, ke1), m)
			}

			// Remember a device through an OPAQUE sign-in and its MFA step.
			_, _, err = signIn(meta)
			mfaToken := challengeFrom(t, true, err)
			w.Clock.Advance(time.Minute)
			m := meta
			m.RememberDevice = true
			tok, _, err := w.Svc.LoginMFA(ctx, w.app, mfaToken, w.code(), m)
			must(t, err)
			w.Clock.Advance(time.Minute)
			lastLogin, skipped, sessions := w.lastLogin(), w.events("user.mfa.skipped"), w.sessions()

			st.arm(at, strikes[at])
			got, u, err := signIn(withDevice(tok.Device.Token))
			challengeFrom(t, got == nil && u == nil, err)
			if st.hit != 1 {
				t.Fatal("the device was not removed in the window")
			}
			if w.sessions() != sessions {
				t.Fatal("a session was opened without the MFA step")
			}
			if w.events("user.mfa.skipped") != skipped || !w.lastLogin().Equal(lastLogin) {
				t.Fatalf("a refused skip was recorded as a sign-in (skips %d, last sign-in %v)",
					w.events("user.mfa.skipped")-skipped, w.lastLogin())
			}
		})
	}
}

func (w *mfaWorld) storedUser() *domain.User {
	w.t.Helper()
	u, err := w.Store.GetUser(ctx, w.tenant.ID, w.user.ID)
	must(w.t, err)
	return u
}

// resettingStore is a racingStore that also runs onTouch, once, as the
// sign-in records the use of its device: another request acting at that
// moment.
type resettingStore struct {
	*racingStore
	onTouch func()
}

func (s *resettingStore) TouchDevice(ctx context.Context, tenantID, userID, id string, seen time.Time, ip, ua string) error {
	s.mu.Lock()
	fn := s.onTouch
	s.onTouch = nil
	s.mu.Unlock()
	if fn != nil {
		fn()
	}
	return s.racingStore.TouchDevice(ctx, tenantID, userID, id, seen, ip, ua)
}

// A remembered device removed, and the user's MFA reset by an administrator,
// after the trust check and before the session is stored: under the tenant's
// MFA rule the sign-in asks for enrolment, and no session opens with the
// password alone.
func TestSkippedMFAUnderRuleWhenDeviceAndMFAGo(t *testing.T) {
	for _, flow := range []string{"login", "authorize"} {
		t.Run(flow, func(t *testing.T) {
			st := &resettingStore{racingStore: &racingStore{Store: memory.New()}}
			w := newMFAWorldOn(t, st)
			_, err := w.Svc.UpdateTenant(ctx, w.tenant.ID, service.TenantInput{MFARememberDays: ptr(7)}, meta)
			must(t, err)
			remembered := w.remember("")
			w.setPolicy(w.tenant.ID, mfaRule("all"))
			w.Clock.Advance(time.Minute)
			sessions := w.sessions()

			st.mu.Lock()
			st.onTouch = func() { must(t, w.Svc.ResetUserMFA(ctx, w.tenant.ID, w.user.ID, meta)) }
			st.mu.Unlock()
			st.arm(atTouch, 0)
			if flow == "login" {
				tok, u, err := w.Svc.Login(ctx, w.app, w.user.Email, password, withDevice(remembered.Device.Token))
				enrollmentFrom(t, tok == nil && u == nil, err)
			} else {
				_, req := spaRequest(t, w.world)
				az, err := w.Svc.AuthorizeWithPassword(ctx, req, w.user.Email, password, "", withDevice(remembered.Device.Token))
				enrollmentFrom(t, az == nil, err)
			}
			if st.hit != 1 || w.mfaRecordOf(w.user) != nil {
				t.Fatal("the device was not removed, or MFA not reset, in the window")
			}
			if w.sessions() != sessions {
				t.Fatal("a session was opened with the password alone")
			}
		})
	}
}
