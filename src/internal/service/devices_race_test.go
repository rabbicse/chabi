package service_test

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"strings"
	"sync"
	"testing"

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
