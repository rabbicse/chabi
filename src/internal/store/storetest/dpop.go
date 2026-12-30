package storetest

import (
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/security"
	"github.com/rabbicse/chabi/src/internal/store"
)

// testDPoPProofs checks the one-use record of proofs already seen.
func testDPoPProofs(t *testing.T, f fixture) {
	later := ts(time.Hour)
	must(t, f.st.UseDPoPProof(ctx, "one", later))
	wantErr(t, f.st.UseDPoPProof(ctx, "one", later), domain.ErrConflict)
	must(t, f.st.UseDPoPProof(ctx, "two", later))

	// A record that has expired conflicts until it is deleted.
	must(t, f.st.UseDPoPProof(ctx, "old", ts(-time.Hour)))
	wantErr(t, f.st.UseDPoPProof(ctx, "old", later), domain.ErrConflict)
	_, err := f.st.DeleteExpired(ctx, ts(0))
	must(t, err)
	must(t, f.st.UseDPoPProof(ctx, "old", later))
	wantErr(t, f.st.UseDPoPProof(ctx, "one", later), domain.ErrConflict)
	wantErr(t, f.st.UseDPoPProof(ctx, "two", later), domain.ErrConflict)

	// The service stores a hash of 64 hex characters. All of it counts.
	id := strings.Repeat("0123456789abcdef", 4)
	must(t, f.st.UseDPoPProof(ctx, id, later))
	wantErr(t, f.st.UseDPoPProof(ctx, id, later), domain.ErrConflict)
	must(t, f.st.UseDPoPProof(ctx, id[:63]+"0", later))
	must(t, f.st.UseDPoPProof(ctx, strings.ToUpper(id), later))
}

// Of many requests that present one proof at once, exactly one is accepted.
func testDPoPProofRace(t *testing.T, f fixture) {
	const n = 16
	errs := make([]error, n)
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			errs[i] = f.st.UseDPoPProof(ctx, "race", ts(time.Hour))
		}()
	}
	close(start)
	wg.Wait()

	won := 0
	for i, err := range errs {
		switch {
		case err == nil:
			won++
		case !errors.Is(err, domain.ErrConflict):
			t.Fatalf("use %d: got error %v, want %v", i+1, err, domain.ErrConflict)
		}
	}
	if won != 1 {
		t.Fatalf("%d requests used the proof, want exactly 1", won)
	}
}

// testRefreshTokenBinding checks that the key a refresh token is bound to
// survives every read, and that an unbound token stays unbound.
func testRefreshTokenBinding(t *testing.T, f fixture) {
	tn := f.tenant("acme")
	s := f.session(f.user(tn.ID, "ada@example.com"), f.app(tn.ID, "web"))
	for hash, jkt := range map[string]string{"bound": "k", "unbound": ""} {
		must(t, f.st.CreateRefreshToken(ctx, &domain.RefreshToken{ID: security.NewID(), SessionID: s.ID, TokenHash: hash,
			DPoPJKT: jkt, CreatedAt: ts(0), ExpiresAt: ts(time.Hour)}))
		check := func(read string, got *domain.RefreshToken, err error) {
			t.Helper()
			must(t, err)
			if got.DPoPJKT != jkt {
				t.Fatalf("%s token, %s: DPoPJKT %q, want %q", hash, read, got.DPoPJKT, jkt)
			}
		}
		got, err := f.st.GetRefreshTokenByHash(ctx, hash)
		check("GetRefreshTokenByHash", got, err)
		got, _, err = f.st.ConsumeRefreshToken(ctx, hash, ts(time.Minute))
		check("first use", got, err)
		got, reused, err := f.st.ConsumeRefreshToken(ctx, hash, ts(2*time.Minute))
		check("reuse", got, err)
		if !reused {
			t.Fatalf("%s token: the second use was not reported as reuse", hash)
		}
	}
}

// testApplicationRequireDPoP checks the require_dpop setting through every
// read and both ways of an update.
func testApplicationRequireDPoP(t *testing.T, f fixture) {
	tn := f.tenant("acme")
	plain := f.app(tn.ID, "plain")
	required := *plain
	required.ID, required.ClientID, required.Name, required.RequireDPoP = security.NewID(), "required", "required", true
	required.AllowedOrigins = nil
	must(t, f.st.CreateApplication(ctx, &required))

	check := func(a *domain.Application, want bool) {
		t.Helper()
		x, err := f.st.GetApplication(ctx, tn.ID, a.ID)
		must(t, err)
		y, err := f.st.GetApplicationByClientID(ctx, a.ClientID)
		must(t, err)
		list, _, err := f.st.ListApplications(ctx, tn.ID, store.Page{Limit: 10})
		must(t, err)
		reads := map[string]*domain.Application{"GetApplication": x, "GetApplicationByClientID": y}
		for _, z := range list {
			if z.ID == a.ID {
				reads["ListApplications"] = z
			}
		}
		if len(reads) != 3 {
			t.Fatalf("%s is not in the list", a.Name)
		}
		for read, got := range reads {
			if got.RequireDPoP != want {
				t.Fatalf("%s, %s: RequireDPoP %v, want %v", a.Name, read, got.RequireDPoP, want)
			}
		}
	}
	check(plain, false)
	check(&required, true)
	required.RequireDPoP = false
	must(t, f.st.UpdateApplication(ctx, &required, time.Time{}))
	check(&required, false)
	required.RequireDPoP = true
	must(t, f.st.UpdateApplication(ctx, &required, time.Time{}))
	check(&required, true)
}
