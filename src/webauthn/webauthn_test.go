package webauthn_test

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/fxamacker/cbor/v2"

	"github.com/rabbicse/chabi/src/internal/fido"
	"github.com/rabbicse/chabi/src/webauthn"
	"github.com/rabbicse/chabi/src/webauthn/softkey"
)

const (
	rpID   = "example.com"
	origin = "https://example.com"
)

var (
	rp  = fido.RP{ID: rpID, Origins: []string{origin, "https://login.example.com"}}
	b64 = base64.RawURLEncoding
)

func challenge() []byte {
	b := make([]byte, 32)
	rand.Read(b)
	return b
}

func creation(rpID string, ch []byte) fido.CreationOptions {
	var o fido.CreationOptions
	o.RP.ID, o.RP.Name = rpID, "Example"
	o.User.ID, o.User.Name, o.User.DisplayName = b64.EncodeToString([]byte("user-1")), "a@example.com", "A"
	o.Challenge = b64.EncodeToString(ch)
	o.Timeout = 300000
	o.Attestation = "none"
	return o
}

func request(rpID string, ch []byte) fido.RequestOptions {
	return fido.RequestOptions{Challenge: b64.EncodeToString(ch), RPID: rpID, UserVerification: "preferred", Timeout: 300000}
}

func create(t *testing.T, k *softkey.Key, origin string, opts fido.CreationOptions) []byte {
	t.Helper()
	resp, err := k.Create(origin, opts)
	if err != nil {
		t.Fatal(err)
	}
	return resp
}

func get(t *testing.T, k *softkey.Key, origin string, opts fido.RequestOptions) []byte {
	t.Helper()
	resp, err := k.Get(origin, opts)
	if err != nil {
		t.Fatal(err)
	}
	return resp
}

// register registers k with the verifier for rp and returns the credential.
func register(t *testing.T, v fido.Verifier, rp fido.RP, k *softkey.Key, origin string) *fido.Credential {
	t.Helper()
	ch := challenge()
	cred, err := v.VerifyRegistration(rp, ch, []byte("user-1"), create(t, k, origin, creation(rp.ID, ch)))
	if err != nil {
		t.Fatalf("registration: %v", err)
	}
	return cred
}

// assert signs in with k and returns the new count.
func assert(t *testing.T, v fido.Verifier, rp fido.RP, k *softkey.Key, origin string, cred fido.Credential) (uint32, bool) {
	t.Helper()
	ch := challenge()
	n, uv, err := v.VerifyAssertion(rp, ch, cred, get(t, k, origin, request(rp.ID, ch)))
	if err != nil {
		t.Fatalf("assertion: %v", err)
	}
	return n, uv
}

// edit changes the response object of a PublicKeyCredential JSON.
func edit(t *testing.T, raw []byte, f func(cred, response map[string]any)) []byte {
	t.Helper()
	var cred map[string]any
	if err := json.Unmarshal(raw, &cred); err != nil {
		t.Fatal(err)
	}
	f(cred, cred["response"].(map[string]any))
	out, err := json.Marshal(cred)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestRegisterAndAssert(t *testing.T) {
	v := webauthn.New()
	for _, alg := range []softkey.Alg{softkey.ES256, softkey.EdDSA, softkey.RS256} {
		for _, format := range []string{"none", "packed"} {
			t.Run(fmt.Sprintf("%d_%s", alg, format), func(t *testing.T) {
				k := softkey.New(alg)
				k.Format = format
				k.SignCount = 3
				k.BackupEligible = true
				k.Transports = []string{"usb", "nfc", "carrier-pigeon", "usb", "cable"}
				cred := register(t, v, rp, k, origin)

				if !bytes.Equal(cred.ID, k.CredentialID) || !bytes.Equal(cred.AAGUID, k.AAGUID) {
					t.Errorf("ID %x, AAGUID %x", cred.ID, cred.AAGUID)
				}
				var cose map[int]any
				if err := cbor.Unmarshal(cred.PublicKey, &cose); err != nil {
					t.Fatalf("public key is not COSE: %v", err)
				}
				if a, _ := cose[3].(int64); a != int64(alg) {
					t.Errorf("COSE alg %v, want %d", cose[3], alg)
				}
				if cred.SignCount != 3 || !cred.BackupEligible || cred.BackupState || !cred.UserVerified {
					t.Errorf("flags: %+v", cred)
				}
				// Unknown transports are dropped and repeats removed; the
				// library renames "cable" to "hybrid".
				if want := []string{"usb", "nfc", "hybrid"}; !slices.Equal(cred.Transports, want) {
					t.Errorf("transports %q, want %q", cred.Transports, want)
				}

				for want := uint32(4); want <= 5; want++ {
					if n, uv := assert(t, v, rp, k, origin, *cred); n != want || !uv {
						t.Errorf("assertion: count %d (want %d), uv %v", n, want, uv)
					}
				}
				// The other origin works too.
				if n, _ := assert(t, v, rp, k, "https://login.example.com", *cred); n != 6 {
					t.Errorf("count %d", n)
				}
			})
		}
	}

	t.Run("user_verification_is_not_required", func(t *testing.T) {
		k := softkey.New(softkey.ES256)
		k.UserVerified = false
		cred := register(t, v, rp, k, origin)
		if cred.UserVerified {
			t.Error("registration reported user verification")
		}
		if _, uv := assert(t, v, rp, k, origin, *cred); uv {
			t.Error("assertion reported user verification")
		}
	})

	t.Run("no_counter", func(t *testing.T) {
		k := softkey.New(softkey.EdDSA)
		k.NoCounter = true
		cred := register(t, v, rp, k, origin)
		if n, _ := assert(t, v, rp, k, origin, *cred); n != 0 || cred.SignCount != 0 {
			t.Errorf("count %d, %d", cred.SignCount, n)
		}
	})
}

func TestAndroidOrigin(t *testing.T) {
	v := webauthn.New()
	android := "android:apk-key-hash:" + b64.EncodeToString(bytes.Repeat([]byte{7}, 32))
	rp := fido.RP{ID: rpID, Origins: []string{origin, android}}
	k := softkey.New(softkey.ES256)
	cred := register(t, v, rp, k, android)
	if n, _ := assert(t, v, rp, k, android, *cred); n != 1 {
		t.Errorf("count %d", n)
	}
	// Opaque origins are compared exactly.
	ch := challenge()
	other := "android:apk-key-hash:" + b64.EncodeToString(bytes.Repeat([]byte{8}, 32))
	if _, err := v.VerifyRegistration(rp, ch, nil, create(t, k, other, creation(rpID, ch))); !errors.Is(err, fido.ErrBadResponse) {
		t.Errorf("other app: %v", err)
	}
}

func TestLocalhostOrigin(t *testing.T) {
	v := webauthn.New()
	rp := fido.RP{ID: "localhost", Origins: []string{"http://localhost:3000"}}
	k := softkey.New(softkey.ES256)
	cred := register(t, v, rp, k, "http://localhost:3000")
	if n, _ := assert(t, v, rp, k, "http://localhost:3000", *cred); n != 1 {
		t.Errorf("count %d", n)
	}
}

func TestVerifyRefuses(t *testing.T) {
	v := webauthn.New()

	// Each case returns the errors of a registration and/or an assertion
	// that differ from a good one in one way only.
	type check func(t *testing.T) []error

	// registered returns a registered key and its credential.
	registered := func(t *testing.T, alg softkey.Alg) (*softkey.Key, *fido.Credential) {
		k := softkey.New(alg)
		return k, register(t, v, rp, k, origin)
	}
	reg := func(rp fido.RP, ch, resp []byte) error {
		_, err := v.VerifyRegistration(rp, ch, []byte("user-1"), resp)
		return err
	}
	// asr is VerifyAssertion or VerifyPasskey: every case below must be
	// refused by both.
	var asr func(rp fido.RP, ch []byte, cred fido.Credential, resp []byte) error
	assertions := map[string]func(fido.RP, []byte, fido.Credential, []byte) error{
		"second_factor": func(rp fido.RP, ch []byte, cred fido.Credential, resp []byte) error {
			_, _, err := v.VerifyAssertion(rp, ch, cred, resp)
			return err
		},
		"passkey": func(rp fido.RP, ch []byte, cred fido.Credential, resp []byte) error {
			a, err := v.VerifyPasskey(rp, ch, cred, resp)
			if err != nil && a != nil {
				return errors.New("a result was returned with an error")
			}
			return err
		},
	}

	cases := map[string]check{
		"wrong_origin": func(t *testing.T) []error {
			k, cred := registered(t, softkey.ES256)
			ch := challenge()
			return []error{
				reg(rp, ch, create(t, softkey.New(softkey.ES256), "https://evil.com", creation(rpID, ch))),
				asr(rp, ch, *cred, get(t, k, "https://evil.com", request(rpID, ch))),
				// A subdomain that is not listed.
				asr(rp, ch, *cred, get(t, k, "https://other.example.com", request(rpID, ch))),
			}
		},
		"http_origin_for_non_localhost": func(t *testing.T) []error {
			// The library would accept an http origin it is given; the
			// verifier must not give it one unless the RP is localhost.
			rp := fido.RP{ID: rpID, Origins: []string{origin, "http://example.com"}}
			k := softkey.New(softkey.ES256)
			cred := register(t, v, rp, k, origin)
			ch := challenge()
			return []error{
				reg(rp, ch, create(t, softkey.New(softkey.ES256), "http://example.com", creation(rpID, ch))),
				asr(rp, ch, *cred, get(t, k, "http://example.com", request(rpID, ch))),
				// Nor for localhost origins when the RP is not localhost.
				asr(fido.RP{ID: rpID, Origins: []string{"http://localhost"}}, ch, *cred,
					get(t, k, "http://localhost", request(rpID, ch))),
			}
		},
		"wrong_rp_id_hash": func(t *testing.T) []error {
			k, cred := registered(t, softkey.ES256)
			ch := challenge()
			return []error{
				reg(rp, ch, create(t, softkey.New(softkey.ES256), origin, creation("evil.com", ch))),
				asr(rp, ch, *cred, get(t, k, origin, request("evil.com", ch))),
				// An empty RP ID never matches, even an empty one.
				asr(fido.RP{Origins: rp.Origins}, ch, *cred, get(t, k, origin, request("", ch))),
			}
		},
		"wrong_challenge": func(t *testing.T) []error {
			k, cred := registered(t, softkey.ES256)
			ch, other := challenge(), challenge()
			return []error{
				reg(rp, other, create(t, softkey.New(softkey.ES256), origin, creation(rpID, ch))),
				asr(rp, other, *cred, get(t, k, origin, request(rpID, ch))),
				// An empty challenge never matches, even an empty one.
				reg(rp, nil, create(t, softkey.New(softkey.ES256), origin, creation(rpID, nil))),
				asr(rp, nil, *cred, get(t, k, origin, request(rpID, nil))),
			}
		},
		"no_user_presence": func(t *testing.T) []error {
			k, cred := registered(t, softkey.ES256)
			k.UserPresent = false
			n := softkey.New(softkey.ES256)
			n.UserPresent = false
			ch := challenge()
			return []error{
				reg(rp, ch, create(t, n, origin, creation(rpID, ch))),
				asr(rp, ch, *cred, get(t, k, origin, request(rpID, ch))),
			}
		},
		"bad_signature": func(t *testing.T) []error {
			k, cred := registered(t, softkey.ES256)
			ch := challenge()
			n := softkey.New(softkey.EdDSA)
			n.Format = "packed"
			flip := func(field string) func(_, r map[string]any) {
				return func(_, r map[string]any) {
					b, _ := b64.DecodeString(r[field].(string))
					b[len(b)-1] ^= 1
					r[field] = b64.EncodeToString(b)
				}
			}
			// A packed statement signed by another key.
			other := softkey.New(softkey.EdDSA)
			other.Format = "packed"
			otherResp := create(t, other, origin, creation(rpID, ch))
			mixed := edit(t, create(t, n, origin, creation(rpID, ch)), func(_, r map[string]any) {
				var mine, theirs map[string]any
				a, _ := b64.DecodeString(r["attestationObject"].(string))
				cbor.Unmarshal(a, &mine)
				var o map[string]any
				json.Unmarshal(otherResp, &o)
				b, _ := b64.DecodeString(o["response"].(map[string]any)["attestationObject"].(string))
				cbor.Unmarshal(b, &theirs)
				mine["attStmt"] = theirs["attStmt"]
				a, _ = cbor.Marshal(mine)
				r["attestationObject"] = b64.EncodeToString(a)
			})
			return []error{
				asr(rp, ch, *cred, edit(t, get(t, k, origin, request(rpID, ch)), flip("signature"))),
				// Signed by a different key.
				asr(rp, ch, *cred, get(t, func() *softkey.Key {
					o := softkey.New(softkey.ES256)
					o.CredentialID = k.CredentialID
					return o
				}(), origin, request(rpID, ch))),
				reg(rp, ch, mixed),
			}
		},
		"wrong_type": func(t *testing.T) []error {
			k, cred := registered(t, softkey.ES256)
			ch := challenge()
			n := softkey.New(softkey.ES256)
			n.EditClientData = func(cd map[string]any) { cd["type"] = "webauthn.get" }
			k.EditClientData = func(cd map[string]any) { cd["type"] = "webauthn.create" }
			return []error{
				reg(rp, ch, create(t, n, origin, creation(rpID, ch))),
				asr(rp, ch, *cred, get(t, k, origin, request(rpID, ch))),
			}
		},
		"tampered_client_data": func(t *testing.T) []error {
			k, cred := registered(t, softkey.ES256)
			ch := challenge()
			n := softkey.New(softkey.ES256)
			n.Format = "packed"
			tamper := func(_, r map[string]any) {
				var cd map[string]any
				b, _ := b64.DecodeString(r["clientDataJSON"].(string))
				json.Unmarshal(b, &cd)
				cd["extra"] = "added after signing"
				b, _ = json.Marshal(cd)
				r["clientDataJSON"] = b64.EncodeToString(b)
			}
			return []error{
				reg(rp, ch, edit(t, create(t, n, origin, creation(rpID, ch)), tamper)),
				asr(rp, ch, *cred, edit(t, get(t, k, origin, request(rpID, ch)), tamper)),
			}
		},
		"unsupported_algorithm": func(t *testing.T) []error {
			ch := challenge()
			k := softkey.New(softkey.ES512)
			return []error{reg(rp, ch, create(t, k, origin, creation(rpID, ch)))}
		},
		"other_credential": func(t *testing.T) []error {
			// The same key under another ID: the signature is good, only
			// the ID differs from the stored credential's.
			k, cred := registered(t, softkey.ES256)
			k.CredentialID = []byte("another credential")
			ch := challenge()
			return []error{asr(rp, ch, *cred, get(t, k, origin, request(rpID, ch)))}
		},
		"cross_origin": func(t *testing.T) []error {
			k, cred := registered(t, softkey.ES256)
			ch := challenge()
			n := softkey.New(softkey.ES256)
			cross := func(cd map[string]any) { cd["crossOrigin"] = true }
			n.EditClientData, k.EditClientData = cross, cross
			return []error{
				reg(rp, ch, create(t, n, origin, creation(rpID, ch))),
				asr(rp, ch, *cred, get(t, k, origin, request(rpID, ch))),
			}
		},
		"credential_id_too_long": func(t *testing.T) []error {
			long := bytes.Repeat([]byte{1}, 1024)
			ch := challenge()
			n := softkey.New(softkey.ES256)
			n.CredentialID = long
			// A stored credential with a long ID, which registration would
			// have refused, and a response that matches it.
			k, cred := registered(t, softkey.ES256)
			k.CredentialID = long
			c := *cred
			c.ID = long
			return []error{
				reg(rp, ch, create(t, n, origin, creation(rpID, ch))),
				asr(rp, ch, c, get(t, k, origin, request(rpID, ch))),
			}
		},
		"garbage": func(t *testing.T) []error {
			k, cred := registered(t, softkey.ES256)
			ch := challenge()
			var errs []error
			for _, g := range []string{"", "{", "null", "[]", `{"id":"AA","rawId":"AA","type":"public-key"}`,
				`{"id":"AA","rawId":"AA","type":"public-key","response":{"clientDataJSON":"e30"}}`, strings.Repeat("x", 100)} {
				errs = append(errs, reg(rp, ch, []byte(g)), asr(rp, ch, *cred, []byte(g)))
			}
			// A registration response as an assertion and the other way round.
			errs = append(errs,
				asr(rp, ch, *cred, create(t, k, origin, creation(rpID, ch))),
				reg(rp, ch, get(t, k, origin, request(rpID, ch))))
			// Trailing data after a good response.
			errs = append(errs, asr(rp, ch, *cred, append(get(t, k, origin, request(rpID, ch)), " {}"...)))
			return errs
		},
	}

	for method, f := range assertions {
		asr = f
		for name, c := range cases {
			t.Run(method+"/"+name, func(t *testing.T) {
				for i, err := range c(t) {
					if !errors.Is(err, fido.ErrBadResponse) {
						t.Errorf("case %d: got %v, want ErrBadResponse", i, err)
					}
				}
			})
		}
	}
}

// passkeyAnswer registers k, then signs in with it through VerifyPasskey.
func passkeyAnswer(t *testing.T, v fido.Verifier, k *softkey.Key) *fido.Assertion {
	t.Helper()
	cred := register(t, v, rp, k, origin)
	ch := challenge()
	a, err := v.VerifyPasskey(rp, ch, *cred, get(t, k, origin, request(rpID, ch)))
	if err != nil {
		t.Fatalf("passkey: %v", err)
	}
	return a
}

func TestVerifyPasskeyReturnsHandleAndFlags(t *testing.T) {
	v := webauthn.New()
	h := []byte("0123456789abcdef0123456789abcdef")
	k := softkey.New(softkey.ES256)
	k.UserHandle, k.UserVerified, k.BackupEligible, k.BackupState = h, true, true, true
	a := passkeyAnswer(t, v, k)
	if !bytes.Equal(a.UserHandle, h) || !a.UserVerified || !a.BackupEligible || !a.BackupState ||
		a.SignCount != k.SignCount || a.SignCount == 0 {
		t.Errorf("%+v, key count %d", a, k.SignCount)
	}

	// The flags are read, not assumed, and a response without a user handle
	// reports none.
	k = softkey.New(softkey.EdDSA)
	k.BackupEligible = true
	a = passkeyAnswer(t, v, k)
	if a.UserHandle != nil || !a.BackupEligible || a.BackupState {
		t.Errorf("%+v", a)
	}
}

func TestVerifyPasskeyReportsNoUV(t *testing.T) {
	k := softkey.New(softkey.ES256)
	k.UserVerified = false
	if a := passkeyAnswer(t, webauthn.New(), k); a.UserVerified || a.BackupEligible || a.BackupState {
		t.Errorf("%+v", a)
	}
}

func TestVerifyPasskeyChecksOriginAndRPID(t *testing.T) {
	v := webauthn.New()
	k := softkey.New(softkey.ES256)
	k.UserHandle = []byte("handle")
	cred := register(t, v, rp, k, origin)
	ch := challenge()
	good := get(t, k, origin, request(rpID, ch))
	if _, err := v.VerifyPasskey(rp, ch, *cred, good); err != nil {
		t.Fatalf("good answer: %v", err)
	}
	otherID := *cred
	otherID.ID = []byte("another credential")
	for name, c := range map[string]struct {
		cred fido.Credential
		resp []byte
	}{
		"other origin":     {*cred, get(t, k, "https://evil.com", request(rpID, ch))},
		"other RP ID":      {*cred, get(t, k, origin, request("evil.com", ch))},
		"other challenge":  {*cred, get(t, k, origin, request(rpID, challenge()))},
		"other credential": {otherID, good},
	} {
		if a, err := v.VerifyPasskey(rp, ch, c.cred, c.resp); a != nil || !errors.Is(err, fido.ErrBadResponse) {
			t.Errorf("%s: got %+v, %v", name, a, err)
		}
	}
}

func TestSoftKeyCredProps(t *testing.T) {
	v := webauthn.New()
	yes, no := true, false
	for _, want := range []*bool{nil, &yes, &no} {
		k := softkey.New(softkey.ES256)
		k.CredProps = want
		ch := challenge()
		resp := create(t, k, origin, creation(rpID, ch))
		if _, err := v.VerifyRegistration(rp, ch, nil, resp); err != nil {
			t.Fatalf("registration: %v", err)
		}
		rk, reported := fido.ReportedDiscoverable(resp)
		if reported != (want != nil) || rk != (want != nil && *want) {
			t.Errorf("credProps %v: got (%v, %v)", want, rk, reported)
		}
	}
}

func TestExtension(t *testing.T) {
	e := webauthn.Extension()
	if e.Name != "webauthn" || e.WebAuthn == nil {
		t.Fatalf("%+v", e)
	}
}
