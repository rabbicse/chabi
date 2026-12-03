package opaque

import (
	"bytes"
	"crypto"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha512"
	"encoding/hex"
	"errors"
	"strings"
	"sync"
	"testing"

	"github.com/bytemare/ecc"
	"github.com/bytemare/ksf"
	opaquelib "github.com/bytemare/opaque"
	"github.com/bytemare/opaque/message"

	"github.com/rabbicse/chabi/src/internal/pake"
)

// The client side of the suite, as every Chabi client must run it.
func clientConfiguration() *opaquelib.Configuration {
	return &opaquelib.Configuration{
		OPRF: opaquelib.RistrettoSha512,
		AKE:  opaquelib.RistrettoSha512,
		KSF:  ksf.Argon2id,
		KDF:  crypto.SHA512,
		MAC:  crypto.SHA512,
		Hash: crypto.SHA512,
	}
}

func clientOptions() *opaquelib.ClientOptions {
	return &opaquelib.ClientOptions{
		KSFParameters: []uint64{3, 65536, 4},
		KSFSalt:       make([]byte, 16),
		KSFLength:     64,
	}
}

func newClient(t *testing.T) *opaquelib.Client {
	t.Helper()
	c, err := opaquelib.NewClient(clientConfiguration())
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func randomKey(t *testing.T) []byte {
	t.Helper()
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}
	return key
}

func newServer(t *testing.T, key []byte) pake.Server {
	t.Helper()
	s, err := New(key)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// register runs a whole registration with the library's client and returns
// the record the server would store.
func register(t *testing.T, s pake.Server, credentialID, password string) []byte {
	t.Helper()
	c := newClient(t)
	req, err := c.RegistrationInit([]byte(password))
	if err != nil {
		t.Fatal(err)
	}
	respBytes, err := s.RegistrationResponse([]byte(credentialID), req.Serialize())
	if err != nil {
		t.Fatal(err)
	}
	resp, err := c.Deserialize.RegistrationResponse(respBytes)
	if err != nil {
		t.Fatal(err)
	}
	upload, _, err := c.RegistrationFinalize(resp, nil, nil, clientOptions())
	if err != nil {
		t.Fatal(err)
	}
	record, err := s.CheckRecord(upload.Serialize())
	if err != nil {
		t.Fatal(err)
	}
	return record
}

// signIn runs a sign-in with the library's client. It returns the client's
// error, if the client gave up, or else FinishLogin's.
func signIn(t *testing.T, s pake.Server, credentialID string, record []byte, password string, opts *opaquelib.ClientOptions) error {
	t.Helper()
	c := newClient(t)
	ke1, err := c.GenerateKE1([]byte(password))
	if err != nil {
		t.Fatal(err)
	}
	ke2Bytes, clientMAC, err := s.StartLogin([]byte(credentialID), record, ke1.Serialize())
	if err != nil {
		t.Fatal(err)
	}
	ke2, err := c.Deserialize.KE2(ke2Bytes)
	if err != nil {
		t.Fatal(err)
	}
	var ke3 *message.KE3
	if opts == nil {
		ke3, _, _, err = c.GenerateKE3(ke2, nil, nil)
	} else {
		ke3, _, _, err = c.GenerateKE3(ke2, nil, nil, opts)
	}
	if err != nil {
		return err
	}
	return s.FinishLogin(ke3.Serialize(), clientMAC)
}

func TestRegisterAndSignIn(t *testing.T) {
	t.Parallel()
	s := newServer(t, randomKey(t))
	record := register(t, s, "t:r1", "correct horse")

	if err := signIn(t, s, "t:r1", record, "correct horse", clientOptions()); err != nil {
		t.Fatalf("right password: %v", err)
	}
	if err := signIn(t, s, "t:r1", record, "wrong horse", clientOptions()); err == nil {
		t.Fatal("a wrong password signed in")
	}
	// A client that sends a made-up proof is refused by the server.
	c := newClient(t)
	ke1, err := c.GenerateKE1([]byte("anything"))
	if err != nil {
		t.Fatal(err)
	}
	_, clientMAC, err := s.StartLogin([]byte("t:r1"), record, ke1.Serialize())
	if err != nil {
		t.Fatal(err)
	}
	if err := s.FinishLogin(randomBytes(t, 64), clientMAC); !errors.Is(err, pake.ErrAuthentication) {
		t.Fatalf("made-up proof: got %v, want ErrAuthentication", err)
	}
}

func TestSameKeySameServer(t *testing.T) {
	t.Parallel()
	key := randomKey(t)
	a, b := newServer(t, key), newServer(t, key)
	record := register(t, a, "t:r1", "correct horse")
	if err := signIn(t, b, "t:r1", record, "correct horse", clientOptions()); err != nil {
		t.Fatalf("a second server with the same key: %v", err)
	}
}

func TestOtherKeyFails(t *testing.T) {
	t.Parallel()
	record := register(t, newServer(t, randomKey(t)), "t:r1", "correct horse")
	if err := signIn(t, newServer(t, randomKey(t)), "t:r1", record, "correct horse", clientOptions()); err == nil {
		t.Fatal("a server with another key accepted the sign-in")
	}
}

// TestKeyDerivation checks that the OPRF seed and the server's key pair are
// derived from the key exactly as the Global Constraints say, by comparing
// with a library server given that key material directly.
func TestKeyDerivation(t *testing.T) {
	key := randomKey(t)
	seed, err := hkdf.Key(sha512.New, key, nil, "chabi opaque oprf seed v1", 64)
	if err != nil {
		t.Fatal(err)
	}
	akeSeed, err := hkdf.Key(sha512.New, key, nil, "chabi opaque ake key v1", 64)
	if err != nil {
		t.Fatal(err)
	}
	sk := ecc.Ristretto255Sha512.HashToScalar(akeSeed, []byte("chabi-opaque-ake-v1"))
	want, err := opaquelib.NewServer(clientConfiguration())
	if err != nil {
		t.Fatal(err)
	}
	if err := want.SetKeyMaterial(&opaquelib.ServerKeyMaterial{
		PrivateKey:     sk,
		PublicKeyBytes: ecc.Ristretto255Sha512.Base().Multiply(sk).Encode(),
		OPRFGlobalSeed: seed,
	}); err != nil {
		t.Fatal(err)
	}

	req, err := newClient(t).RegistrationInit([]byte("x"))
	if err != nil {
		t.Fatal(err)
	}
	wantResp, err := want.RegistrationResponse(req, []byte("t:r1"), nil)
	if err != nil {
		t.Fatal(err)
	}
	got, err := newServer(t, key).RegistrationResponse([]byte("t:r1"), req.Serialize())
	if err != nil {
		t.Fatal(err)
	}
	// The evaluated element shows the OPRF seed, the rest the public key.
	if !bytes.Equal(got, wantResp.Serialize()) {
		t.Fatalf("registration response:\n got %x\nwant %x", got, wantResp.Serialize())
	}
}

func TestNewRefusesShortKeys(t *testing.T) {
	for _, n := range []int{0, 16, 31} {
		key := bytes.Repeat([]byte{0xA5}, n)
		s, err := New(key)
		if err == nil || s != nil {
			t.Fatalf("New accepted a %d-byte key", n)
		}
		if n > 0 && strings.Contains(err.Error(), string(key)) {
			t.Fatal("the error contains the key")
		}
	}
	if _, err := New(bytes.Repeat([]byte{0xA5}, 32)); err != nil {
		t.Fatalf("a 32-byte key: %v", err)
	}
}

func TestFakeLoginIsStable(t *testing.T) {
	t.Parallel()
	key := randomKey(t)
	s := newServer(t, key)
	const fakeID = "t:a@x.test"

	// The server's public key, as any client sees it in a registration.
	reg, err := newClient(t).RegistrationInit([]byte("x"))
	if err != nil {
		t.Fatal(err)
	}
	regResp, err := s.RegistrationResponse([]byte("t:other"), reg.Serialize())
	if err != nil {
		t.Fatal(err)
	}
	serverPublicKey := regResp[32:]

	// The fake masking key, derived here exactly as the Global Constraints say.
	maskingKey, err := hkdf.Key(sha512.New, key, nil, "chabi opaque fake masking v1"+fakeID, 64)
	if err != nil {
		t.Fatal(err)
	}

	for i := range 2 {
		c := newClient(t)
		ke1, err := c.GenerateKE1([]byte("a guess"))
		if err != nil {
			t.Fatal(err)
		}
		ke2Bytes, clientMAC, err := s.StartFakeLogin([]byte(fakeID), ke1.Serialize())
		if err != nil {
			t.Fatal(err)
		}
		ke2, err := c.Deserialize.KE2(ke2Bytes)
		if err != nil {
			t.Fatalf("call %d: the fake ke2 is not well formed: %v", i, err)
		}
		if _, _, _, err := c.GenerateKE3(ke2, nil, nil, clientOptions()); err == nil {
			t.Fatalf("call %d: the client recovered credentials from a fake record", i)
		}

		// Unmasked with the fake masking key, the response holds the server's
		// real public key and an all-zero envelope, on every call.
		cr := ke2.CredentialResponse
		pad, err := hkdf.Expand(sha512.New, maskingKey, string(cr.MaskingNonce)+"CredentialResponsePad", len(cr.MaskedResponse))
		if err != nil {
			t.Fatal(err)
		}
		plain := make([]byte, len(pad))
		for j := range pad {
			plain[j] = pad[j] ^ cr.MaskedResponse[j]
		}
		if !bytes.Equal(plain[:32], serverPublicKey) {
			t.Fatalf("call %d: the fake response does not unmask to the server's public key", i)
		}
		if !bytes.Equal(plain[32:], make([]byte, 96)) {
			t.Fatalf("call %d: the fake envelope is not all zeros", i)
		}

		if err := s.FinishLogin(randomBytes(t, 64), clientMAC); !errors.Is(err, pake.ErrAuthentication) {
			t.Fatalf("call %d: FinishLogin on a fake sign-in: got %v, want ErrAuthentication", i, err)
		}
	}

	// The whole fake record is the same every time and follows the Global
	// Constraints: the client public key too.
	impl := s.(*opaqueServer)
	r1, err := impl.fakeRecord([]byte(fakeID))
	if err != nil {
		t.Fatal(err)
	}
	r2, err := impl.fakeRecord([]byte(fakeID))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(r1.Serialize(), r2.Serialize()) {
		t.Fatal("two fake records for the same ID differ")
	}
	seed, err := hkdf.Key(sha512.New, key, nil, "chabi opaque fake client v1"+fakeID, 64)
	if err != nil {
		t.Fatal(err)
	}
	sk := ecc.Ristretto255Sha512.HashToScalar(seed, []byte("chabi-opaque-fake-v1"))
	if want := ecc.Ristretto255Sha512.Base().Multiply(sk).Encode(); !bytes.Equal(r1.ClientPublicKey.Encode(), want) {
		t.Fatal("the fake client public key is not the one the Global Constraints derive")
	}
	if !bytes.Equal(r1.MaskingKey, maskingKey) {
		t.Fatal("the fake masking key is not the one the Global Constraints derive")
	}
	other, err := impl.fakeRecord([]byte("t:b@x.test"))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(other.MaskingKey, r1.MaskingKey) || other.ClientPublicKey.Equal(r1.ClientPublicKey) {
		t.Fatal("two fake IDs share a fake record")
	}
}

func TestBadMessages(t *testing.T) {
	s := newServer(t, randomKey(t))
	bad := func(what string, err error) {
		t.Helper()
		if !errors.Is(err, pake.ErrBadMessage) {
			t.Errorf("%s: got %v, want ErrBadMessage", what, err)
		}
	}
	garbage := bytes.Repeat([]byte{0xff}, 32) // not a canonical ristretto255 encoding

	req, err := newClient(t).RegistrationInit([]byte("x"))
	if err != nil {
		t.Fatal(err)
	}
	_, err = s.RegistrationResponse([]byte("t:r"), req.Serialize()[:31])
	bad("truncated request", err)
	_, err = s.RegistrationResponse([]byte("t:r"), garbage)
	bad("garbage request", err)
	_, err = s.RegistrationResponse([]byte("t:r"), make([]byte, 32))
	bad("identity request", err)
	_, err = s.RegistrationResponse([]byte("t:r"), nil)
	bad("empty request", err)

	// A well-formed upload, made up rather than registered (that would need
	// the KSF): a public key, a masking key and an envelope.
	sk := ecc.Ristretto255Sha512.NewScalar().Random()
	pk := ecc.Ristretto255Sha512.Base().Multiply(sk).Encode()
	upload := bytes.Join([][]byte{pk, randomBytes(t, 64), randomBytes(t, 96)}, nil)
	got, err := s.CheckRecord(upload)
	if err != nil {
		t.Fatalf("well-formed upload: %v", err)
	}
	if !bytes.Equal(got, upload) {
		t.Fatal("CheckRecord changed a well-formed upload")
	}
	_, err = s.CheckRecord(upload[:len(upload)-1])
	bad("truncated upload", err)
	_, err = s.CheckRecord(append(upload, 0))
	bad("long upload", err)
	_, err = s.CheckRecord(bytes.Join([][]byte{garbage, upload[32:]}, nil))
	bad("garbage public key in upload", err)
	_, err = s.CheckRecord(bytes.Join([][]byte{make([]byte, 32), upload[32:]}, nil))
	bad("identity public key in upload", err)
	_, err = s.CheckRecord(bytes.Join([][]byte{pk, make([]byte, 64), upload[96:]}, nil))
	bad("all-zero masking key in upload", err)

	ke1, err := newClient(t).GenerateKE1([]byte("x"))
	if err != nil {
		t.Fatal(err)
	}
	for name, k := range map[string][]byte{
		"truncated ke1": ke1.Serialize()[:95],
		"garbage ke1":   bytes.Repeat([]byte{0xff}, 96),
		"empty ke1":     nil,
	} {
		_, _, err = s.StartLogin([]byte("t:r"), upload, k)
		bad(name+" (StartLogin)", err)
		_, _, err = s.StartFakeLogin([]byte("t:a@x.test"), k)
		bad(name+" (StartFakeLogin)", err)
	}
	if _, _, err := s.StartLogin([]byte("t:r"), upload, ke1.Serialize()); err != nil {
		t.Fatalf("well-formed ke1: %v", err)
	}

	mac := randomBytes(t, 64)
	err = s.FinishLogin(randomBytes(t, 63), mac)
	bad("truncated ke3", err)
	err = s.FinishLogin(make([]byte, 64), mac)
	bad("all-zero ke3", err)
	err = s.FinishLogin(nil, mac)
	bad("empty ke3", err)
}

// TestRFC9807Vectors runs the real test vectors for ristretto255-SHA512 from
// RFC 9807, Appendix C.1.1 and C.1.2, through the library's exported API. The
// vectors use the identity KSF and the context "OPAQUE-POC", so they run on
// the library directly, not through New.
func TestRFC9807Vectors(t *testing.T) {
	type vector struct {
		name                                     string
		clientIdentity, serverIdentity           string
		ke2, ke3, registrationUpload, sessionKey string
	}
	const (
		context              = "4f50415155452d504f43"
		oprfSeed             = "f433d0227b0b9dd54f7c4422b600e764e47fb503f1f9a0f0a47c6606b054a7fdc65347f1a08f277e22358bbabe26f823fca82c7848e9a75661f4ec5d5c1989ef"
		credentialIdentifier = "31323334"
		password             = "436f7272656374486f72736542617474657279537461706c65"
		envelopeNonce        = "ac13171b2f17bc2c74997f0fce1e1f35bec6b91fe2e12dbd323d23ba7a38dfec"
		maskingNonce         = "38fe59af0df2c79f57b8780278f5ae47355fe1f817119041951c80f612fdfc6d"
		serverPrivateKey     = "47451a85372f8b3537e249d7b54188091fb18edde78094b43e2ba42b5eb89f0d"
		serverPublicKey      = "b2fe7af9f48cc502d016729d2fe25cdd433f2c4bc904660b2a382c9b79df1a78"
		serverNonce          = "71cd9960ecef2fe0d0f7494986fa3d8b2bb01963537e60efb13981e138e3d4a1"
		clientNonce          = "da7e07376d6d6f034cfa9bb537d11b8c6b4238c334333d1f0aebb380cae6a6cc"
		clientKeyshareSeed   = "82850a697b42a505f5b68fcdafce8c31f0af2b581f063cf1091933541936304b"
		serverKeyshareSeed   = "05a4f54206eef1ba2f615bc0aa285cb22f26d1153b5b40a1e85ff80da12f982f"
		blindRegistration    = "76cfbfe758db884bebb33582331ba9f159720ca8784a2a070a265d9c2d6abe01"
		blindLogin           = "6ecc102d2e7a7cf49617aad7bbe188556792d4acd60a1a8a8d2b65d4b0790308"

		registrationRequest  = "5059ff249eb1551b7ce4991f3336205bde44a105a032e747d21bf382e75f7a71"
		registrationResponse = "7408a268083e03abc7097fc05b587834539065e86fb0c7b6342fcf5e01e5b019b2fe7af9f48cc502d016729d2fe25cdd433f2c4bc904660b2a382c9b79df1a78"
		ke1                  = "c4dedb0ba6ed5d965d6f250fbe554cd45cba5dfcce3ce836e4aee778aa3cd44dda7e07376d6d6f034cfa9bb537d11b8c6b4238c334333d1f0aebb380cae6a6cc6e29bee50701498605b2c085d7b241ca15ba5c32027dd21ba420b94ce60da326"
		exportKey            = "1ef15b4fa99e8a852412450ab78713aad30d21fa6966c9b8c9fb3262a970dc62950d4dd4ed62598229b1b72794fc0335199d9f7fcc6eaedde92cc04870e63f16"
		uploadPrefix         = "76a845464c68a5d2f7e442436bb1424953b17d3e2e289ccbaccafb57ac5c36751ac5844383c7708077dea41cbefe2fa15724f449e535dd7dd562e66f5ecfb95864eadddec9db5874959905117dad40a4524111849799281fefe3c51fa82785c5"
	)
	vectors := []vector{{
		name:               "C.1.1",
		registrationUpload: uploadPrefix + envelopeNonce + "634b0f5b96109c198a8027da51854c35bee90d1e1c781806d07d49b76de6a28b8d9e9b6c93b9f8b64d16dddd9c5bfb5fea48ee8fd2f75012a8b308605cdd8ba5",
		ke2:                "7e308140890bcde30cbcea28b01ea1ecfbd077cff62c4def8efa075aabcbb47138fe59af0df2c79f57b8780278f5ae47355fe1f817119041951c80f612fdfc6dd6ec60bcdb26dc455ddf3e718f1020490c192d70dfc7e403981179d8073d1146a4f9aa1ced4e4cd984c657eb3b54ced3848326f70331953d91b02535af44d9fedc80188ca46743c52786e0382f95ad85c08f6afcd1ccfbff95e2bdeb015b166c6b20b92f832cc6df01e0b86a7efd92c1c804ff865781fa93f2f20b446c8371b671cd9960ecef2fe0d0f7494986fa3d8b2bb01963537e60efb13981e138e3d4a1c4f62198a9d6fa9170c42c3c71f1971b29eb1d5d0bd733e40816c91f7912cc4a660c48dae03e57aaa38f3d0cffcfc21852ebc8b405d15bd6744945ba1a93438a162b6111699d98a16bb55b7bdddfe0fc5608b23da246e7bd73b47369169c5c90",
		ke3:                "4455df4f810ac31a6748835888564b536e6da5d9944dfea9e34defb9575fe5e2661ef61d2ae3929bcf57e53d464113d364365eb7d1a57b629707ca48da18e442",
		sessionKey:         "42afde6f5aca0cfa5c163763fbad55e73a41db6b41bc87b8e7b62214a8eedc6731fa3cb857d657ab9b3764b89a84e91ebcb4785166fbb02cedfcbdfda215b96f",
	}, {
		name:               "C.1.2",
		clientIdentity:     "616c696365",
		serverIdentity:     "626f62",
		registrationUpload: uploadPrefix + envelopeNonce + "1ac902dc5589e9a5f0de56ad685ea8486210ef41449cd4d8712828913c5d2b680b2b3af4a26c765cff329bfb66d38ecf1d6cfa9e7a73c222c6efe0d9520f7d7c",
		ke2:                "7e308140890bcde30cbcea28b01ea1ecfbd077cff62c4def8efa075aabcbb47138fe59af0df2c79f57b8780278f5ae47355fe1f817119041951c80f612fdfc6dd6ec60bcdb26dc455ddf3e718f1020490c192d70dfc7e403981179d8073d1146a4f9aa1ced4e4cd984c657eb3b54ced3848326f70331953d91b02535af44d9fea502150b67fe36795dd8914f164e49f81c7688a38928372134b7dccd50e09f8fed9518b7b2f94835b3c4fe4c8475e7513f20eb97ff0568a39caee3fd6251876f71cd9960ecef2fe0d0f7494986fa3d8b2bb01963537e60efb13981e138e3d4a1c4f62198a9d6fa9170c42c3c71f1971b29eb1d5d0bd733e40816c91f7912cc4a292371e7809a9031743e943fb3b56f51de903552fc91fba4e7419029951c3970b2e2f0a9dea218d22e9e4e0000855bb6421aa3610d6fc0f4033a6517030d4341",
		ke3:                "7a026de1d6126905736c3f6d92463a08d209833eb793e46d0f7f15b3e0f62c7643763c02bbc6b8d3d15b63250cae98171e9260f1ffa789750f534ac11a0176d5",
		sessionKey:         "ae7951123ab5befc27e62e63f52cf472d6236cb386c968cc47b7e34f866aa4bc7638356a73cfce92becf39d6a7d32a1861f12130e824241fe6cab34fbd471a57",
	}}

	h := func(s string) []byte {
		t.Helper()
		if s == "" {
			return nil
		}
		b, err := hex.DecodeString(s)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	scalar := func(s string) *ecc.Scalar {
		t.Helper()
		sc := ecc.Ristretto255Sha512.NewScalar()
		if err := sc.Decode(h(s)); err != nil {
			t.Fatal(err)
		}
		return sc
	}
	equal := func(what string, got, want []byte) {
		t.Helper()
		if !bytes.Equal(got, want) {
			t.Fatalf("%s:\n got %x\nwant %x", what, got, want)
		}
	}

	for _, v := range vectors {
		t.Run(v.name, func(t *testing.T) {
			conf := &opaquelib.Configuration{
				OPRF:    opaquelib.RistrettoSha512,
				AKE:     opaquelib.RistrettoSha512,
				KSF:     0, // the identity KSF, which the vectors use
				KDF:     crypto.SHA512,
				MAC:     crypto.SHA512,
				Hash:    crypto.SHA512,
				Context: h(context),
			}
			sk := scalar(serverPrivateKey)
			equal("server public key", ecc.Ristretto255Sha512.Base().Multiply(sk).Encode(), h(serverPublicKey))
			srv, err := opaquelib.NewServer(conf)
			if err != nil {
				t.Fatal(err)
			}
			if err := srv.SetKeyMaterial(&opaquelib.ServerKeyMaterial{
				PrivateKey:     sk,
				PublicKeyBytes: h(serverPublicKey),
				OPRFGlobalSeed: h(oprfSeed),
				Identity:       h(v.serverIdentity),
			}); err != nil {
				t.Fatal(err)
			}

			// Registration.
			client, err := opaquelib.NewClient(conf)
			if err != nil {
				t.Fatal(err)
			}
			req, err := client.RegistrationInit(h(password), &opaquelib.ClientOptions{OPRFBlind: scalar(blindRegistration)})
			if err != nil {
				t.Fatal(err)
			}
			equal("registration_request", req.Serialize(), h(registrationRequest))
			resp, err := srv.RegistrationResponse(req, h(credentialIdentifier), nil)
			if err != nil {
				t.Fatal(err)
			}
			equal("registration_response", resp.Serialize(), h(registrationResponse))
			upload, regExportKey, err := client.RegistrationFinalize(resp, h(v.clientIdentity), h(v.serverIdentity),
				&opaquelib.ClientOptions{RegistrationEnvelopeNonce: h(envelopeNonce)})
			if err != nil {
				t.Fatal(err)
			}
			equal("registration_upload", upload.Serialize(), h(v.registrationUpload))
			equal("export_key (registration)", regExportKey, h(exportKey))

			// Sign-in.
			client, err = opaquelib.NewClient(conf)
			if err != nil {
				t.Fatal(err)
			}
			k1, err := client.GenerateKE1(h(password), &opaquelib.ClientOptions{
				OPRFBlind: scalar(blindLogin),
				AKE:       &opaquelib.AKEOptions{SecretKeyShareSeed: h(clientKeyshareSeed), Nonce: h(clientNonce)},
			})
			if err != nil {
				t.Fatal(err)
			}
			equal("KE1", k1.Serialize(), h(ke1))
			record, err := srv.Deserialize.RegistrationRecord(h(v.registrationUpload))
			if err != nil {
				t.Fatal(err)
			}
			k2, out, err := srv.GenerateKE2(k1, &opaquelib.ClientRecord{
				RegistrationRecord:   record,
				CredentialIdentifier: h(credentialIdentifier),
				ClientIdentity:       h(v.clientIdentity),
			}, &opaquelib.ServerOptions{
				MaskingNonce: h(maskingNonce),
				AKE:          &opaquelib.AKEOptions{SecretKeyShareSeed: h(serverKeyshareSeed), Nonce: h(serverNonce)},
			})
			if err != nil {
				t.Fatal(err)
			}
			equal("KE2", k2.Serialize(), h(v.ke2))
			k3, clientSessionKey, loginExportKey, err := client.GenerateKE3(k2, h(v.clientIdentity), h(v.serverIdentity))
			if err != nil {
				t.Fatal(err)
			}
			equal("KE3", k3.Serialize(), h(v.ke3))
			equal("client session_key", clientSessionKey, h(v.sessionKey))
			equal("export_key (sign-in)", loginExportKey, h(exportKey))
			equal("server client MAC", out.ClientMAC, h(v.ke3))
			equal("server session_key", out.SessionSecret, h(v.sessionKey))
			if err := srv.LoginFinish(k3, out.ClientMAC); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestSuitePinned(t *testing.T) {
	t.Parallel()
	// OPRF ristretto255 (1), AKE ristretto255 (1), KSF Argon2id (1), KDF, MAC
	// and hash SHA-512 (crypto.SHA512 = 7), then an empty context (0x0000).
	want := []byte{1, 1, 1, 7, 7, 7, 0, 0}
	if got := suiteConfiguration().Serialize(); !bytes.Equal(got, want) {
		t.Fatalf("the suite changed: got %x, want %x", got, want)
	}
	if got := clientConfiguration().Serialize(); !bytes.Equal(got, want) {
		t.Fatalf("the test client's suite differs from the server's: %x", got)
	}

	// A client that runs the KSF with the library's defaults (no salt, a
	// 32-byte output) cannot sign in to a record registered with the pinned
	// options.
	s := newServer(t, randomKey(t))
	record := register(t, s, "t:r1", "correct horse")
	if err := signIn(t, s, "t:r1", record, "correct horse", nil); err == nil {
		t.Fatal("a client with the library's default KSF options signed in")
	}
}

// TestConcurrentUse runs every server method from several goroutines at
// once, for the race detector.
func TestConcurrentUse(t *testing.T) {
	s := newServer(t, randomKey(t))
	req, err := newClient(t).RegistrationInit([]byte("x"))
	if err != nil {
		t.Fatal(err)
	}
	ke1, err := newClient(t).GenerateKE1([]byte("x"))
	if err != nil {
		t.Fatal(err)
	}
	sk := ecc.Ristretto255Sha512.NewScalar().Random()
	upload := bytes.Join([][]byte{ecc.Ristretto255Sha512.Base().Multiply(sk).Encode(), randomBytes(t, 64), randomBytes(t, 96)}, nil)
	ke3 := randomBytes(t, 64)
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			if _, err := s.RegistrationResponse([]byte("t:r1"), req.Serialize()); err != nil {
				t.Error(err)
			}
			record, err := s.CheckRecord(upload)
			if err != nil {
				t.Error(err)
				return
			}
			if _, _, err := s.StartLogin([]byte("t:r1"), record, ke1.Serialize()); err != nil {
				t.Error(err)
			}
			_, mac, err := s.StartFakeLogin([]byte("t:a@x.test"), ke1.Serialize())
			if err != nil {
				t.Error(err)
				return
			}
			if err := s.FinishLogin(ke3, mac); !errors.Is(err, pake.ErrAuthentication) {
				t.Errorf("FinishLogin: %v", err)
			}
		})
	}
	wg.Wait()
}

func TestExtension(t *testing.T) {
	ext := Extension()
	if ext.Name != "opaque" || ext.OPAQUE == nil {
		t.Fatalf("Extension() = %+v", ext)
	}
	if ext.HTTP != nil || ext.Serve != nil || ext.Database != nil || ext.Cache != nil {
		t.Fatal("the extension provides more than OPAQUE")
	}
	s, err := ext.OPAQUE(randomKey(t))
	if err != nil || s == nil {
		t.Fatalf("ext.OPAQUE: %v", err)
	}
}

func randomBytes(t *testing.T, n int) []byte {
	t.Helper()
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return b
}
