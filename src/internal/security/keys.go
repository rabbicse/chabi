package security

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/rabbicse/chabi/src/jwt"
)

// MinRSABits is the smallest signing key Chabi will load or generate.
const MinRSABits = 2048

// Key is one RSA signing key. Its ID is the base of the JWT "kid"; see publishedKeyID.
type Key struct {
	ID      string
	Private *rsa.PrivateKey
}

// KeyRing holds every loaded signing key. The key with the lexicographically
// greatest ID signs new tokens; all keys stay published in the JWKS so tokens
// signed before a rotation keep verifying until they expire.
//
// Every key is published once per supported algorithm, each time under its own
// key ID. A key ID therefore always means one algorithm, and the published set
// does not depend on which algorithms are configured: changing one needs no
// new key, earlier tokens keep verifying, and instances that are configured
// differently during a rollout accept each other's tokens.
type KeyRing struct {
	keys      map[string]*Key
	published map[string]publishedKey // by published key ID
	active    *Key
}

type publishedKey struct {
	key *Key
	alg jwt.Algorithm
}

// publishedKeyID is the "kid" of a key when used with alg. RS256 keeps the
// plain ID, which is what tokens carried before the algorithm was configurable.
func publishedKeyID(id string, alg jwt.Algorithm) string {
	if alg == jwt.RS256 {
		return id
	}
	return id + "-" + strings.ToLower(string(alg))
}

func NewKeyRing(keys ...*Key) (*KeyRing, error) {
	if len(keys) == 0 {
		return nil, errors.New("security: no signing keys")
	}
	r := &KeyRing{keys: make(map[string]*Key, len(keys)), published: map[string]publishedKey{}}
	for _, k := range keys {
		if k.Private.N.BitLen() < MinRSABits {
			return nil, fmt.Errorf("security: key %q is shorter than %d bits", k.ID, MinRSABits)
		}
		r.keys[k.ID] = k
		for _, alg := range jwt.Algorithms() {
			kid := publishedKeyID(k.ID, alg)
			if _, taken := r.published[kid]; taken {
				return nil, fmt.Errorf("security: key ID %q is ambiguous; rename one of the key files that produce it", kid)
			}
			r.published[kid] = publishedKey{key: k, alg: alg}
		}
		if r.active == nil || k.ID > r.active.ID {
			r.active = k
		}
	}
	return r, nil
}

// Signer returns a signer for the active key and the given algorithm.
func (r *KeyRing) Signer(alg jwt.Algorithm) jwt.Signer {
	return jwt.Signer{Key: r.active.Private, KeyID: publishedKeyID(r.active.ID, alg), Algorithm: alg}
}

// ActiveKeyID returns the ID of the key used for new tokens, without the
// algorithm suffix a token's "kid" may carry.
func (r *KeyRing) ActiveKeyID() string { return r.active.ID }

// PublicKey resolves a published key ID for the one algorithm it is bound to;
// it satisfies jwt.KeyFunc.
func (r *KeyRing) PublicKey(kid string, alg jwt.Algorithm) (*rsa.PublicKey, bool) {
	p, ok := r.published[kid]
	if !ok || p.alg != alg {
		return nil, false
	}
	return &p.key.Private.PublicKey, true
}

// JWKS returns the public half of every key for every supported algorithm, in
// stable order.
func (r *KeyRing) JWKS() jwt.JWKS {
	ids := make([]string, 0, len(r.keys))
	for id := range r.keys {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	set := jwt.JWKS{Keys: make([]jwt.JWK, 0, len(r.published))}
	for _, id := range ids {
		for _, alg := range jwt.Algorithms() {
			jwk := jwt.PublicJWK(publishedKeyID(id, alg), &r.keys[id].Private.PublicKey)
			jwk.Alg = string(alg)
			set.Keys = append(set.Keys, jwk)
		}
	}
	return set
}

// GenerateKeyFile writes a new unencrypted key to dir; see KeyDir.Generate.
func GenerateKeyFile(dir string, bits int, now time.Time) (string, error) {
	return KeyDir{Path: dir}.Generate(bits, now)
}

// LoadKeyRing loads the unencrypted keys in dir; see KeyDir.Load.
func LoadKeyRing(dir string) (*KeyRing, error) { return KeyDir{Path: dir}.Load() }

// LoadOrCreateKeyRing loads dir, generating a first unencrypted key when it
// holds none; see KeyDir.LoadOrCreate.
func LoadOrCreateKeyRing(dir string, bits int) (*KeyRing, bool, error) {
	return KeyDir{Path: dir}.LoadOrCreate(bits)
}

// KeyDir is a directory of signing keys, one <kid>.pem file per key.
//
// With a Secret, keys are encrypted at rest: AES-256-GCM under a key derived
// from the secret with PBKDF2-HMAC-SHA256 and a per-file random salt. The key
// ID is bound into the ciphertext as additional data, so a file renamed to
// another key ID fails to decrypt. A copy of the key directory, a backup or a
// volume snapshot is then useless without the secret, which is kept elsewhere
// (an environment variable from a secrets manager).
type KeyDir struct {
	Path   string
	Secret string

	iterations int // PBKDF2 work factor for new files; tests lower it
}

const (
	encryptedKeyType = "CHABI ENCRYPTED PRIVATE KEY"
	keyKDF           = "pbkdf2-sha256"
	keyCipher        = "aes-256-gcm"
	keyAADPrefix     = "chabi-signing-key:"
)

// ErrKeySecretRequired reports an encrypted key file found without a secret.
var ErrKeySecretRequired = errors.New("security: signing keys are encrypted; set CHABI_KEYS_ENCRYPTION_KEY")

func (d KeyDir) workFactor() int {
	if d.iterations > 0 {
		return d.iterations
	}
	return DefaultPBKDF2Iterations
}

// Generate writes a new RSA private key as <timestamp>.pem with 0600
// permissions and returns its key ID. It never overwrites a file.
func (d KeyDir) Generate(bits int, now time.Time) (string, error) {
	if bits < MinRSABits {
		return "", fmt.Errorf("security: RSA keys must be at least %d bits", MinRSABits)
	}
	if err := os.MkdirAll(d.Path, 0o700); err != nil {
		return "", err
	}
	key, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		return "", err
	}
	kid := now.UTC().Format("20060102T150405Z")
	block, err := d.encode(kid, key)
	if err != nil {
		return "", err
	}
	return kid, writeNewFile(filepath.Join(d.Path, kid+".pem"), pem.EncodeToMemory(block))
}

// Load loads every *.pem private key in the directory. The file name without
// extension is the key ID. Unencrypted PKCS#8 and PKCS#1 files are accepted,
// as are files encrypted by a KeyDir with the same Secret.
func (d KeyDir) Load() (*KeyRing, error) {
	files, err := filepath.Glob(filepath.Join(d.Path, "*.pem"))
	if err != nil {
		return nil, err
	}
	var keys []*Key
	for _, file := range files {
		kid := strings.TrimSuffix(filepath.Base(file), ".pem")
		priv, _, err := d.read(file, kid)
		if err != nil {
			return nil, err
		}
		keys = append(keys, &Key{ID: kid, Private: priv})
	}
	return NewKeyRing(keys...)
}

// LoadOrCreate loads the directory, generating a first key when it holds none.
func (d KeyDir) LoadOrCreate(bits int) (*KeyRing, bool, error) {
	files, _ := filepath.Glob(filepath.Join(d.Path, "*.pem"))
	created := false
	if len(files) == 0 {
		if _, err := d.Generate(bits, time.Now()); err != nil {
			return nil, false, err
		}
		created = true
	}
	ring, err := d.Load()
	return ring, created, err
}

// EncryptExisting encrypts, in place, every unencrypted key file in the
// directory and returns how many it converted. Each file is replaced by an
// atomic rename, so an interrupted run leaves either the old or the new file.
// It does nothing without a Secret.
func (d KeyDir) EncryptExisting() (int, error) {
	if d.Secret == "" {
		return 0, nil
	}
	files, err := filepath.Glob(filepath.Join(d.Path, "*.pem"))
	if err != nil {
		return 0, err
	}
	n := 0
	for _, file := range files {
		kid := strings.TrimSuffix(filepath.Base(file), ".pem")
		priv, encrypted, err := d.read(file, kid)
		if err != nil {
			return n, err
		}
		if encrypted {
			continue
		}
		block, err := d.encode(kid, priv)
		if err != nil {
			return n, err
		}
		tmp := file + ".tmp"
		os.Remove(tmp) // left over from an interrupted run; never a live key
		if err := writeNewFile(tmp, pem.EncodeToMemory(block)); err != nil {
			return n, err
		}
		if err := os.Rename(tmp, file); err != nil {
			os.Remove(tmp)
			return n, err
		}
		n++
	}
	return n, nil
}

// read parses one key file and reports whether it was encrypted.
func (d KeyDir) read(file, kid string) (*rsa.PrivateKey, bool, error) {
	data, err := os.ReadFile(file)
	if err != nil {
		return nil, false, err
	}
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, false, fmt.Errorf("security: %s is not PEM", file)
	}
	der := block.Bytes
	encrypted := block.Type == encryptedKeyType
	if encrypted {
		if der, err = d.decrypt(kid, block); err != nil {
			return nil, true, fmt.Errorf("security: %s: %w", file, err)
		}
	}
	priv, err := parseRSAPrivateKey(der)
	if err != nil {
		return nil, encrypted, fmt.Errorf("security: %s: %w", file, err)
	}
	return priv, encrypted, nil
}

// encode returns the PEM block for a key: PKCS#8, encrypted when there is a Secret.
func (d KeyDir) encode(kid string, key *rsa.PrivateKey) (*pem.Block, error) {
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, err
	}
	if d.Secret == "" {
		return &pem.Block{Type: "PRIVATE KEY", Bytes: der}, nil
	}
	salt := RandomBytes(16)
	iter := d.workFactor()
	aead, err := keyAEAD(d.Secret, salt, iter)
	if err != nil {
		return nil, err
	}
	nonce := RandomBytes(aead.NonceSize())
	sealed := aead.Seal(nonce, nonce, der, []byte(keyAADPrefix+kid))
	return &pem.Block{Type: encryptedKeyType, Headers: map[string]string{
		"Kdf": keyKDF, "Iterations": strconv.Itoa(iter),
		"Salt": base64.StdEncoding.EncodeToString(salt), "Cipher": keyCipher,
	}, Bytes: sealed}, nil
}

func (d KeyDir) decrypt(kid string, block *pem.Block) ([]byte, error) {
	if d.Secret == "" {
		return nil, ErrKeySecretRequired
	}
	h := block.Headers
	iter, err := strconv.Atoi(h["Iterations"])
	if h["Kdf"] != keyKDF || h["Cipher"] != keyCipher || err != nil || iter < 1000 || iter > 10_000_000 {
		return nil, errors.New("unsupported key encryption parameters")
	}
	salt, err := base64.StdEncoding.DecodeString(h["Salt"])
	if err != nil || len(salt) < 16 {
		return nil, errors.New("invalid key encryption salt")
	}
	aead, err := keyAEAD(d.Secret, salt, iter)
	if err != nil {
		return nil, err
	}
	if len(block.Bytes) < aead.NonceSize() {
		return nil, errors.New("truncated encrypted key")
	}
	nonce, sealed := block.Bytes[:aead.NonceSize()], block.Bytes[aead.NonceSize():]
	der, err := aead.Open(nil, nonce, sealed, []byte(keyAADPrefix+kid))
	if err != nil {
		return nil, errors.New("cannot decrypt: wrong CHABI_KEYS_ENCRYPTION_KEY, or the file was altered or renamed")
	}
	return der, nil
}

func keyAEAD(secret string, salt []byte, iter int) (cipher.AEAD, error) {
	kek, err := pbkdf2.Key(sha256.New, secret, salt, iter, 32)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(kek)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// writeNewFile creates path with 0600 permissions, failing if it exists, and
// flushes it to disk before returning.
func writeNewFile(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

func parseRSAPrivateKey(der []byte) (*rsa.PrivateKey, error) {
	if k, err := x509.ParsePKCS8PrivateKey(der); err == nil {
		if rk, ok := k.(*rsa.PrivateKey); ok {
			return rk, nil
		}
		return nil, errors.New("not an RSA private key")
	}
	return x509.ParsePKCS1PrivateKey(der)
}
