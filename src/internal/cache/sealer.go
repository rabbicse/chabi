package cache

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"time"
)

// MinSecretLength is the shortest secret NewSealer accepts.
const MinSecretLength = 32

// Sealer encrypts and authenticates cached values. Each value is tied to its
// key and carries its own expiry time, so someone who can write to the shared
// server cannot read, change, forge, move or (after it expires) replay one.
type Sealer struct {
	aead   cipher.AEAD
	keyMAC []byte
}

// NewSealer derives its keys from a secret that every instance shares.
func NewSealer(secret string) (*Sealer, error) {
	if len(secret) < MinSecretLength {
		return nil, errors.New("cache: the secret must be at least 32 characters")
	}
	block, err := aes.NewCipher(mac([]byte(secret), "chabi cache values v1"))
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return &Sealer{aead: aead, keyMAC: mac([]byte(secret), "chabi cache keys v1")}, nil
}

func mac(key []byte, msg string) []byte {
	h := hmac.New(sha256.New, key)
	h.Write([]byte(msg))
	return h.Sum(nil)
}

// Key names a record without showing its ID, which may be an IP address.
func (s *Sealer) Key(kind, id string) string {
	return "chabi:" + kind + ":" + base64.RawURLEncoding.EncodeToString(mac(s.keyMAC, kind+"\x00"+id))
}

// Seal encrypts a value that Open will accept under this key until expires.
// loaded is when the caller began reading it from the main database.
func (s *Sealer) Seal(key string, value []byte, loaded, expires time.Time) []byte {
	plain := binary.BigEndian.AppendUint64(nil, uint64(loaded.UnixNano()))
	plain = binary.BigEndian.AppendUint64(plain, uint64(expires.UnixNano()))
	nonce := make([]byte, s.aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		panic(err) // the system's random source has failed; nothing is safe
	}
	return s.aead.Seal(nonce, nonce, append(plain, value...), []byte(key))
}

// Open returns the value and when it was loaded, or false if it is damaged,
// forged, from another key or expired. Callers treat all of these as a miss.
func (s *Sealer) Open(key string, sealed []byte, now time.Time) (value []byte, loaded time.Time, ok bool) {
	n := s.aead.NonceSize()
	if len(sealed) < n {
		return nil, time.Time{}, false
	}
	plain, err := s.aead.Open(nil, sealed[:n], sealed[n:], []byte(key))
	if err != nil || len(plain) < 16 || now.UnixNano() >= int64(binary.BigEndian.Uint64(plain[8:])) {
		return nil, time.Time{}, false
	}
	return plain[16:], time.Unix(0, int64(binary.BigEndian.Uint64(plain))), true
}
