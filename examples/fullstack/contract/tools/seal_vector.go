// Command seal_vector prints the test vectors of CONTRACT.md section 3.2: the
// keys HKDF derives from a fixed SESSION_SECRET and two cookies sealed with a
// fixed nonce. Every backend's sealing test opens these values. Standard
// library only; run it from the repository root:
//
//	go run examples/fullstack/contract/tools/seal_vector.go
package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
)

const secret = "0123456789abcdef0123456789abcdef"

func key(info string) []byte {
	k, err := hkdf.Key(sha256.New, []byte(secret), make([]byte, 32), info, 32)
	if err != nil {
		panic(err)
	}
	return k
}

func seal(k []byte, name, payload string) string {
	block, err := aes.NewCipher(k)
	if err != nil {
		panic(err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		panic(err)
	}
	nonce := []byte{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11}
	return base64.RawURLEncoding.EncodeToString(gcm.Seal(nonce, nonce, []byte(payload), []byte(name)))
}

func main() {
	sk, mk := key("chabi-example session v1"), key("chabi-example mfa v1")
	fmt.Println("session key:", hex.EncodeToString(sk))
	fmt.Println("mfa key:    ", hex.EncodeToString(mk))
	fmt.Println("session cookie chabi-vite-go:",
		seal(sk, "chabi-vite-go", `{"access_token":"a","refresh_token":"r","expires_at":1700000000,"session_id":"s"}`))
	fmt.Println("mfa cookie chabi-vite-go-mfa:",
		seal(mk, "chabi-vite-go-mfa", `{"mfa_token":"m","expires_at":1700000300}`))
}
