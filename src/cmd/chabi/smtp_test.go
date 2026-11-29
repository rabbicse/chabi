package main

import (
	"bufio"
	"net"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"
)

// smtpMail is one message received by testSMTP.
type smtpMail struct{ from, rcpt, data string }

// testSMTP is a minimal standard-library SMTP server that accepts any number
// of sessions (EHLO, MAIL, RCPT, DATA, QUIT) and queues what it receives.
type testSMTP struct {
	ln    net.Listener
	mails chan smtpMail
	wg    sync.WaitGroup
	mu    sync.Mutex
	conns map[net.Conn]struct{}
}

func startSMTP(t *testing.T, addr string) *testSMTP {
	t.Helper()
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	s := &testSMTP{ln: ln, mails: make(chan smtpMail, 32), conns: map[net.Conn]struct{}{}}
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			s.mu.Lock()
			s.conns[c] = struct{}{}
			s.mu.Unlock()
			s.wg.Add(1)
			go func() {
				defer s.wg.Done()
				defer func() {
					c.Close()
					s.mu.Lock()
					delete(s.conns, c)
					s.mu.Unlock()
				}()
				s.session(c)
			}()
		}
	}()
	t.Cleanup(s.close)
	return s
}

func (s *testSMTP) close() {
	s.ln.Close()
	s.mu.Lock()
	for c := range s.conns {
		c.Close()
	}
	s.mu.Unlock()
	s.wg.Wait()
}

func (s *testSMTP) session(c net.Conn) {
	c.SetDeadline(time.Now().Add(5 * time.Second))
	r := bufio.NewReader(c)
	reply := func(line string) bool { _, err := c.Write([]byte(line + "\r\n")); return err == nil }
	if !reply("220 test ESMTP") {
		return
	}
	var m smtpMail
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return
		}
		line = strings.TrimRight(line, "\r\n")
		switch cmd := strings.ToUpper(line); {
		case strings.HasPrefix(cmd, "EHLO"), strings.HasPrefix(cmd, "HELO"):
			reply("250 test")
		case strings.HasPrefix(cmd, "MAIL FROM:"):
			m.from = strings.Trim(line[len("MAIL FROM:"):], " <>")
			reply("250 ok")
		case strings.HasPrefix(cmd, "RCPT TO:"):
			m.rcpt = strings.Trim(line[len("RCPT TO:"):], " <>")
			reply("250 ok")
		case cmd == "DATA":
			reply("354 go ahead")
			var b strings.Builder
			for {
				l, err := r.ReadString('\n')
				if err != nil {
					return
				}
				if l == ".\r\n" {
					break
				}
				b.WriteString(l)
			}
			m.data = b.String()
			reply("250 queued")
			select {
			case s.mails <- m:
			default:
			}
		case cmd == "QUIT":
			reply("221 bye")
			return
		default:
			reply("502 not implemented")
		}
	}
}

// waitFor returns the next message addressed to rcpt, failing after d.
func (s *testSMTP) waitFor(t *testing.T, rcpt string, d time.Duration) smtpMail {
	t.Helper()
	deadline := time.After(d)
	for {
		select {
		case m := <-s.mails:
			if m.rcpt == rcpt {
				return m
			}
		case <-deadline:
			t.Fatalf("no email to %s within %v", rcpt, d)
		}
	}
}

var verifyToken = regexp.MustCompile(`chv_[A-Za-z0-9_-]+`)

func smtpEnv(addr string) map[string]string {
	host, port, _ := net.SplitHostPort(addr)
	return map[string]string{
		"CHABI_MAILER": "smtp", "CHABI_SMTP_HOST": host, "CHABI_SMTP_PORT": port,
		"CHABI_SMTP_FROM": "chabi@example.test",
		// The {token} placeholder is required by config validation.
		"CHABI_EMAIL_VERIFICATION_URL": "https://app.example.test/verify?token={token}",
	}
}

// smtpClient creates a tenant and application and returns the client credentials.
func smtpClient(t *testing.T, in *instance) string {
	t.Helper()
	status, tenant := in.call("POST", "/api/v1/tenants", testAdminKey, map[string]any{"slug": "acme", "name": "Acme"})
	if status != 201 {
		t.Fatalf("create tenant: %d", status)
	}
	_, app := in.call("POST", "/api/v1/tenants/"+tenant["id"].(string)+"/applications", testAdminKey, map[string]any{"name": "web"})
	return app["client_id"].(string) + ":" + app["client_secret"].(string)
}

// TestServerDeliversEmailOverSMTP boots the real server with the SMTP mailer,
// registers a user, and confirms the address with the token that arrived by email.
func TestServerDeliversEmailOverSMTP(t *testing.T) {
	smtp := startSMTP(t, "127.0.0.1:0")
	in := start(t, t.TempDir(), smtpEnv(smtp.ln.Addr().String()))
	defer in.stop()
	client := smtpClient(t, in)

	creds := map[string]any{"email": "ada@example.com", "password": "correct horse battery"}
	if status, _ := in.call("POST", "/api/v1/auth/register", client, creds); status != 201 {
		t.Fatalf("register: %d", status)
	}
	mail := smtp.waitFor(t, "ada@example.com", 10*time.Second)
	if mail.from != "chabi@example.test" {
		t.Errorf("envelope sender = %q", mail.from)
	}
	token := verifyToken.FindString(mail.data)
	if token == "" || !strings.Contains(mail.data, "https://app.example.test/verify?token="+token) {
		t.Fatal("the email carries no verification link with a token")
	}
	_, login := in.call("POST", "/api/v1/auth/login", client, creds)
	access, _ := login["access_token"].(string)
	if _, me := in.call("GET", "/api/v1/users/me", access, nil); me["email_verified"] != false {
		t.Fatalf("email_verified before confirming = %v", me["email_verified"])
	}
	if status, _ := in.call("POST", "/api/v1/auth/email-verification/confirm", "", map[string]any{"token": token}); status != 204 {
		t.Fatalf("confirm: %d", status)
	}
	if _, me := in.call("GET", "/api/v1/users/me", access, nil); me["email_verified"] != true {
		t.Fatalf("email_verified after confirming = %v", me["email_verified"])
	}
}

// TestServerSurvivesSMTPOutage starts the server while the relay is down:
// registration still succeeds, the server stays ready, and once the relay
// comes up on the same port a new verification email is delivered.
func TestServerSurvivesSMTPOutage(t *testing.T) {
	addr := freeAddr(t) // reserved, then released: nothing listens on it
	in := start(t, t.TempDir(), smtpEnv(addr))
	defer in.stop()
	client := smtpClient(t, in)

	if status, _ := in.call("POST", "/api/v1/auth/register", client,
		map[string]any{"email": "ada@example.com", "password": "correct horse battery"}); status != 201 {
		t.Fatalf("register during the outage: %d", status)
	}
	res, err := http.Get(in.base + "/readyz")
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != 200 {
		t.Fatalf("/readyz during the outage: %d", res.StatusCode)
	}

	// The registration email was tried against the dead relay and failed;
	// nothing retries, so any email the relay now receives is from the request below.
	for i := 0; i < 100 && !in.logged("email delivery failed"); i++ {
		time.Sleep(100 * time.Millisecond)
	}
	if !in.logged("email delivery failed") {
		t.Fatal("the server never logged a failed email delivery during the outage")
	}

	smtp := startSMTP(t, addr)
	if status, _ := in.call("POST", "/api/v1/auth/email-verification/request", client,
		map[string]any{"email": "ada@example.com"}); status/100 != 2 {
		t.Fatalf("request verification: %d", status)
	}
	mail := smtp.waitFor(t, "ada@example.com", 10*time.Second)
	if verifyToken.FindString(mail.data) == "" {
		t.Fatal("the delivered email carries no token")
	}
}
