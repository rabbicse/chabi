package mailer_test

import (
	"bufio"
	"context"
	"mime"
	"net"
	"net/mail"
	"strings"
	"testing"
	"time"

	"github.com/rabbicse/chabi/src/internal/mailer"
)

func TestSMTPRefusesHeaderInjection(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	accepted := make(chan struct{}, 1)
	go func() {
		if c, err := ln.Accept(); err == nil {
			c.Close()
			accepted <- struct{}{}
		}
	}()
	host, port, _ := net.SplitHostPort(ln.Addr().String())
	s := mailer.SMTP{Host: host, Port: port, From: "chabi@example.com"}

	injected := "\r\nBcc: x@example.com"
	for name, m := range map[string]mailer.Message{
		"to":      {To: "a@example.com" + injected, Subject: "hi", Body: "body"},
		"subject": {To: "a@example.com", Subject: "hi" + injected, Body: "body"},
	} {
		err := s.Send(context.Background(), m)
		if err == nil || !strings.Contains(err.Error(), "header injection") {
			t.Fatalf("%s: got %v, want a header injection error", name, err)
		}
	}
	select {
	case <-accepted:
		t.Fatal("the mailer connected to the server despite the injection")
	case <-time.After(100 * time.Millisecond):
	}
}

// session is what a minimal SMTP server saw during one connection.
type session struct {
	from, rcpt, data string
	err              error
}

// serveOneSMTP accepts a single connection and speaks just enough SMTP
// (EHLO, MAIL, RCPT, DATA, QUIT) for net/smtp. It never offers STARTTLS or AUTH.
func serveOneSMTP(ln net.Listener) <-chan session {
	out := make(chan session, 1)
	go func() {
		var s session
		defer func() { out <- s }()
		c, err := ln.Accept()
		if err != nil {
			s.err = err
			return
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(5 * time.Second))
		r := bufio.NewReader(c)
		reply := func(line string) {
			if s.err == nil {
				_, s.err = c.Write([]byte(line + "\r\n"))
			}
		}
		reply("220 test ESMTP")
		for s.err == nil {
			line, err := r.ReadString('\n')
			if err != nil {
				s.err = err
				return
			}
			line = strings.TrimRight(line, "\r\n")
			switch cmd := strings.ToUpper(line); {
			case strings.HasPrefix(cmd, "EHLO"), strings.HasPrefix(cmd, "HELO"):
				reply("250 test")
			case strings.HasPrefix(cmd, "MAIL FROM:"):
				s.from = strings.Trim(line[len("MAIL FROM:"):], " <>")
				reply("250 ok")
			case strings.HasPrefix(cmd, "RCPT TO:"):
				s.rcpt = strings.Trim(line[len("RCPT TO:"):], " <>")
				reply("250 ok")
			case cmd == "DATA":
				reply("354 go ahead")
				var b strings.Builder
				for s.err == nil {
					l, err := r.ReadString('\n')
					if err != nil {
						s.err = err
						return
					}
					if l == ".\r\n" {
						break
					}
					b.WriteString(l)
				}
				s.data = b.String()
				reply("250 queued")
			case cmd == "QUIT":
				reply("221 bye")
				return
			default:
				reply("502 not implemented")
			}
		}
	}()
	return out
}

func TestSMTPDelivery(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	got := serveOneSMTP(ln)
	host, port, _ := net.SplitHostPort(ln.Addr().String())
	s := mailer.SMTP{Host: host, Port: port, From: "chabi@example.test"}

	if err := s.Send(context.Background(), mailer.Message{To: "ada@example.com", Subject: "Hello", Body: "one\ntwo"}); err != nil {
		t.Fatal(err)
	}
	var sess session
	select {
	case sess = <-got:
	case <-time.After(5 * time.Second):
		t.Fatal("the SMTP server did not finish the session")
	}
	if sess.err != nil {
		t.Fatalf("SMTP session: %v", sess.err)
	}
	if sess.from != "chabi@example.test" || sess.rcpt != "ada@example.com" {
		t.Fatalf("envelope = %q -> %q", sess.from, sess.rcpt)
	}
	head, body, ok := strings.Cut(sess.data, "\r\n\r\n")
	if !ok {
		t.Fatalf("message has no header/body separator: %q", sess.data)
	}
	for _, want := range []string{"Subject: Hello", "Content-Type: text/plain; charset=utf-8"} {
		if !strings.Contains("\r\n"+head+"\r\n", "\r\n"+want+"\r\n") {
			t.Errorf("headers lack %q:\n%s", want, head)
		}
	}
	if body != "one\r\ntwo\r\n" {
		t.Errorf("body = %q, want CRLF line endings", body)
	}
}

// A header holds ASCII only, so another subject is sent as an encoded word.
func TestSMTPEncodesTheSubject(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	got := serveOneSMTP(ln)
	host, port, _ := net.SplitHostPort(ln.Addr().String())
	const subject = "A Café SSO account was linked to your account"
	if err := (mailer.SMTP{Host: host, Port: port, From: "chabi@example.test"}).Send(context.Background(),
		mailer.Message{To: "ada@example.com", Subject: subject, Body: "x"}); err != nil {
		t.Fatal(err)
	}
	sess := <-got
	m, err := mail.ReadMessage(strings.NewReader(sess.data))
	if err != nil {
		t.Fatal(err)
	}
	raw := m.Header.Get("Subject")
	for _, c := range []byte(raw) {
		if c > 0x7e {
			t.Fatalf("the header is not ASCII: %q", raw)
		}
	}
	if s, err := new(mime.WordDecoder).DecodeHeader(raw); err != nil || s != subject {
		t.Fatalf("subject %q decodes to %q, %v", raw, s, err)
	}
}

// The longest subject the service sends, a provider's display name of 64
// four-byte characters, fits the line limit of SMTP (998 bytes, RFC 5321).
func TestSMTPFoldsALongSubject(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	got := serveOneSMTP(ln)
	host, port, _ := net.SplitHostPort(ln.Addr().String())
	subject := "A " + strings.Repeat("\U0001F511", 64) + " account was unlinked from your account"
	if err := (mailer.SMTP{Host: host, Port: port, From: "chabi@example.test"}).Send(context.Background(),
		mailer.Message{To: "ada@example.com", Subject: subject, Body: "x"}); err != nil {
		t.Fatal(err)
	}
	sess := <-got
	head, _, _ := strings.Cut(sess.data, "\r\n\r\n")
	for _, l := range strings.Split(head, "\r\n") {
		// An encoded word has at most 75 bytes. The first one shares its line
		// with the field's name, so that line alone can pass 78.
		max := 78
		if strings.HasPrefix(l, "Subject: ") {
			max = len("Subject: ") + 75
		}
		if len(l) > max {
			t.Errorf("a line of %d bytes: %q", len(l), l)
		}
	}
	m, err := mail.ReadMessage(strings.NewReader(sess.data))
	if err != nil {
		t.Fatal(err)
	}
	if s, err := new(mime.WordDecoder).DecodeHeader(m.Header.Get("Subject")); err != nil || s != subject {
		t.Fatalf("decodes to %q, %v", s, err)
	}
}
