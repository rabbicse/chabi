package mailer_test

import (
	"context"
	"net"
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
