package main

import (
	"bufio"
	"context"
	"net"
	"strings"
	"testing"
	"time"
)

func TestParseSink(t *testing.T) {
	c, err := parseSink("192.0.2.5:8085")
	if err != nil || c == nil || c.IP != "192.0.2.5" || c.Port != 8085 {
		t.Fatalf("got %+v %v", c, err)
	}
	if c, err := parseSink(""); c != nil || err != nil {
		t.Fatalf("empty: got %+v %v", c, err)
	}
	for _, bad := range []string{"x", "192.0.2.5", "[::1]:80", "192.0.2.5:0", "192.0.2.5:70000", "host.example:80"} {
		if _, err := parseSink(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestLooksHTTP(t *testing.T) {
	for _, s := range []string{"GET / HTTP/1.1\r\n", "POST /x HTTP/1.1", "HEAD / HTTP/1.0", "PUT /a", "OPTIONS * HTTP/1.1"} {
		if !looksHTTP([]byte(s)) {
			t.Errorf("%q not seen as HTTP", s)
		}
	}
	for _, s := range []string{"\x16\x03\x01\x02\x00", "hello", ""} {
		if looksHTTP([]byte(s)) {
			t.Errorf("%q seen as HTTP", s)
		}
	}
}

func TestSinkAnswersHTTPAndHoldsOthers(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go serveSink(ctx, ln, pc)
	if _, _, err := listenSink(ln.Addr().String()); err == nil {
		t.Fatal("listenSink on a busy port")
	}

	c, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	c.Write([]byte("GET /phone-home HTTP/1.1\r\nHost: example.com\r\n\r\n"))
	c.SetReadDeadline(time.Now().Add(3 * time.Second))
	line, err := bufio.NewReader(c).ReadString('\n')
	c.Close()
	if err != nil || !strings.HasPrefix(line, "HTTP/1.1 200 OK") {
		t.Fatalf("HTTP answer %q %v", line, err)
	}

	r, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	r.Write([]byte("xyz"))
	r.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
	_, err = r.Read(make([]byte, 10))
	if ne, ok := err.(net.Error); !ok || !ne.Timeout() {
		t.Fatalf("raw connection should stay open and silent, got %v", err)
	}

	u, _ := net.Dial("udp", pc.LocalAddr().String())
	defer u.Close()
	if _, err := u.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
}

func TestListenSinkBusyPort(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	if _, _, err := listenSink(ln.Addr().String()); err == nil {
		t.Fatal("busy port accepted")
	}
}
