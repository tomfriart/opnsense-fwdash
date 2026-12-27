package main

// One port for https and http: whoever still opens the http address is sent on to https.
// The first byte tells them apart, as a TLS connection starts with 22.

import (
	"net"
	"net/http"
	"strconv"
	"sync"
	"time"
)

type firstByte struct {
	net.Conn
	b    byte
	left bool
}

func (c *firstByte) Read(p []byte) (int, error) {
	if c.left && len(p) > 0 {
		p[0], c.left = c.b, false
		return 1, nil
	}
	return c.Conn.Read(p)
}

type halfPort struct {
	net.Listener
	conns chan net.Conn
	done  chan struct{}
	stop  func()
}

func (h *halfPort) Accept() (net.Conn, error) {
	select {
	case c := <-h.conns:
		return c, nil
	case <-h.done:
		return nil, net.ErrClosed
	}
}
func (h *halfPort) Close() error { h.stop(); return nil }

func splitPort(ln net.Listener) (secure, plain net.Listener) {
	done := make(chan struct{})
	var once sync.Once
	stop := func() { once.Do(func() { close(done); ln.Close() }) }
	s, p := &halfPort{ln, make(chan net.Conn), done, stop}, &halfPort{ln, make(chan net.Conn), done, stop}
	go func() {
		defer stop()
		for wait := time.Duration(0); ; {
			c, err := ln.Accept()
			if err != nil {
				select {
				case <-done:
					return
				default:
				}
				if wait += 50 * time.Millisecond; wait > 5*time.Second { // out of file handles, for example
					wait = 5 * time.Second
				}
				time.Sleep(wait)
				continue
			}
			wait = 0
			go func() {
				b := make([]byte, 1)
				c.SetReadDeadline(time.Now().Add(10 * time.Second))
				if n, _ := c.Read(b); n != 1 {
					c.Close()
					return
				}
				c.SetReadDeadline(time.Time{})
				to := p
				if b[0] == 22 {
					to = s
				}
				select {
				case to.conns <- &firstByte{c, b[0], true}:
				case <-done:
					c.Close()
				}
			}()
		}
	}()
	return s, p
}

// toHTTPS sends the browser on. Not for good (307): with TLS_DISABLE it is http again.
func toHTTPS(w http.ResponseWriter, r *http.Request) {
	host := hostOnly(r.Host)
	if ip := net.ParseIP(host); ip != nil && ip.To4() == nil {
		host = "[" + host + "]"
	}
	if _, port, err := net.SplitHostPort(r.Host); err == nil {
		if n, err := strconv.Atoi(port); err == nil && n > 0 && n < 65536 {
			host += ":" + strconv.Itoa(n)
		}
	}
	path := r.URL.EscapedPath()
	if path == "" || path[0] != '/' {
		path = "/"
	}
	if r.URL.RawQuery != "" {
		path += "?" + r.URL.RawQuery
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Location", "https://"+host+path)
	w.WriteHeader(http.StatusTemporaryRedirect)
}
