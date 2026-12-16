package main

// The sinkhole's fake server: OPNsense redirects a device's traffic for chosen
// destinations here, so the device believes the server is there. TCP is
// accepted (HTTP gets an empty 200 OK, anything else is read and dropped),
// UDP is read and dropped.

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"log"
	"net"
	"strconv"
	"time"
)

const sinkIdle, sinkMaxConns = 2 * time.Minute, 500

type sinkCfg struct {
	IP   string // the address OPNsense sends the traffic to
	Port int
}

// parseSink reads SINK, e.g. "192.168.1.248:8085"; empty means the feature is off.
func parseSink(s string) (*sinkCfg, error) {
	if s == "" {
		return nil, nil
	}
	host, port, err := net.SplitHostPort(s)
	if err != nil {
		return nil, fmt.Errorf("SINK %q: want <IPv4 address>:<port>", s)
	}
	ip := net.ParseIP(host)
	p, err := strconv.Atoi(port)
	if ip == nil || ip.To4() == nil || err != nil || p < 1 || p > 65535 {
		return nil, fmt.Errorf("SINK %q: want <IPv4 address>:<port>", s)
	}
	return &sinkCfg{IP: ip.String(), Port: p}, nil
}

var httpMethods = [][]byte{[]byte("GET "), []byte("POST "), []byte("HEAD "), []byte("PUT "), []byte("DELETE "), []byte("OPTIONS "), []byte("PATCH "), []byte("CONNECT ")}

func looksHTTP(b []byte) bool {
	for _, m := range httpMethods {
		if bytes.HasPrefix(b, m) {
			return true
		}
	}
	return false
}

// listenSink opens the sink's TCP and UDP ports (e.g. ":8085").
func listenSink(addr string) (net.Listener, net.PacketConn, error) {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, nil, err
	}
	pc, err := net.ListenPacket("udp", addr)
	if err != nil {
		ln.Close()
		return nil, nil, err
	}
	return ln, pc, nil
}

func serveSink(ctx context.Context, ln net.Listener, pc net.PacketConn) {
	go func() { <-ctx.Done(); ln.Close(); pc.Close() }()
	go func() {
		buf := make([]byte, 65535)
		for {
			if _, _, err := pc.ReadFrom(buf); err != nil && ctx.Err() != nil {
				return
			}
		}
	}()
	slots := make(chan struct{}, sinkMaxConns)
	for {
		c, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			log.Printf("sink: %v", err)
			time.Sleep(time.Second)
			continue
		}
		select {
		case slots <- struct{}{}:
			go func() {
				defer func() { <-slots }()
				sinkConn(c)
			}()
		default:
			c.Close() // full
		}
	}
}

func sinkConn(c net.Conn) {
	defer c.Close()
	buf := make([]byte, 4096)
	c.SetReadDeadline(time.Now().Add(sinkIdle))
	n, err := c.Read(buf)
	if err != nil {
		return
	}
	if looksHTTP(buf[:n]) {
		c.SetWriteDeadline(time.Now().Add(10 * time.Second))
		io.WriteString(c, "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
		return
	}
	for { // anything else: take it and say nothing, until it goes quiet
		c.SetReadDeadline(time.Now().Add(sinkIdle))
		if _, err := c.Read(buf); err != nil {
			return
		}
	}
}

// sinkIP is the sink's address for the page, "" when the sinkhole is off.
func (a *App) sinkIP() string {
	if a.sink == nil {
		return ""
	}
	return a.sink.IP
}
