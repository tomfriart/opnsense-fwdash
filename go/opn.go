package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// OPN is a small client for the OPNsense REST API (key/secret basic auth).
type OPN struct {
	base, key, secret string
	hc                *http.Client // normal requests (timeout)
	sc                *http.Client // long-lived SSE streams (no timeout)
}

// Host is the host name of the base URL, without the port.
func (o *OPN) Host() string {
	u, err := url.Parse(o.base)
	if err != nil {
		return o.base
	}
	return u.Hostname()
}

func NewOPN(base, key, secret string, insecure bool) *OPN {
	tr := &http.Transport{
		TLSClientConfig:     &tls.Config{InsecureSkipVerify: insecure},
		MaxIdleConnsPerHost: 8,
		IdleConnTimeout:     90 * time.Second,
	}
	return &OPN{
		base:   strings.TrimRight(base, "/"),
		key:    key,
		secret: secret,
		hc:     &http.Client{Transport: tr, Timeout: 45 * time.Second},
		sc:     &http.Client{Transport: tr},
	}
}

func (o *OPN) do(ctx context.Context, c *http.Client, method, path string, body any) (*http.Response, error) {
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return nil, err
		}
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, o.base+path, rd)
	if err != nil {
		return nil, err
	}
	req.SetBasicAuth(o.key, o.secret)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != 200 {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 300))
		resp.Body.Close()
		return nil, fmt.Errorf("%s %s: HTTP %d: %s", method, path, resp.StatusCode, strings.TrimSpace(string(b)))
	}
	return resp, nil
}

func (o *OPN) Get(ctx context.Context, path string, out any) error {
	resp, err := o.do(ctx, o.hc, "GET", path, nil)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	return json.NewDecoder(resp.Body).Decode(out)
}

func (o *OPN) Post(ctx context.Context, path string, body, out any) error {
	notePost(path)
	if body == nil {
		body = map[string]any{}
	}
	resp, err := o.do(ctx, o.hc, "POST", path, body)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if out == nil {
		_, _ = io.Copy(io.Discard, resp.Body)
		return nil
	}
	return json.NewDecoder(resp.Body).Decode(out)
}

// stream reads one SSE connection and calls fn for every data payload.
// It returns when the connection ends, or when no data arrives for idle.
func (o *OPN) stream(ctx context.Context, path string, idle time.Duration, fn func([]byte)) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	resp, err := o.do(ctx, o.sc, "GET", path, nil)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	// watchdog: OPNsense streams can stall silently
	alive := make(chan struct{}, 1)
	go func() {
		t := time.NewTimer(idle)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-alive:
				t.Reset(idle) // safe since Go 1.23: no stale tick is delivered after Reset
			case <-t.C:
				cancel()
				return
			}
		}
	}()

	sc := bufio.NewScanner(resp.Body)
	sc.Buffer(make([]byte, 64*1024), 4*1024*1024)
	var data bytes.Buffer
	for sc.Scan() {
		select {
		case alive <- struct{}{}:
		default:
		}
		line := sc.Bytes()
		switch {
		case len(line) == 0:
			if data.Len() > 0 {
				fn(append([]byte(nil), data.Bytes()...))
				data.Reset()
			}
		case bytes.HasPrefix(line, []byte("data:")):
			if data.Len() > 0 {
				data.WriteByte('\n')
			}
			data.Write(bytes.TrimPrefix(bytes.TrimPrefix(line, []byte("data:")), []byte(" ")))
		}
	}
	if err := sc.Err(); err != nil && ctx.Err() == nil {
		return err
	}
	return fmt.Errorf("stream %s ended", path)
}

// StreamForever keeps a stream connected, reconnecting with backoff.
func (o *OPN) StreamForever(ctx context.Context, name, path string, idle time.Duration, fn func([]byte), onState func(bool)) {
	backoff := time.Second
	for ctx.Err() == nil {
		start := time.Now()
		onState(true)
		err := o.stream(ctx, path, idle, fn)
		onState(false)
		if ctx.Err() != nil {
			return
		}
		if time.Since(start) > time.Minute {
			backoff = time.Second
		}
		log.Printf("%s: %v (reconnect in %s)", name, err, backoff)
		select {
		case <-ctx.Done():
			return
		case <-time.After(backoff):
		}
		if backoff < 30*time.Second {
			backoff *= 2
		}
	}
}
