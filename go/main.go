package main

import (
	"context"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
	_ "time/tzdata" // TZ support in the distroless image
)

// version is the release, e.g. "1.2.0", set at build time (-X main.version);
// a build from source without it is "dev".
var version = "dev"

func env(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

func main() {
	// OPNSENSE_URL may be a full URL or just an address: 192.168.1.1 or 192.168.1.1:442
	base := firewallURL(env("OPNSENSE_URL", env("OPNSENSE_HOST", "")))
	key, secret := os.Getenv("OPNSENSE_KEY"), os.Getenv("OPNSENSE_SECRET")
	if base == "" || key == "" || secret == "" {
		log.Fatal("OPNSENSE_URL (or OPNSENSE_HOST), OPNSENSE_KEY and OPNSENSE_SECRET must be set")
	}
	if len(os.Args) > 1 && os.Args[1] == "healthcheck" {
		os.Exit(healthcheck())
	}
	dataDir := env("DATA_DIR", "/data")
	staticDir := env("STATIC_DIR", "/static")
	days, _ := strconv.Atoi(env("RETENTION_DAYS", "7"))
	if days <= 0 {
		days = 7
	}
	if err := os.MkdirAll(dataDir, 0o755); err != nil {
		log.Fatal(err)
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	st, err := OpenStore(filepath.Join(dataDir, "fwdash.db"), time.Duration(days)*24*time.Hour)
	if err != nil {
		log.Fatalf("database: %v", err)
	}
	geo := NewGeo(dataDir)
	geo.open()
	go geo.Run(ctx)

	hub := NewHub()
	opn := NewOPN(base, key, secret, env("OPNSENSE_INSECURE_TLS", "false") == "true")
	app := NewApp(opn, geo, st, hub)
	app.notif = NewNotifier(st, hub)
	app.dataDir = dataDir
	proxies, err := parseNets(os.Getenv("TRUSTED_PROXIES"))
	if err != nil {
		log.Fatalf("TRUSTED_PROXIES: %v", err)
	}
	app.proxies = proxies
	app.ags = adguardServers(os.Getenv, env("OPNSENSE_INSECURE_TLS", "false") == "true")
	if app.sink, err = parseSink(os.Getenv("SINK")); err != nil {
		log.Fatal(err)
	}
	if app.sink != nil {
		addr := ":" + strconv.Itoa(app.sink.Port)
		if ln, pc, err := listenSink(addr); err != nil {
			log.Printf("sink: %v (sinkhole off: rules would point at a port nobody answers)", err)
			app.sink = nil
		} else {
			log.Printf("sink: listening on %s, OPNsense sends to %s:%d", addr, app.sink.IP, app.sink.Port)
			go serveSink(ctx, ln, pc)
		}
	}

	storeDone := make(chan struct{})
	go func() { st.Run(ctx); close(storeDone) }()
	go st.RollupLoop(ctx)
	app.Start(ctx)
	app.startSelfCheck(ctx, env("SELF_VULN_CHECK", "true") != "false")

	srv := &http.Server{
		Addr:              ":" + env("HTTP_PORT", "8080"),
		Handler:           newGuard(app.Routes(noCache(http.FileServer(http.Dir(staticDir)))), os.Getenv("ALLOWED_HOSTS")),
		ReadHeaderTimeout: 10 * time.Second,
	}
	go func() {
		<-ctx.Done()
		sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		srv.Shutdown(sctx)
	}()
	log.Printf("fwdash listening on %s, OPNsense %s, keeping %d days", srv.Addr, base, days)
	if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		log.Fatal(err)
	}
	<-storeDone
	st.db.Close()
}

// noCache makes browsers revalidate the page files on every load (a cheap
// 304 when unchanged), so after an update they never mix old and new scripts.
func noCache(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-cache")
		h.ServeHTTP(w, r)
	})
}

// firewallURL turns "192.168.1.1" or "192.168.1.1:442" into "https://192.168.1.1[:442]"
// and drops a trailing slash; full URLs are kept as they are.
func firewallURL(s string) string {
	s = strings.TrimRight(strings.TrimSpace(s), "/")
	if s != "" && !strings.Contains(s, "://") {
		s = "https://" + s
	}
	return s
}

// healthcheck is run by Docker inside the container: exit 0 when the web
// server answers.
func healthcheck() int {
	c := &http.Client{Timeout: 4 * time.Second}
	resp, err := c.Get("http://127.0.0.1:" + env("HTTP_PORT", "8080") + "/api/health")
	if err != nil {
		return 1
	}
	resp.Body.Close()
	if resp.StatusCode != 200 {
		return 1
	}
	return 0
}
