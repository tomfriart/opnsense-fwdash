package main

import (
	"context"
	"crypto/tls"
	"fmt"
	"log"
	"net"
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
	if len(os.Args) > 1 && os.Args[1] == "healthcheck" {
		os.Exit(healthcheck())
	}
	if len(os.Args) > 1 && os.Args[1] == "password" { // docker exec -it fwdash /fwdash password
		os.Exit(runPassword(os.Stdin, os.Stdout, env("DATA_DIR", "/data")))
	}
	base, key, secret := opnsenseLogin()
	if base == "" || key == "" || secret == "" {
		log.Fatal("OPNSENSE_URL (or OPNSENSE_HOST), OPNSENSE_KEY and OPNSENSE_SECRET (or their _FILE secrets) must be set")
	}
	insecure := env("OPNSENSE_INSECURE_TLS", "false") == "true"
	opn := NewOPN(base, key, secret, insecure)
	if fp := os.Getenv("OPNSENSE_TLS_FINGERPRINT"); fp != "" {
		if err := opn.PinCert(fp); err != nil {
			log.Fatal(err)
		}
	} else if insecure {
		log.Printf("warning: OPNSENSE_INSECURE_TLS accepts any certificate; set OPNSENSE_TLS_FINGERPRINT to trust only the one of your OPNsense")
	}
	if len(os.Args) > 1 && os.Args[1] == "probe" {
		os.Exit(runProbe(context.Background(), os.Stdout, opn))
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
	// SQLite's temporary files (the daily copy sorts whole indexes) go to the data
	// volume: the container's /tmp is a small in-memory disk
	tmpDir := filepath.Join(dataDir, "tmp")
	os.RemoveAll(tmpDir)
	if os.MkdirAll(tmpDir, 0o700) == nil {
		os.Setenv("SQLITE_TMPDIR", tmpDir)
	}
	keep, err := strconv.Atoi(env("BACKUP_KEEP", "3"))
	if err != nil || keep < 0 {
		log.Fatal("BACKUP_KEEP must be a number: how many daily copies of the database to keep (0 = none)")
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
	app := NewApp(opn, geo, st, hub)
	app.notif = NewNotifier(st, hub)
	app.dataDir, app.backupKeep = dataDir, keep
	if app.proxies, err = parseNets(os.Getenv("TRUSTED_PROXIES")); err != nil {
		log.Fatalf("TRUSTED_PROXIES: %v", err)
	}
	app.ags = adguardServers(mustSecret, insecure)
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

	certs, err := webTLS()
	if err != nil {
		log.Fatal(err)
	}
	if certs != nil {
		certs.onlySelf = st.Setting("certMode") == "self"
		if certs.onlySelf {
			if err := certs.useSelf(); err != nil {
				log.Fatal(err)
			}
		}
	}
	app.certs = certs
	app.changes.applyMu.Lock()
	app.retryApply() // when fwdash was stopped while OPNsense still had to apply something
	app.changes.applyMu.Unlock()
	if app.auth, err = webAuth(certs != nil); err != nil {
		log.Fatal(err)
	}
	app.watchSignIns(app.auth)
	app.auth.next = app.Routes(noCache(pageFiles(staticDir)))
	go app.auth.watch(ctx)
	g := newGuard(app.auth, os.Getenv("ALLOWED_HOSTS")+","+os.Getenv("WEB_HOSTNAME"))
	app.notif.hostOK = g.hostOK
	allowOn := strings.EqualFold(env("WEB_ALLOW_ENABLED", "false"), "true")
	if err := g.setAllow(os.Getenv("WEB_ALLOW"), allowOn); err != nil {
		log.Fatal(err)
	}
	if allowOn {
		log.Printf("web: only %s may open fwdash", os.Getenv("WEB_ALLOW"))
	}
	srv := &http.Server{
		Addr:              ":" + env("HTTP_PORT", "8080"),
		Handler:           g,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second, // requests are small; no WriteTimeout: /api/live streams
		IdleTimeout:       2 * time.Minute,
		MaxHeaderBytes:    64 << 10,
	}
	go func() {
		<-ctx.Done()
		sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		srv.Shutdown(sctx)
	}()
	log.Printf("fwdash listening on %s, OPNsense %s, keeping %d days", srv.Addr, base, days)
	ln, err := net.Listen("tcp", srv.Addr)
	if err != nil {
		log.Fatal(err)
	}
	serve := func() error { return srv.Serve(ln) }
	if certs != nil {
		srv.TLSConfig = certs.tlsConfig()
		go app.every(ctx, "certificate", time.Minute, func(context.Context) error { app.checkCert(certs, time.Now()); return nil })
		secure, plain := splitPort(ln)
		old := &http.Server{Handler: g.before(http.HandlerFunc(toHTTPS)), ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 10 * time.Second, IdleTimeout: 10 * time.Second, MaxHeaderBytes: 64 << 10}
		go old.Serve(plain)
		serve = func() error { return srv.ServeTLS(secure, "", "") }
	}
	if err := serve(); err != nil && err != http.ErrServerClosed {
		log.Fatal(err)
	}
	app.changes.wg.Wait() // finish what is being applied
	<-storeDone
	st.db.Close()
}

// healthcheck is run by Docker inside the container: exit 0 when the web
// server answers.
func healthcheck() int {
	c := &http.Client{Timeout: 4 * time.Second}
	scheme := "http"
	if !strings.EqualFold(os.Getenv("TLS_DISABLE"), "true") { // asks itself on 127.0.0.1: the certificate is for another name
		scheme = "https"
		c.Transport = &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}
	}
	resp, err := c.Get(scheme + "://127.0.0.1:" + env("HTTP_PORT", "8080") + "/api/health")
	if err != nil {
		return 1
	}
	resp.Body.Close()
	if resp.StatusCode != 200 {
		return 1
	}
	return 0
}

// noListing serves files but never a folder listing.
type noListing struct{ fs http.FileSystem }

func (n noListing) Open(name string) (http.File, error) {
	f, err := n.fs.Open(name)
	if err != nil {
		return nil, err
	}
	if st, err := f.Stat(); err == nil && st.IsDir() {
		if idx, err := n.fs.Open(strings.TrimSuffix(name, "/") + "/index.html"); err == nil {
			idx.Close()
			return f, nil // a folder with an index.html: FileServer shows that
		}
		f.Close()
		return nil, os.ErrNotExist
	}
	return f, nil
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

// secretEnv reads a setting from NAME, or from the file named by NAME_FILE (a
// Docker secret, mounted under /run/secrets). A file keeps the value out of the
// container's environment, where "docker inspect" shows it to anyone with Docker access.
func secretEnv(name string) (string, error) {
	direct, file := os.Getenv(name), os.Getenv(name+"_FILE")
	if file == "" {
		return strings.TrimSpace(direct), nil
	}
	if direct != "" {
		return "", fmt.Errorf("set %s or %s_FILE, not both", name, name)
	}
	b, err := os.ReadFile(file)
	if err != nil {
		return "", fmt.Errorf("%s_FILE: %v", name, err)
	}
	return strings.TrimSpace(string(b)), nil
}

// mustSecret is secretEnv for the start: a secret file that cannot be read stops fwdash.
func mustSecret(name string) string {
	v, err := secretEnv(name)
	if err != nil {
		log.Fatal(err)
	}
	return v
}

// opnsenseLogin returns the address of OPNsense and the API key and secret, from the
// environment or from secret files. The address may be a full URL or just an address:
// 192.168.1.1 or 192.168.1.1:442.
func opnsenseLogin() (base, key, secret string) {
	base = mustSecret("OPNSENSE_URL")
	if base == "" {
		base = os.Getenv("OPNSENSE_HOST")
	}
	return firewallURL(base), mustSecret("OPNSENSE_KEY"), mustSecret("OPNSENSE_SECRET")
}
