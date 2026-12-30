// Package server wires configuration, storage, the service and the HTTP API
// into a runnable process. It imports no database driver; see cmd/chabi.
package server

import (
	"context"
	"database/sql"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/rabbicse/chabi/src/api"
	"github.com/rabbicse/chabi/src/internal/access"
	"github.com/rabbicse/chabi/src/internal/cache"
	"github.com/rabbicse/chabi/src/internal/config"
	"github.com/rabbicse/chabi/src/internal/fido"
	"github.com/rabbicse/chabi/src/internal/httpapi"
	"github.com/rabbicse/chabi/src/internal/mailer"
	"github.com/rabbicse/chabi/src/internal/pake"
	"github.com/rabbicse/chabi/src/internal/ratelimit"
	"github.com/rabbicse/chabi/src/internal/security"
	"github.com/rabbicse/chabi/src/internal/service"
	"github.com/rabbicse/chabi/src/internal/social"
	"github.com/rabbicse/chabi/src/internal/store"
	"github.com/rabbicse/chabi/src/internal/store/memory"
	"github.com/rabbicse/chabi/src/internal/store/sqlstore"
	"github.com/rabbicse/chabi/src/internal/webhook"
)

// sqlDrivers maps CHABI_DB_DRIVER to the database/sql driver name the
// binary is expected to have registered, and to the SQL dialect.
var sqlDrivers = map[string][2]string{
	"postgres": {"pgx", sqlstore.DialectPostgres},
	"mysql":    {"mysql", sqlstore.DialectMySQL},
	"sqlite":   {"sqlite", sqlstore.DialectSQLite},
}

const usage = `Chabi - one identity, every application.

Usage:
  chabi [command]

Commands:
  serve        Run the server (default)
  migrate      Apply pending database migrations and exit
  keygen       Generate a new signing key in CHABI_KEYS_DIR and exit
  healthcheck  Probe a running server's /readyz endpoint (for containers)
  version      Print the version

Configuration is read from CHABI_* environment variables; see .env.example.
`

// Deps is what an Extension is given to work with.
type Deps struct {
	Service *service.Service
	// Gate identifies callers exactly as the REST API does.
	Gate    *access.Gate
	Config  *config.Config
	Log     *slog.Logger
	Version string
}

// Database is a store that an Extension provides. If it also has the method
// SetLogger(*slog.Logger), it is given the server's logger once, right after it was
// opened and before anything else is called.
type Database interface {
	store.Store
	// Migrate prepares the database, or updates it, and returns the names of
	// what it added. It must be safe to run from several instances at once.
	Migrate(ctx context.Context) ([]string, error)
	// CheckSchema fails if the database still needs Migrate. Chabi calls it
	// when it starts with CHABI_AUTO_MIGRATE=false.
	CheckSchema(ctx context.Context) error
}

// Extension links one more transport, database or shared cache into a Chabi
// binary. The core module speaks REST with the standard library alone. Anything
// that needs third-party code (GraphQL, gRPC, MongoDB, Redis) lives in a module
// of its own and is handed to Main by the binary that wants it.
type Extension struct {
	// Name appears in logs ("graphql", "grpc"). An extension with a Database
	// is used when CHABI_DB_DRIVER is its name.
	Name string
	// HTTP returns handlers to mount on the HTTP listener, keyed by ServeMux
	// pattern ("POST /graphql"). They run behind the REST API's middleware.
	// A nil map means the extension is switched off by configuration.
	HTTP func(Deps) (map[string]http.Handler, error)
	// Serve runs a listener of the extension's own until ctx is cancelled,
	// then shuts down gracefully. It returns nil at once when the extension
	// is switched off by configuration.
	Serve func(ctx context.Context, d Deps) error
	// Database connects to the database at CHABI_DB_DSN. Its errors must not
	// include the DSN, which may contain a password.
	Database func(ctx context.Context, cfg *config.Config) (Database, error)
	// Cache opens the shared server at CHABI_REDIS_URL. It must not need the
	// server to be running. Its errors must not include the URL, which may
	// contain a password.
	Cache func(url string) (cache.Backend, error)
	// OPAQUE builds the password-proof server from CHABI_OPAQUE_KEY. Nil
	// means this extension does not provide it.
	OPAQUE pake.Factory
	// WebAuthn verifies security-key responses. Nil means this extension
	// does not provide it.
	WebAuthn fido.Verifier
	// Social replaces the provider client of social sign-in, so a test can
	// point it at a fake provider. Nil means this extension does not provide
	// it; no configuration changes a provider endpoint.
	Social *social.Client
	// Webhooks replaces the sender of webhook deliveries, so a test can reach
	// a local receiver. Nil means this extension does not provide it; no
	// configuration changes an address rule.
	Webhooks webhook.Sender
}

// Main is the entry point shared by every Chabi binary. It returns the
// process exit code.
func Main(args []string, version string, stdout, stderr io.Writer, exts ...Extension) int {
	cmd := "serve"
	if len(args) > 0 {
		cmd, args = args[0], args[1:]
	}
	switch cmd {
	case "version", "--version", "-v":
		fmt.Fprintln(stdout, version)
		return 0
	case "help", "--help", "-h":
		fmt.Fprint(stdout, usage)
		return 0
	case "healthcheck":
		return healthcheck(args, stderr)
	case "serve", "migrate", "keygen":
	default:
		fmt.Fprintf(stderr, "unknown command %q\n\n%s", cmd, usage)
		return 2
	}

	cfg, err := config.Load()
	if err != nil {
		fmt.Fprintf(stderr, "invalid configuration:\n%v\n", err)
		return 2
	}
	log := newLogger(cfg, stderr)
	if len(cfg.LegacyEnv) > 0 {
		log.Warn("read settings under their pre-rename KEYORA_ names; rename them to CHABI_ (KEYORA_ support will be removed in a future release)",
			"variables", strings.Join(cfg.LegacyEnv, ","))
	}
	if cfg.LegacyDBFile != "" {
		log.Warn("chabi.db does not exist, so the database from before the rename is used; rename the file to chabi.db to silence this",
			"file", cfg.LegacyDBFile)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	switch cmd {
	case "keygen":
		kid, err := keyDir(cfg).Generate(cfg.RSABits, time.Now())
		if err != nil {
			log.Error("key generation failed", "error", err)
			return 1
		}
		log.Info("signing key generated; restart Chabi to start signing with it", "kid", kid, "dir", cfg.KeysDir, "encrypted", cfg.KeysEncryptionKey != "")
		return 0
	case "migrate":
		st, err := openStore(ctx, cfg, log, true, exts)
		if err != nil {
			log.Error("migration failed", "error", err)
			return 1
		}
		st.Close()
		return 0
	}
	if err := Run(ctx, cfg, version, log, exts...); err != nil {
		log.Error("server stopped with error", "error", err)
		return 1
	}
	return 0
}

func newLogger(cfg *config.Config, w io.Writer) *slog.Logger {
	var level slog.Level
	if err := level.UnmarshalText([]byte(cfg.LogLevel)); err != nil {
		level = slog.LevelInfo
	}
	opts := &slog.HandlerOptions{Level: level}
	if cfg.LogFormat == "text" {
		return slog.New(slog.NewTextHandler(w, opts))
	}
	return slog.New(slog.NewJSONHandler(w, opts))
}

// sqliteDSN adds the pragmas Chabi relies on: enforced foreign keys, WAL,
// a busy timeout, and immediate write transactions to avoid lock upgrades.
func sqliteDSN(dsn string) string {
	if strings.Contains(dsn, "_pragma=") {
		return dsn
	}
	sep := "?"
	if strings.Contains(dsn, "?") {
		sep = "&"
	}
	return dsn + sep + "_pragma=foreign_keys(1)&_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)&_txlock=immediate"
}

// PgBouncerDSN makes a PostgreSQL DSN safe for PgBouncer in transaction (or
// statement) pooling mode by turning off named prepared statements, which
// belong to one server connection and cannot be relied on when the pooler may
// hand each transaction a different one. Queries are still sent with bound
// parameters, never interpolated. A DSN that already chooses a mode is left alone.
func PgBouncerDSN(dsn string) string {
	if strings.Contains(dsn, "default_query_exec_mode") {
		return dsn
	}
	const opt = "default_query_exec_mode=exec"
	if strings.HasPrefix(dsn, "postgres://") || strings.HasPrefix(dsn, "postgresql://") {
		if strings.Contains(dsn, "?") {
			return dsn + "&" + opt
		}
		return dsn + "?" + opt
	}
	return dsn + " " + opt // keyword/value form
}

// MySQLDSN adds the settings Chabi relies on to a go-sql-driver/mysql DSN
// (user:password@tcp(host:3306)/database). They go last, so they replace any
// the DSN already has:
//   - clientFoundRows: an update that changes nothing still finds its row.
//   - interpolateParams=false: values are always sent as bound parameters.
//   - multiStatements=false: a query can only ever be one statement.
//   - sql_mode TRADITIONAL: a value that does not fit is an error, and is
//     never silently shortened.
func MySQLDSN(dsn string) string {
	sep := "?"
	// A password may contain "?" or "/", so look only after the last "/".
	if strings.Contains(dsn[strings.LastIndexByte(dsn, '/')+1:], "?") {
		sep = "&"
	}
	return dsn + sep + "clientFoundRows=true&interpolateParams=false&multiStatements=false&sql_mode=%27TRADITIONAL%27"
}

func openStore(ctx context.Context, cfg *config.Config, log *slog.Logger, forceMigrate bool, exts []Extension) (store.Store, error) {
	if cfg.DBDriver == "memory" {
		log.Warn("using the in-memory store: all data is lost on exit; not for production")
		return memory.New(), nil
	}
	drv, ok := sqlDrivers[cfg.DBDriver]
	if !ok {
		return openExtensionStore(ctx, cfg, log, forceMigrate, exts)
	}
	dsn := cfg.DBDSN
	if cfg.DBDriver == "sqlite" {
		if path, ok := strings.CutPrefix(strings.SplitN(dsn, "?", 2)[0], "file:"); ok && !strings.Contains(dsn, "memory") {
			if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
				return nil, err
			}
		}
		dsn = sqliteDSN(dsn)
	}
	if cfg.DBDriver == "postgres" && cfg.DBPgBouncer {
		dsn = PgBouncerDSN(dsn)
		log.Info("PostgreSQL through a connection pooler: server-side prepared statements are disabled")
	}
	if cfg.DBDriver == "mysql" {
		dsn = MySQLDSN(dsn)
	}
	db, err := sql.Open(drv[0], dsn)
	if err != nil {
		return nil, fmt.Errorf("open database (is the %q driver compiled into this binary?): %w", drv[0], err)
	}
	db.SetMaxOpenConns(cfg.DBMaxOpenConns)
	db.SetMaxIdleConns(cfg.DBMaxIdleConns)
	db.SetConnMaxLifetime(cfg.DBConnMaxLifetime)
	if cfg.DBDriver == "sqlite" && strings.Contains(dsn, "memory") {
		db.SetMaxOpenConns(1) // each SQLite in-memory connection is its own database
	}
	pingCtx, cancel := context.WithTimeout(ctx, connectTimeout)
	defer cancel()
	if err := db.PingContext(pingCtx); err != nil {
		db.Close()
		return nil, fmt.Errorf("connect to database: %w", err)
	}
	st, err := sqlstore.New(db, drv[1])
	if err != nil {
		db.Close()
		return nil, err
	}
	if cfg.AutoMigrate || forceMigrate {
		if err := migrate(ctx, st, log); err != nil {
			db.Close()
			return nil, err
		}
	}
	return st, nil
}

// connectTimeout limits how long startup waits for the database to answer.
const connectTimeout = 10 * time.Second

func migrate(ctx context.Context, st interface {
	Migrate(context.Context) ([]string, error)
}, log *slog.Logger) error {
	applied, err := st.Migrate(ctx)
	if err != nil {
		return err
	}
	if len(applied) > 0 {
		log.Info("database migrations applied", "versions", applied)
	} else {
		log.Info("database schema is up to date")
	}
	return nil
}

// openExtensionStore opens a database that an extension provides.
func openExtensionStore(ctx context.Context, cfg *config.Config, log *slog.Logger, forceMigrate bool, exts []Extension) (store.Store, error) {
	var open func(context.Context, *config.Config) (Database, error)
	for _, ext := range exts {
		if ext.Database != nil && ext.Name == cfg.DBDriver {
			open = ext.Database
		}
	}
	if open == nil {
		return nil, fmt.Errorf("CHABI_DB_DRIVER=%s, but this binary was built without support for it", cfg.DBDriver)
	}
	openCtx, cancel := context.WithTimeout(ctx, connectTimeout)
	defer cancel()
	st, err := open(openCtx, cfg)
	if err != nil {
		return nil, err
	}
	if l, ok := st.(interface{ SetLogger(*slog.Logger) }); ok {
		l.SetLogger(log)
	}
	if cfg.AutoMigrate || forceMigrate {
		err = migrate(ctx, st, log)
	} else {
		err = st.CheckSchema(ctx)
	}
	if err != nil {
		st.Close()
		return nil, err
	}
	return st, nil
}

func keyDir(cfg *config.Config) security.KeyDir {
	return security.KeyDir{Path: cfg.KeysDir, Secret: cfg.KeysEncryptionKey}
}

// Run starts the server and blocks until ctx is cancelled, then shuts down gracefully.
func Run(ctx context.Context, cfg *config.Config, version string, log *slog.Logger, exts ...Extension) error {
	opaque, err := opaqueServer(cfg, exts)
	if err != nil {
		return err
	}
	webauthn, err := webauthnVerifier(exts)
	if err != nil {
		return err
	}
	if err := passkeysCheck(cfg, webauthn); err != nil {
		return err
	}
	socialC, err := socialClient(exts)
	if err != nil {
		return err
	}
	sender, err := webhookSender(exts)
	if err != nil {
		return err
	}
	if len(cfg.WebhookKey) == 0 {
		sender = nil // webhooks are off
	}
	st, err := openStore(ctx, cfg, log, false, exts)
	if err != nil {
		return err
	}
	defer st.Close()

	kd := keyDir(cfg)
	if n, err := kd.EncryptExisting(); err != nil {
		return fmt.Errorf("encrypt signing keys in %s: %w", cfg.KeysDir, err)
	} else if n > 0 {
		log.Info("encrypted existing signing keys at rest", "dir", cfg.KeysDir, "count", n)
	}
	keys, created, err := kd.LoadOrCreate(cfg.RSABits)
	if err != nil {
		return fmt.Errorf("load signing keys from %s: %w", cfg.KeysDir, err)
	}
	if created {
		log.Info("generated the first signing key", "dir", cfg.KeysDir, "kid", keys.ActiveKeyID())
	}
	if cfg.KeysEncryptionKey == "" {
		log.Warn("signing keys are stored unencrypted; set CHABI_KEYS_ENCRYPTION_KEY to encrypt them at rest")
	}

	if cfg.MFAKey == "" {
		log.Warn("CHABI_MFA_KEY is not set: nobody can turn on MFA, and users who already have it cannot sign in")
	}

	var mail mailer.Mailer = mailer.Log{Logger: log}
	if cfg.Mailer == "smtp" {
		mail = mailer.SMTP{Host: cfg.SMTPHost, Port: cfg.SMTPPort, Username: cfg.SMTPUsername, Password: cfg.SMTPPassword, From: cfg.SMTPFrom}
	} else {
		log.Warn("using the log mailer: verification, reset and invitation tokens are written to the log; set CHABI_MAILER=smtp in production")
	}

	local := ratelimit.New(cfg.RateLimitPerMinute, cfg.RateLimitBurst)
	shared, err := openShared(ctx, cfg, st, local, log, exts)
	if err != nil {
		return err
	}
	defer shared.close()

	svc, err := service.New(shared.store, keys, mail, service.Options{
		Lookup: shared.lookup,
		Issuer: cfg.Issuer, AccessTokenAlg: cfg.AccessTokenAlg, IDTokenAlg: cfg.IDTokenAlg,
		AccessTokenTTL: cfg.AccessTokenTTL, RefreshTokenTTL: cfg.RefreshTokenTTL,
		PasswordMinLength: cfg.PasswordMinLength, PBKDF2Iterations: cfg.PBKDF2Iterations,
		MaxFailedLogins: cfg.MaxFailedLogins, LockoutDuration: cfg.LockoutDuration,
		RequireEmailVerification: cfg.RequireEmailVerification,
		EmailVerificationURL:     cfg.EmailVerificationURL, PasswordResetURL: cfg.PasswordResetURL, InvitationURL: cfg.InvitationURL,
		MFAKey: cfg.MFAKey, OPAQUE: opaque, OPAQUEKey: cfg.OPAQUEKey,
		WebAuthn: webauthn, Passkeys: cfg.Passkeys, SocialKey: cfg.SocialKey, Social: socialC, SocialOIDC: cfg.SocialOIDC,
		SSOTTL: cfg.SSOTTL, SSOIdleTTL: cfg.SSOIdleTTL,
		WebhookKey: cfg.WebhookKey, Webhooks: sender,
	}, log)
	if err != nil {
		return err
	}
	deliver := svc.WebhooksEnabled() && cfg.WebhookWorker
	log.Info("webhooks", "enabled", svc.WebhooksEnabled(), "delivered_by_this_instance", deliver)
	if cfg.AdminKey == "" {
		log.Warn("CHABI_ADMIN_KEY is not set: tenants cannot be created through the API")
	}

	legacyClient := ""
	if cfg.LegacyTutorialAPI {
		legacyClient = cfg.LegacyTutorialClientID
		log.Warn("the tutorial-compatibility API is enabled: its challenge-response login stores password-equivalent verifiers; use it for migration only",
			"client_id", legacyClient)
	}
	handler := httpapi.New(svc, httpapi.Config{
		AdminKey: cfg.AdminKey, TrustProxyHeaders: cfg.TrustProxyHeaders, CORSAllowedOrigins: cfg.CORSAllowedOrigins,
		Limiter: shared.limiter, MetricsEnabled: cfg.MetricsEnabled, ExtraMetrics: shared.metrics,
		HSTS: strings.HasPrefix(cfg.Issuer, "https://"), Version: version, OpenAPI: api.OpenAPI,
		LegacyClientID: legacyClient, LegacySunset: cfg.LegacyTutorialSunset,
	}, log)

	// Extensions stop when the HTTP server does, whichever fails first.
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	deps := Deps{Service: svc, Gate: handler.Gate(), Config: cfg, Log: log, Version: version}
	linked := map[string]bool{}
	for _, ext := range exts {
		linked[ext.Name] = true
		if ext.HTTP == nil {
			continue
		}
		routes, err := ext.HTTP(deps)
		if err != nil {
			return fmt.Errorf("%s: %w", ext.Name, err)
		}
		for pattern, h := range routes {
			handler.Mount(pattern, h)
			log.Info("transport mounted", "transport", ext.Name, "route", pattern)
		}
	}
	if cfg.GRPCAddr != "" && !linked["grpc"] {
		log.Warn("CHABI_GRPC_ADDR is set but this binary was built without the gRPC transport")
	}

	srv := &http.Server{
		Addr: cfg.HTTPAddr, Handler: handler,
		ReadTimeout: cfg.ReadTimeout, ReadHeaderTimeout: 5 * time.Second,
		WriteTimeout: cfg.WriteTimeout, IdleTimeout: cfg.IdleTimeout, MaxHeaderBytes: 64 << 10,
		ErrorLog: slog.NewLogLogger(log.Handler(), slog.LevelWarn),
	}
	ln, err := net.Listen("tcp", cfg.HTTPAddr)
	if err != nil {
		return err
	}

	go purgeLoop(ctx, svc, log)

	webhooksDone := make(chan struct{})
	go func() {
		defer close(webhooksDone)
		if deliver {
			webhookLoop(ctx, svc, log, webhookInterval)
		}
	}()
	// However Run ends, the store is not closed under running webhook work: its
	// results would be lost, and the events sent again. The work ends soon after
	// ctx does: the sends are cut short, and only the results that are already
	// there are still written. If the database does not answer, that takes up to
	// about 40 seconds: the service allows 20 for a result and, when it disables
	// the endpoint, 20 more for the audit event.
	defer func() {
		cancel()
		<-webhooksDone
	}()

	errc := make(chan error, 1)
	go func() { errc <- srv.Serve(ln) }()
	log.Info("chabi is listening", "addr", ln.Addr().String(), "issuer", cfg.Issuer, "db", cfg.DBDriver, "version", version)

	var extWG sync.WaitGroup
	extErr := make(chan error, len(exts))
	for _, ext := range exts {
		if ext.Serve == nil {
			continue
		}
		extWG.Add(1)
		go func() {
			defer extWG.Done()
			if err := ext.Serve(ctx, deps); err != nil {
				extErr <- fmt.Errorf("%s: %w", ext.Name, err)
			}
		}()
	}

	var failure error
	select {
	case err := <-errc:
		return err
	case failure = <-extErr:
		log.Error("a transport failed; shutting down", "error", failure)
	case <-ctx.Done():
	}
	log.Info("shutting down")
	cancel()
	shutdownCtx, cancelShutdown := context.WithTimeout(context.Background(), cfg.ShutdownTimeout)
	defer cancelShutdown()
	if err := srv.Shutdown(shutdownCtx); err != nil {
		return fmt.Errorf("graceful shutdown: %w", err)
	}
	if err := <-errc; err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	extWG.Wait()
	<-webhooksDone
	log.Info("stopped")
	return failure
}

func purgeLoop(ctx context.Context, svc *service.Service, log *slog.Logger) {
	t := time.NewTicker(time.Hour)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if n, err := svc.PurgeExpired(ctx); err != nil {
				log.Error("purging expired records failed", "error", err)
			} else if n > 0 {
				log.Info("purged expired records", "count", n)
			}
		}
	}
}

// webhookInterval is how often an instance looks for webhook work.
const webhookInterval = time.Second

// webhookLoop fans out webhook events and sends what is due, until ctx ends.
// The two run side by side, so that a slow receiver never holds up the
// fan-out. It returns when both have ended.
func webhookLoop(ctx context.Context, svc *service.Service, log *slog.Logger, every time.Duration) {
	var loops sync.WaitGroup
	defer loops.Wait()
	loops.Go(func() {
		t := time.NewTicker(every)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				for webhookDispatch(ctx, svc, log) {
				}
			}
		}
	})
	loops.Go(func() {
		t := time.NewTicker(every)
		defer t.Stop()
		svc.SendWebhooks(ctx, t.C, func(err error) { logWebhookError(ctx, log, "deliver", err) })
	})
}

// webhookDispatch makes one pass of the fan-out and reports whether to make
// another at once: it found work and nothing failed. After an error the loop
// waits for its next tick, even if some of the work was done, so that a pass
// that keeps failing does not keep the server and the database busy.
func webhookDispatch(ctx context.Context, svc *service.Service, log *slog.Logger) bool {
	if ctx.Err() != nil {
		return false // shutting down: start nothing new
	}
	n, err := svc.DispatchWebhooks(ctx)
	if err != nil {
		logWebhookError(ctx, log, "dispatch", err)
	}
	return n > 0 && err == nil
}

func logWebhookError(ctx context.Context, log *slog.Logger, step string, err error) {
	level := slog.LevelError
	if ctx.Err() != nil && onlyCanceled(err) {
		level = slog.LevelInfo // cut short by the shutdown
	}
	log.Log(ctx, level, "webhook pass failed", "step", step, "error", err)
}

// onlyCanceled reports whether err is a cancellation, and so is every error
// joined in it.
func onlyCanceled(err error) bool {
	switch e := err.(type) {
	case interface{ Unwrap() []error }:
		for _, part := range e.Unwrap() {
			if !onlyCanceled(part) {
				return false
			}
		}
		return true
	case interface{ Unwrap() error }:
		return onlyCanceled(e.Unwrap())
	}
	return errors.Is(err, context.Canceled)
}

func healthcheck(args []string, stderr io.Writer) int {
	fs := flag.NewFlagSet("healthcheck", flag.ContinueOnError)
	fs.SetOutput(stderr)
	url := fs.String("url", "", "readiness URL (default http://127.0.0.1:<port>/readyz)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	target := *url
	if target == "" {
		addr := os.Getenv("CHABI_HTTP_ADDR")
		if addr == "" {
			addr = os.Getenv("KEYORA_HTTP_ADDR") // name before the rename
		}
		if addr == "" {
			addr = ":8080"
		}
		_, port, err := net.SplitHostPort(addr)
		if err != nil {
			port = "8080"
		}
		target = "http://127.0.0.1:" + port + "/readyz"
	}
	client := &http.Client{Timeout: 3 * time.Second}
	resp, err := client.Get(target)
	if err != nil {
		fmt.Fprintln(stderr, "unhealthy:", err)
		return 1
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		fmt.Fprintln(stderr, "unhealthy: status", resp.StatusCode)
		return 1
	}
	return 0
}

// opaqueServer builds the OPAQUE server from CHABI_OPAQUE_KEY with the one
// extension that provides it. With no key it returns nil and calls nothing.
// Errors never include the key.
func opaqueServer(cfg *config.Config, exts []Extension) (pake.Server, error) {
	if len(cfg.OPAQUEKey) == 0 {
		return nil, nil
	}
	var provider *Extension
	for i := range exts {
		if exts[i].OPAQUE == nil {
			continue
		}
		if provider != nil {
			return nil, fmt.Errorf("CHABI_OPAQUE_KEY is set but both the %q and %q extensions provide OPAQUE", provider.Name, exts[i].Name)
		}
		provider = &exts[i]
	}
	if provider == nil {
		return nil, errors.New("CHABI_OPAQUE_KEY is set but this binary has no OPAQUE support")
	}
	p, err := provider.OPAQUE(cfg.OPAQUEKey)
	if err != nil {
		return nil, fmt.Errorf("start OPAQUE (CHABI_OPAQUE_KEY): %w", err)
	}
	return p, nil
}

// socialClient returns the provider client of the one extension that provides
// it, or nil when none does.
func socialClient(exts []Extension) (*social.Client, error) {
	var provider *Extension
	for i := range exts {
		if exts[i].Social == nil {
			continue
		}
		if provider != nil {
			return nil, fmt.Errorf("both the %q and %q extensions provide the social sign-in client", provider.Name, exts[i].Name)
		}
		provider = &exts[i]
	}
	if provider == nil {
		return nil, nil
	}
	return provider.Social, nil
}

// webhookSender returns the webhook sender of the one extension that provides
// it, or nil when none does: then the service uses its own, which calls public
// addresses only.
func webhookSender(exts []Extension) (webhook.Sender, error) {
	var provider *Extension
	for i := range exts {
		if exts[i].Webhooks == nil {
			continue
		}
		if provider != nil {
			return nil, fmt.Errorf("both the %q and %q extensions provide the webhook sender", provider.Name, exts[i].Name)
		}
		provider = &exts[i]
	}
	if provider == nil {
		return nil, nil
	}
	return provider.Webhooks, nil
}

// passkeysCheck refuses CHABI_PASSKEYS without a WebAuthn verifier, which
// this binary may lack.
func passkeysCheck(cfg *config.Config, v fido.Verifier) error {
	if cfg.Passkeys && v == nil {
		return errors.New("CHABI_PASSKEYS is set but this binary has no WebAuthn support")
	}
	return nil
}

// webauthnVerifier returns the WebAuthn verifier of the one extension that
// provides it, or nil when none does.
func webauthnVerifier(exts []Extension) (fido.Verifier, error) {
	var provider *Extension
	for i := range exts {
		if exts[i].WebAuthn == nil {
			continue
		}
		if provider != nil {
			return nil, fmt.Errorf("both the %q and %q extensions provide WebAuthn", provider.Name, exts[i].Name)
		}
		provider = &exts[i]
	}
	if provider == nil {
		return nil, nil
	}
	return provider.WebAuthn, nil
}
