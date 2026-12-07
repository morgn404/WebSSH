package main

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/morgn404/WebSSH/internal/ai"
	"github.com/morgn404/WebSSH/internal/api"
	"github.com/morgn404/WebSSH/internal/config"
	"github.com/morgn404/WebSSH/internal/gateway"
	"github.com/morgn404/WebSSH/internal/store"
	"github.com/morgn404/WebSSH/internal/web"
)

func main() {
	log := slog.New(slog.NewTextHandler(os.Stdout, nil))
	if err := run(log); err != nil {
		log.Error("fatal", "err", err)
		os.Exit(1)
	}
}

func run(log *slog.Logger) error {
	cfg, err := config.FromEnv()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(cfg.DataDir, 0o700); err != nil {
		return err
	}
	db, err := store.Open(filepath.Join(cfg.DataDir, "webssh.db"))
	if err != nil {
		return err
	}
	defer db.Close()
	secret, err := api.LoadSecret(cfg.DataDir)
	if err != nil {
		return err
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	a := api.New(db, cfg, log, secret)
	if cfg.AI {
		ex := ai.New(cfg.AIModel)
		a.SetExplainer(ex)
		log.Info("AI helper on", "model", ex.Model())
	}
	a.StartJanitor(ctx)
	gw := gateway.New(cfg, log, gateway.Hooks{User: api.UserID, ClientIP: a.ClientIP, Audit: a.Record, Email: a.EmailOf, CanMonitor: a.CanMonitor,
		Record: a.StartRecording})

	mux := http.NewServeMux()
	a.Routes(mux)
	mux.Handle("GET /ws/terminal", a.RequireUser(gw))
	mux.Handle("GET /ws/watch", a.RequireUser(http.HandlerFunc(gw.ServeWatch)))
	mux.Handle("GET /ws/relay", a.RequireUser(http.HandlerFunc(gw.ServeRelay)))
	gw.SFTPRoutes(mux, a.RequireUser)
	gw.ForwardRoutes(mux, a.RequireUser)
	gw.CLIRoutes(mux) // bearer-token auth for the companion CLI
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { w.Write([]byte("ok")) })
	mux.Handle("GET /", web.Handler())

	srv := &http.Server{
		Addr:              cfg.Addr,
		Handler:           web.SecurityHeaders(a.SameOrigin(mux)),
		ReadHeaderTimeout: 10 * time.Second,
	}
	go func() {
		<-ctx.Done()
		gw.Shutdown()
		sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(sctx)
	}()

	if len(cfg.ForwardPorts) > 0 {
		host, _, _ := net.SplitHostPort(cfg.Addr)
		if err := gw.ServePreviews(ctx, host); err != nil {
			log.Warn("port forwarding disabled", "err", err)
		}
	}

	if !config.IsLoopback(cfg.Addr) && !cfg.TrustProxy {
		log.Warn("listening on a public address without a TLS proxy; put Caddy (deploy/) in front and set WEBSSH_TRUST_PROXY=1")
	}
	log.Info("webssh listening", "addr", "http://"+cfg.Addr, "data", cfg.DataDir,
		"allowPrivateTargets", cfg.AllowPrivate, "openSignup", cfg.OpenSignup)
	if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}
