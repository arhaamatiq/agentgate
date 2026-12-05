// agentgate-cloud: the AgentGate Cloud management API, and the web app's
// server. It records projects, agents, policies and nodes, and shows what the
// registered gateways decide. It makes no decisions itself.
//
//	agentgate-cloud serve
//	agentgate-cloud healthcheck
//	agentgate-cloud version
//
// Configuration is by environment:
//
//	AGENTGATE_CLOUD_LISTEN       listen address (default :8090)
//	AGENTGATE_CLOUD_DB           PostgreSQL DSN; empty keeps everything in memory
//	AGENTGATE_CLOUD_ADMIN_TOKEN  if set, changes need "Authorization: Bearer <token>"; reads stay open
//	AGENTGATE_CLOUD_WEB_DIR      directory of the built web app, served at /
//	AGENTGATE_CLOUD_SEED         seed JSON, applied once to an empty workspace
package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/arhaamatiq/agentgate/gateway/internal/cloud"
)

var version = "dev"

func env(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintf(os.Stderr, "agentgate-cloud %s\n\nUsage:\n  agentgate-cloud serve | healthcheck | version\n", version)
		os.Exit(2)
	}
	listen := env("AGENTGATE_CLOUD_LISTEN", ":8090")
	switch os.Args[1] {
	case "version":
		fmt.Println(version)
	case "healthcheck":
		// For container healthchecks (the image has no shell or curl).
		_, port, err := net.SplitHostPort(listen)
		if err != nil {
			os.Exit(1)
		}
		c := &http.Client{Timeout: 3 * time.Second}
		resp, err := c.Get("http://127.0.0.1:" + port + "/healthz")
		if err != nil || resp.StatusCode != http.StatusOK {
			os.Exit(1)
		}
	case "serve":
		slog.SetDefault(slog.New(slog.NewJSONHandler(os.Stderr, nil)))
		if err := serve(listen); err != nil {
			slog.Error("agentgate-cloud failed", "err", err)
			os.Exit(1)
		}
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n", os.Args[1])
		os.Exit(2)
	}
}

func openStore(ctx context.Context) (cloud.Store, string, error) {
	dsn := os.Getenv("AGENTGATE_CLOUD_DB")
	if dsn == "" {
		slog.Warn("AGENTGATE_CLOUD_DB is not set: using the in-memory store, nothing will survive a restart")
		return cloud.NewMemoryStore(), "memory", nil
	}
	var err error
	for attempt := 0; attempt < 30; attempt++ { // wait for Postgres on first boot
		var s *cloud.PostgresStore
		if s, err = cloud.OpenPostgres(ctx, dsn); err == nil {
			return s, "postgres", nil
		}
		slog.Warn("database not ready", "err", err)
		select {
		case <-ctx.Done():
			return nil, "", ctx.Err()
		case <-time.After(2 * time.Second):
		}
	}
	return nil, "", err
}

func serve(listen string) error {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	store, kind, err := openStore(ctx)
	if err != nil {
		return err
	}
	defer store.Close()

	api := cloud.NewServer(store, cloud.Options{
		AdminToken: os.Getenv("AGENTGATE_CLOUD_ADMIN_TOKEN"),
		WebDir:     os.Getenv("AGENTGATE_CLOUD_WEB_DIR"),
		Version:    version,
	})
	if path := os.Getenv("AGENTGATE_CLOUD_SEED"); path != "" {
		applied, err := api.Seed(ctx, path)
		if err != nil {
			return fmt.Errorf("seed: %w", err)
		}
		slog.Info("seed", "file", path, "applied", applied)
	}

	// Bind before announcing: "listening" in the log must be true.
	ln, err := net.Listen("tcp", listen)
	if err != nil {
		return err
	}
	// No WriteTimeout: it would cut the activity stream. Each stream write
	// carries its own deadline instead.
	srv := &http.Server{Handler: api.Handler(), ReadHeaderTimeout: 5 * time.Second}
	// Shutdown waits for connections to go idle, which a stream never does.
	srv.RegisterOnShutdown(api.CloseStreams)
	slog.Info("agentgate cloud listening", "addr", ln.Addr().String(), "version", version, "store", kind,
		"admin_token", os.Getenv("AGENTGATE_CLOUD_ADMIN_TOKEN") != "", "web_dir", os.Getenv("AGENTGATE_CLOUD_WEB_DIR"))
	failed := make(chan error, 1)
	go func() {
		if err := srv.Serve(ln); !errors.Is(err, http.ErrServerClosed) {
			failed <- err
		}
	}()
	select {
	case err := <-failed:
		return err
	case <-ctx.Done():
	}
	slog.Info("shutting down")
	sctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	return srv.Shutdown(sctx)
}
