// Package app is the whole service: configuration, login, storage, HTTP and the web page.
package app

import (
	"bufio"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"
)

// NewToken prints a token for a destination and the hash the server needs.
func NewToken(out io.Writer) error {
	token := randomToken()
	_, err := fmt.Fprintf(out, "token:  %s\nsha256: %x\n", token, sha256.Sum256([]byte(token)))
	return err
}

// HashPassword reads the password from standard input, so it never shows up
// in the process list or shell history.
func HashPassword(in io.Reader, out io.Writer) error {
	line, err := bufio.NewReader(in).ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return err
	}
	password := strings.TrimRight(line, "\r\n")
	if len(password) < 12 || len(password) > maxPasswordSize {
		return errors.New("the password must have at least 12 characters")
	}
	hash, err := hashPassword(password)
	if err == nil {
		fmt.Fprintln(out, hash)
	}
	return err
}

// Serve runs the server until it is told to stop.
func Serve() error {
	cfg, err := loadConfig(os.Getenv)
	if err != nil {
		return err
	}
	st, err := openStore(cfg)
	if err != nil {
		return err
	}
	users, err := openDirectory(cfg)
	if err != nil {
		return err
	}
	return listen(cfg.Listen, newServer(cfg, st, users).handler(), func(ctx context.Context) {
		for {
			st.cleanup()
			select {
			case <-time.After(time.Minute):
			case <-ctx.Done():
				return
			}
		}
	})
}

// listen serves until the program is told to stop. The background work gets
// the same signal.
func listen(addr string, handler http.Handler, background func(context.Context)) error {
	srv := &http.Server{
		Addr:              addr,
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       2 * time.Minute,
		MaxHeaderBytes:    32 << 10,
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go background(ctx)
	failed := make(chan error, 1)
	go func() { failed <- srv.ListenAndServe() }()
	slog.Info("listening", "addr", addr)
	select {
	case err := <-failed:
		return err
	case <-ctx.Done():
	}
	stopCtx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	srv.Shutdown(stopCtx)
	return nil
}

// Health asks the running server whether it is up (container health check).
func Health() error {
	addr := os.Getenv("DROPSLOT_LISTEN")
	if addr == "" {
		addr = ":8080"
	}
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return err
	}
	if host == "" || host == "0.0.0.0" || host == "::" {
		host = "127.0.0.1"
	}
	client := http.Client{Timeout: 5 * time.Second}
	res, err := client.Get("http://" + net.JoinHostPort(host, port) + "/healthz")
	if err != nil {
		return err
	}
	res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return errors.New(res.Status)
	}
	return nil
}
