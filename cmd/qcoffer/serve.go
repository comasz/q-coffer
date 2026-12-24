package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"path/filepath"
	"time"

	"github.com/comasz/q-coffer/internal/audit"
	"github.com/comasz/q-coffer/internal/crypto"
	"github.com/comasz/q-coffer/internal/server"
	"github.com/comasz/q-coffer/internal/settings"
	"github.com/comasz/q-coffer/internal/store"
)

// stopEntryTimeout is the longest the server waits to write its "stopped" entry
// once it has been asked to stop.
const stopEntryTimeout = 10 * time.Second

const serveUsage = `Usage:
  qcoffer serve --vault FILE [--data-dir DIR] [--config FILE]

Starts the vault's server. It answers over TLS 1.3 with the hybrid post-quantum
key exchange X25519MLKEM768 only: a client that cannot do that is refused. It
listens on the address in the settings (127.0.0.1:8443 unless you changed it).
Stop it with Ctrl-C.

  --vault FILE     the vault database (made if it is not there yet)
  --data-dir DIR   where the server keeps its keys and certificate
                   (default: a folder called "server" next to the vault)
  --config FILE    a settings file (the defaults are used without one)

The owner logs in with a passkey: the host name and the web addresses of the
[passkeys] settings must be the ones the app is opened at (the defaults are for
https://localhost:8443). Adding a passkey needs a request signed with the
owner's key.

The first start makes the server's keys. Copy server-signing.pub from the data
folder to a place that is not this computer: it is what proves, later, that the
audit log is the one this server wrote. Give tls.crt to whatever connects to the
server, which trusts the server by that certificate. Never copy the .key files.
`

// runServe runs "qcoffer serve". It returns 0 after an orderly stop, 1 when the
// server could not start or stopped by itself, and 2 for a mistake in the
// command line.
func runServe(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("qcoffer serve", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { _, _ = fmt.Fprint(stderr, serveUsage) }
	vault := fs.String("vault", "", "")
	dataDir := fs.String("data-dir", "", "")
	configFile := fs.String("config", "", "")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() != 0 || *vault == "" {
		_, _ = fmt.Fprintln(stderr, "qcoffer serve: give the vault")
		fs.Usage()
		return 2
	}
	fail := func(format string, a ...any) int {
		_, _ = fmt.Fprintf(stderr, "qcoffer serve: "+format+"\n", a...)
		return 1
	}
	cfg := settings.Default()
	if *configFile != "" {
		var err error
		if cfg, err = settings.Load(*configFile); err != nil {
			return fail("%v", err)
		}
	}
	if *dataDir == "" {
		*dataDir = filepath.Join(filepath.Dir(*vault), "server")
	}

	st, err := store.Open(ctx, *vault, store.Options{BusyTimeout: cfg.Store.BusyTimeout.D()})
	if err != nil {
		return fail("%v", err)
	}
	defer st.Close() //nolint:errcheck // everything that matters was committed as it was written

	state, err := server.LoadState(*dataDir, cfg, time.Now())
	if err != nil {
		return fail("%v", err)
	}
	defer state.Close()
	log, err := audit.New(st, state.Signing, nil)
	if err != nil {
		return fail("%v", err)
	}
	srv, err := server.New(server.Options{Settings: cfg, Certificate: state.Certificate, Store: st, Log: log})
	if err != nil {
		return fail("%v", err)
	}
	ln, err := srv.Listen()
	if err != nil {
		return fail("%v", err)
	}
	// The entry comes before the first answer. If it cannot be written the
	// server does not answer: a log that is missing its start, or that was
	// tampered with, is not added to.
	if _, err := log.Append(ctx, serverEvent(audit.ServerStarted, audit.OK)); err != nil {
		_ = ln.Close()
		return fail("the audit log could not be written, so the server did not start: %v", err)
	}
	if state.New {
		_, _ = fmt.Fprintf(stdout, "First start: the server's keys were made in %s.\n", *dataDir)
		_, _ = fmt.Fprintf(stdout, "Copy %s to a place that is not this computer. It is what proves later that the audit log is the one this server wrote.\n", filepath.Join(*dataDir, server.SigningPublicFile))
	}
	_, _ = fmt.Fprintf(stdout, "q-coffer is listening on https://%s (TLS 1.3, X25519MLKEM768 only).\n", ln.Addr())
	_, _ = fmt.Fprintf(stdout, "Connections trust the server by its certificate: %s\n", filepath.Join(*dataDir, server.TLSCertFile))

	serveErr := srv.Serve(ctx, ln)

	result := audit.OK
	if serveErr != nil {
		result = audit.Failed
	}
	stop, cancel := context.WithTimeout(context.WithoutCancel(ctx), stopEntryTimeout)
	defer cancel()
	_, logErr := log.Append(stop, serverEvent(audit.ServerStopped, result))
	if serveErr != nil {
		return fail("%v", serveErr)
	}
	if logErr != nil {
		return fail("the server stopped, but its \"stopped\" entry could not be written to the audit log: %v", logErr)
	}
	_, _ = fmt.Fprintln(stdout, "q-coffer stopped.")
	return 0
}

// serverEvent is an audit event of the server itself.
func serverEvent(action audit.Action, result audit.Result) audit.Event {
	return audit.Event{ActorKind: crypto.ActorServer, Action: action, Result: result}
}
