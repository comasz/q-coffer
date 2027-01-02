package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/comasz/q-coffer/internal/agentclient"
	"github.com/comasz/q-coffer/internal/crypto"
	"github.com/comasz/q-coffer/internal/keys"
	"github.com/comasz/q-coffer/internal/server"
	"github.com/comasz/q-coffer/internal/settings"
)

const agentUsage = `Usage:
  qcoffer agent pair --server URL --server-cert FILE --owner-fingerprint TEXT --label TEXT
                     [--agent-dir DIR] [--config FILE]

Looks after this computer's side of an agent: the keys it proves itself with.

  pair      Asks the owner of a vault to approve this agent. It makes the agent's
            keys (or uses the ones already in the folder), sends a request signed
            with them, and shows a code and the fingerprint of the agent's key.
            The owner compares both with what their device shows and approves.
            The agent then checks the owner's signature, with the owner's key that
            the fingerprint names, and only then keeps what it was paired with.
            It ends with 0 when the agent is paired and 1 when it is not.

  --server URL             the address of the vault: https, with no path
  --server-cert FILE       the vault's certificate (its tls.crt), which is the one
                           certificate this agent will trust it by
  --owner-fingerprint TEXT the owner key's fingerprint as the recovery kit prints
                           it (16 hex digits in groups of four), which the owner gives
                           you by some way that is not this vault
  --label TEXT             what this agent calls itself, 1 to 64 characters; the
                           owner sees it and it proves nothing
  --agent-dir DIR          the folder of this agent's keys and pairing (default: the
                           environment variable QCOFFER_AGENT_DIR, or a folder
                           called agent in qcoffer's folder of your settings)
  --config FILE            a settings file (the defaults are used without one); the
                           [agent] section says how long to wait and how often to ask

The request is kept until the owner answers. If this command is stopped (Ctrl-C) or
runs out of time, run it again and it goes on with the same request.
`

// runAgent runs "qcoffer agent". It returns 0 when the command did what it was asked,
// 1 when it could not, and 2 for a mistake in the command line.
func runAgent(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		_, _ = fmt.Fprint(stderr, agentUsage)
		return 2
	}
	switch args[0] {
	case "help", "--help", "-h":
		_, _ = fmt.Fprint(stdout, agentUsage)
		return 0
	case "pair":
		return runAgentPair(ctx, args[1:], stdout, stderr)
	}
	_, _ = fmt.Fprintf(stderr, "qcoffer agent: unknown command %q\n\n%s", args[0], agentUsage)
	return 2
}

// agentDirEnv names the folder of the agent's keys when no flag does.
const agentDirEnv = "QCOFFER_AGENT_DIR"

// maxCertFile is the most read of the certificate file: one certificate is about a
// kilobyte, and a file of a different kind is not one.
const maxCertFile = 16 << 10

// agentDirFor is the folder of this agent's keys: the flag, else the environment,
// else a folder called "agent" in the folder of qcoffer's per-user settings.
func agentDirFor(flagValue string) (string, error) {
	if flagValue != "" {
		return flagValue, nil
	}
	if v := os.Getenv(agentDirEnv); v != "" {
		return v, nil
	}
	base, err := os.UserConfigDir()
	if err != nil {
		return "", fmt.Errorf("there is no folder for this agent's keys: name one with --agent-dir or %s (%w)", agentDirEnv, err)
	}
	return filepath.Join(base, "qcoffer", "agent"), nil
}

// readCertificate reads the vault's certificate from a file that is not ours, so
// it is not touched: it is read, with a limit, and checked to be one certificate
// this client can trust.
func readCertificate(path string) ([]byte, error) {
	f, err := os.Open(path) //nolint:gosec // the file the person named on the command line
	if err != nil {
		return nil, fmt.Errorf("the certificate of the vault could not be read: %w", err)
	}
	defer f.Close() //nolint:errcheck // read only
	b, err := io.ReadAll(io.LimitReader(f, maxCertFile+1))
	if err != nil {
		return nil, fmt.Errorf("the certificate of the vault could not be read: %w", err)
	}
	if len(b) > maxCertFile {
		return nil, fmt.Errorf("%s is too long to be a certificate", path)
	}
	if _, err := server.ClientTLSConfig(b); err != nil {
		return nil, fmt.Errorf("%s is not a certificate this agent can trust a vault by: %w", path, err)
	}
	return b, nil
}

// runAgentPair is "qcoffer agent pair".
func runAgentPair(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("qcoffer agent pair", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { _, _ = fmt.Fprint(stderr, agentUsage) }
	serverURL := fs.String("server", "", "")
	certFile := fs.String("server-cert", "", "")
	ownerFP := fs.String("owner-fingerprint", "", "")
	label := fs.String("label", "", "")
	agentDir := fs.String("agent-dir", "", "")
	configFile := fs.String("config", "", "")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	usage := func(format string, a ...any) int {
		_, _ = fmt.Fprintf(stderr, "qcoffer agent pair: "+format+"\n", a...)
		fs.Usage()
		return 2
	}
	fail := func(format string, a ...any) int {
		_, _ = fmt.Fprintf(stderr, "qcoffer agent pair: "+format+"\n", a...)
		return 1
	}
	if fs.NArg() != 0 {
		return usage("unexpected argument %q", fs.Arg(0))
	}
	for _, need := range []struct{ flag, value string }{
		{"--server", *serverURL}, {"--server-cert", *certFile}, {"--owner-fingerprint", *ownerFP}, {"--label", *label},
	} {
		if need.value == "" {
			return usage("%s is needed", need.flag)
		}
	}
	// Everything the person typed is checked before anything is made or asked of the
	// keychain: a mistake costs nothing.
	address, err := agentclient.NormalizeAddress(*serverURL)
	if err != nil {
		return usage("--server: %v", err)
	}
	if !crypto.ValidPairingLabel(*label) {
		return usage("--label: %v", agentclient.ErrBadLabel)
	}
	if _, err := agentclient.ParseOwnerFingerprint(*ownerFP); err != nil {
		return usage("--owner-fingerprint: %v", err)
	}
	cfg := settings.Default()
	if *configFile != "" {
		if cfg, err = settings.Load(*configFile); err != nil {
			return fail("%v", err)
		}
	}
	certPEM, err := readCertificate(*certFile)
	if err != nil {
		return fail("%v", err)
	}
	dirPath, err := agentDirFor(*agentDir)
	if err != nil {
		return fail("%v", err)
	}

	store, err := agentclient.OpenStore(dirPath)
	if err != nil {
		return fail("%v", err)
	}
	if p, ok, err := store.Paired(); err != nil {
		return fail("%v", err)
	} else if ok {
		return fail("%v\n  It is paired with the vault at %s (key entry %s).", agentclient.ErrAlreadyPaired, p.Address, p.KeyID)
	}

	agent, err := agentKeys(ctx, dirPath, cfg, stdout)
	if err != nil {
		return fail("%v", err)
	}
	defer agent.Destroy()

	vault, err := agentclient.NewVault(address, certPEM, agentclient.VaultOptions{
		Timeout: cfg.Agent.HTTPTimeout.D(), MaxResponseBytes: cfg.Agent.MaxResponseBytes,
	})
	if err != nil {
		return fail("%v", err)
	}
	defer vault.Close()

	wait := cfg.Agent.MaxWait.D()
	paired, err := agentclient.Pair(ctx, agentclient.Config{
		Vault: vault, Keys: agent, Store: store, Label: *label, OwnerFingerprint: *ownerFP,
		PollInterval: cfg.Agent.PollInterval.D(), PollMaxInterval: cfg.Agent.PollMaxInterval.D(), MaxWait: wait,
		Show: func(o agentclient.Offer) { showOffer(stdout, o, wait) },
	})
	switch {
	case err == nil:
	case !paired.KeyID.IsZero():
		// Paired, and the request could not be forgotten: the pairing is what counts.
		_, _ = fmt.Fprintf(stderr, "qcoffer agent pair: %v\n", err)
	case ctx.Err() != nil:
		return fail("stopped. The request is kept: run the command again to go on with it")
	case errors.Is(err, agentclient.ErrOwnerKey):
		return fail("%v\n  Do not go on with this vault until this is explained. The request is kept, so that the command can be run again with the right fingerprint.", err)
	default:
		return fail("%v", err)
	}
	_, _ = fmt.Fprintln(stdout)
	_, _ = fmt.Fprintln(stdout, "This agent is paired.")
	_, _ = fmt.Fprintf(stdout, "  Vault:          %s\n", paired.Address)
	_, _ = fmt.Fprintf(stdout, "  Owner key:      %s (the one you were told)\n", keys.ShortFingerprint(paired.Owner.Fingerprint()))
	_, _ = fmt.Fprintf(stdout, "  Key entry:      %s\n", paired.KeyID)
	_, _ = fmt.Fprintf(stdout, "  Approved:       %s\n", time.Unix(paired.ApprovedAt, 0).UTC().Format("2006-01-02 15:04 UTC"))
	_, _ = fmt.Fprintf(stdout, "  Kept in:        %s\n", dirPath)
	return 0
}

// agentKeys loads the agent's keys from its folder, or makes them if there are none.
// The keychain is asked first, while the person is at the screen: a keychain that is
// locked or refuses is found out before anything is made.
func agentKeys(ctx context.Context, path string, cfg settings.Settings, stdout io.Writer) (*keys.Agent, error) {
	storage, err := storageFor(cfg.Keys.Storage)
	if err != nil {
		return nil, err
	}
	dir, err := keys.OpenAgentDir(path, keys.WithKeychain(newKeychain(cfg.Keys.KeychainTimeout.D()), storage))
	if err != nil {
		return nil, err
	}
	has, err := dir.HasAgent()
	if err != nil {
		return nil, err
	}
	if has {
		a, err := dir.LoadAgent(ctx)
		if err != nil {
			if adv := keychainAdvice(err); adv != "" {
				return nil, fmt.Errorf("%w. %s", err, adv)
			}
			return nil, fmt.Errorf("the agent's keys in %s do not open: %w", path, err)
		}
		return a, nil
	}
	plan, err := dir.Plan(ctx)
	if err != nil {
		return nil, errors.New(keychainRefusal(err))
	}
	if plan.Fallback != nil {
		_, _ = fmt.Fprintf(stdout, "Note: %v.\nThe agent's keys will be kept in files that only this user can read. To make this an error instead, set keys.storage to \"keychain\" in the settings file.\n\n", plan.Fallback)
	}
	a, err := keys.NewAgent()
	if err != nil {
		return nil, fmt.Errorf("the agent's keys could not be made: %w", err)
	}
	how, err := dir.SaveAgent(ctx, a, time.Now())
	if err != nil {
		a.Destroy()
		return nil, err
	}
	_, _ = fmt.Fprintf(stdout, "Made this agent's keys in %s, %s.\n\n", path, how)
	return a, nil
}

// showOffer says what the person by the owner's device needs: the code, the key's
// fingerprint, and the label on a line of its own, since the label is the only one of
// the three that the agent chose freely.
func showOffer(w io.Writer, o agentclient.Offer, wait time.Duration) {
	if o.Resumed {
		_, _ = fmt.Fprintln(w, "Going on with the request an earlier run made.")
	}
	_, _ = fmt.Fprintln(w, "Waiting for the owner to approve this agent.")
	_, _ = fmt.Fprintln(w)
	_, _ = fmt.Fprintf(w, "  Code:         %s\n", o.Code)
	_, _ = fmt.Fprintf(w, "  Fingerprint:  %s  (this agent's key)\n", o.Fingerprint)
	_, _ = fmt.Fprintln(w)
	_, _ = fmt.Fprintf(w, "  Label:        %s\n", o.Label)
	_, _ = fmt.Fprintln(w)
	_, _ = fmt.Fprintln(w, "The owner compares the code and the fingerprint with the ones their device shows for this request, and approves it only if both are the same. The label is only what this agent calls itself: it proves nothing.")
	_, _ = fmt.Fprintf(w, "Waiting up to %s. Press Ctrl-C to stop: running this command again goes on with the same request.\n", wait)
}
