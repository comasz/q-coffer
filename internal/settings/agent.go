package settings

import (
	"errors"
	"fmt"
	"time"
)

// The bounds of the agent's settings. They are wide on purpose: a value outside
// them is a typing mistake, and the defaults are the ones to use.
const (
	minPollInterval    = 100 * time.Millisecond
	maxPollInterval    = time.Minute
	maxPollMax         = 10 * time.Minute
	minAgentWait       = time.Second
	maxAgentWait       = 24 * time.Hour
	minAgentHTTP       = time.Second
	maxAgentHTTP       = 5 * time.Minute
	minResponseBytes   = 4 << 10
	maxResponseBytes   = 16 << 20
	defaultResponseCap = 64 << 10
)

// Agent controls the helper that runs next to an agent and talks to the vault.
type Agent struct {
	// PollInterval is how long the helper waits between two questions to the vault
	// about its pairing request, from 100ms to 1m. The wait grows after each question,
	// up to PollMaxInterval, so an owner who is slow to answer is not asked every few
	// seconds, and a vault that says "slow down" is obeyed.
	PollInterval Duration `toml:"poll_interval"`
	// PollMaxInterval is the longest wait between two questions, from PollInterval to
	// 10m.
	PollMaxInterval Duration `toml:"poll_max_interval"`
	// MaxWait is the longest `qcoffer agent pair` waits for the owner in one run, from
	// 1s to 24h. A request that is still waiting then is kept, and the next run goes on
	// waiting for it while the vault still has it. The vault forgets a request that
	// nobody answers after pairing.expiry in any case.
	MaxWait Duration `toml:"max_wait"`
	// HTTPTimeout is how long one call to the vault may take, from 1s to 5m, the
	// answer included. A vault that says nothing is given up on.
	HTTPTimeout Duration `toml:"http_timeout"`
	// MaxResponseBytes is the most the helper reads of one answer of the vault, from
	// 4 KiB to 16 MiB. An answer that is longer is refused, so that a vault that means
	// harm cannot fill the helper's memory. The owner's approval of an agent comes to
	// about 12 KB.
	MaxResponseBytes int `toml:"max_response_bytes"`
}

// defaultAgent is the documented default: ask every 2 seconds, slowing to every 15,
// and wait 15 minutes, a little longer than a request is kept.
func defaultAgent() Agent {
	return Agent{
		PollInterval:     Duration(2 * time.Second),
		PollMaxInterval:  Duration(15 * time.Second),
		MaxWait:          Duration(15 * time.Minute),
		HTTPTimeout:      Duration(15 * time.Second),
		MaxResponseBytes: defaultResponseCap,
	}
}

func (a Agent) validate() error {
	if a.PollInterval.D() < minPollInterval || a.PollInterval.D() > maxPollInterval {
		return errors.New("agent.poll_interval must be between 100ms and 1m")
	}
	if a.PollMaxInterval.D() < a.PollInterval.D() || a.PollMaxInterval.D() > maxPollMax {
		return errors.New("agent.poll_max_interval must be between agent.poll_interval and 10m")
	}
	if a.MaxWait.D() < minAgentWait || a.MaxWait.D() > maxAgentWait {
		return errors.New("agent.max_wait must be between 1s and 24h")
	}
	if a.HTTPTimeout.D() < minAgentHTTP || a.HTTPTimeout.D() > maxAgentHTTP {
		return errors.New("agent.http_timeout must be between 1s and 5m")
	}
	if a.MaxResponseBytes < minResponseBytes || a.MaxResponseBytes > maxResponseBytes {
		return fmt.Errorf("agent.max_response_bytes must be between %d and %d", minResponseBytes, maxResponseBytes)
	}
	return nil
}
