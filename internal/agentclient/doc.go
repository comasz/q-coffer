// Package agentclient is what an agent's helper does towards the vault: it asks to
// be paired, waits for the owner, checks the owner's answer, and keeps what it was
// paired with. It holds the agent's own private keys only through [keys.Dir]
// and never writes a secret, a key or a value anywhere.
package agentclient
