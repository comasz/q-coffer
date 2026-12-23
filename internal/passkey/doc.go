// Package passkey is the owner's passkey login: it makes the options a browser
// needs to register or use a passkey, checks what the browser answers with, and
// keeps the short-lived state in between (the logins that are waiting for an answer
// and the sessions that have been granted).
package passkey
