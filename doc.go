// Package shush is an in-memory secret cache agent accessible via Unix
// domain sockets. Secrets never touch the filesystem — they live only in
// a background agent process, protected by peer UID verification and
// automatic TTL expiry.
//
// Same-UID processes can read agent memory via ptrace; capability tokens
// provide session-level isolation but are not a defense against same-UID
// attackers. See README.md for the full threat model.
package shush
