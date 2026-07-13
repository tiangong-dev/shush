// Command shush provides a CLI for the in-memory secret cache agent.
package main

import (
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/tiangong-dev/shush"
)

var version = "dev"

func main() {
	if len(os.Args) < 2 {
		printUsage()
		os.Exit(1)
	}

	cmd := os.Args[1]
	args := os.Args[2:]

	switch cmd {
	case "serve":
		runServe(args)
	case "start":
		runStart(args)
	case "stop":
		runStop(args)
	case "status", "ping":
		runStatus(args)
	case "version":
		fmt.Println(version)
	case "set":
		runSet(args)
	case "get":
		runGet(args)
	case "clear":
		runClear(args)
	case "token":
		runToken(args)
	case "help", "-h", "--help":
		printUsage()
	default:
		fmt.Fprintf(os.Stderr, "shush: unknown command %q\n", cmd)
		printUsage()
		os.Exit(1)
	}
}

func stripGlobalFlags(args []string) []string {
	var out []string
	for i := 0; i < len(args); i++ {
		if args[i] == "--socket" {
			i++
			continue
		}
		if strings.HasPrefix(args[i], "--socket=") {
			continue
		}
		if args[i] == "--capability" || args[i] == "--cap" {
			i++
			continue
		}
		if strings.HasPrefix(args[i], "--capability=") || strings.HasPrefix(args[i], "--cap=") {
			continue
		}
		out = append(out, args[i])
	}
	return out
}

func runServe(args []string) {
	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	socket := fs.String("socket", "", "socket path")
	// stripGlobalFlags removes --socket/--capability/--cap, so fs only parses
	// what's left; capability is delegated to ResolveCapability(args) below.
	_ = fs.Parse(stripGlobalFlags(args))
	if strings.TrimSpace(*socket) == "" {
		*socket = shush.ResolveSocketPath(args)
	}
	capability := shush.ResolveCapability(args)
	if err := shush.ServeWithCapability(*socket, os.Stderr, capability); err != nil {
		fmt.Fprintf(os.Stderr, "shush serve: %v\n", err)
		os.Exit(1)
	}
}

func runStart(args []string) {
	socket := shush.ResolveSocketPath(args)
	capability := shush.ResolveCapability(args)
	if err := shush.StartProcessWithCapability(socket, nil, capability); err != nil {
		fmt.Fprintf(os.Stderr, "shush start: %v\n", err)
		os.Exit(1)
	}
	fmt.Fprintf(os.Stderr, "shush agent started at %s\n", socket)
}

func runStop(args []string) {
	socket := shush.ResolveSocketPath(args)
	capability := shush.ResolveCapability(args)
	if err := shush.StopWithCapability(socket, capability); err != nil {
		fmt.Fprintf(os.Stderr, "shush stop: %v\n", err)
		os.Exit(1)
	}
}

func runStatus(args []string) {
	socket := shush.ResolveSocketPath(args)
	capability := shush.ResolveCapability(args)
	if err := shush.PingWithCapability(socket, capability); err != nil {
		fmt.Fprintf(os.Stderr, "shush agent not running at %s\n", socket)
		os.Exit(1)
	}
	fmt.Println("shush agent is running")
}

// setupKeyedClient is shared by runSet/runGet/runClear. It:
//  1. strips global flags (--socket, --capability, --cap) from args,
//  2. lifts the first positional (the key) out so the remaining tokens are
//     all flags — Go's stdlib flag package stops parsing at the first
//     non-flag, so without this step `set <key> --secret v` would never
//     see `--secret`,
//  3. parses fs with the lifted flag tokens,
//  4. builds a Client wired to socket + capability resolved from raw args.
//
// ttl == 0 means "use the library default".
func setupKeyedClient(cmd string, args []string, fs *flag.FlagSet, ttl time.Duration) (*shush.Client, string) {
	stripped := stripGlobalFlags(args)
	key, flagTokens := liftFirstPositional(stripped)
	if key == "" {
		fmt.Fprintf(os.Stderr, "shush %s: key is required\n", cmd)
		os.Exit(1)
	}
	_ = fs.Parse(flagTokens)
	socket := shush.ResolveSocketPath(args)
	client := shush.NewClient(socket, key, ttl)
	client.Capability = shush.ResolveCapability(args)
	return client, key
}

// liftFirstPositional returns the first non-flag token plus the remaining
// tokens with that positional removed. Anything starting with "-" is treated
// as a flag (and its potential value is preserved by leaving it in place).
func liftFirstPositional(args []string) (string, []string) {
	for i, a := range args {
		if !strings.HasPrefix(a, "-") {
			out := make([]string, 0, len(args)-1)
			out = append(out, args[:i]...)
			out = append(out, args[i+1:]...)
			return a, out
		}
	}
	return "", args
}

func runSet(args []string) {
	fs := flag.NewFlagSet("set", flag.ExitOnError)
	ttl := fs.Duration("ttl", 10*time.Minute, "secret TTL")
	secretFlag := fs.String("secret", "", "secret value (default: read from stdin)")
	client, _ := setupKeyedClient("set", args, fs, 0)
	// Apply ttl now that fs.Parse has populated it (setupKeyedClient parsed fs).
	client.TTL = *ttl

	var secret []byte
	if *secretFlag != "" {
		// --secret exposes the secret via the process arg list (visible to `ps`)
		// and the user's shell history; nudge users toward the stdin path.
		fmt.Fprintln(os.Stderr, "shush set: warning: --secret exposes the secret via 'ps' and shell history; prefer stdin (e.g. echo $SECRET | shush set <key>)")
		secret = []byte(*secretFlag)
	} else {
		var err error
		secret, err = io.ReadAll(os.Stdin)
		if err != nil {
			fmt.Fprintf(os.Stderr, "shush set: %v\n", err)
			os.Exit(1)
		}
		if len(secret) == 0 {
			fmt.Fprintln(os.Stderr, "shush set: secret is required (use --secret or stdin)")
			os.Exit(1)
		}
	}

	if err := client.Set(secret); err != nil {
		fmt.Fprintf(os.Stderr, "shush set: %v\n", err)
		os.Exit(1)
	}
}

func runGet(args []string) {
	fs := flag.NewFlagSet("get", flag.ExitOnError)
	client, _ := setupKeyedClient("get", args, fs, 0)
	secret, found, err := client.Get()
	if err != nil {
		fmt.Fprintf(os.Stderr, "shush get: %v\n", err)
		os.Exit(1)
	}
	if !found {
		os.Exit(1)
	}
	defer shush.Wipe(secret)
	_, _ = os.Stdout.Write(secret)
}

func runClear(args []string) {
	fs := flag.NewFlagSet("clear", flag.ExitOnError)
	client, _ := setupKeyedClient("clear", args, fs, 0)
	if err := client.Clear(); err != nil {
		fmt.Fprintf(os.Stderr, "shush clear: %v\n", err)
		os.Exit(1)
	}
}

func runToken(args []string) {
	if len(args) < 1 {
		fmt.Fprintln(os.Stderr, "shush token: subcommand required (create, resolve)")
		os.Exit(1)
	}

	switch args[0] {
	case "create":
		runTokenCreate(args[1:])
	case "resolve":
		runTokenResolve(args[1:])
	default:
		fmt.Fprintf(os.Stderr, "shush token: unknown subcommand %q\n", args[0])
		os.Exit(1)
	}
}

func runTokenCreate(args []string) {
	fs := flag.NewFlagSet("token create", flag.ExitOnError)
	ttl := fs.Duration("ttl", 2*time.Minute, "token TTL")
	maxUses := fs.Int("max-uses", 8, "max use count")
	_ = fs.Parse(stripGlobalFlags(args))

	socket := shush.ResolveSocketPath(args)
	capability := shush.ResolveCapability(args)
	rawSecret, err := io.ReadAll(os.Stdin)
	if err != nil {
		fmt.Fprintf(os.Stderr, "shush token create: %v\n", err)
		os.Exit(1)
	}
	secret := strings.TrimRight(string(rawSecret), "\r\n")
	if strings.TrimSpace(secret) == "" {
		fmt.Fprintln(os.Stderr, "shush token create: secret required (read from stdin)")
		os.Exit(1)
	}

	token, _, err := shush.RegisterTokenWithCapability(socket, capability, secret, *ttl, *maxUses)
	if err != nil {
		fmt.Fprintf(os.Stderr, "shush token create: %v\n", err)
		os.Exit(1)
	}
	fmt.Println(token)
}

func runTokenResolve(args []string) {
	fs := flag.NewFlagSet("token resolve", flag.ExitOnError)
	_ = fs.Parse(stripGlobalFlags(args))

	rest := fs.Args()
	if len(rest) < 1 {
		fmt.Fprintln(os.Stderr, "shush token resolve: token is required")
		os.Exit(1)
	}
	socket := shush.ResolveSocketPath(args)
	capability := shush.ResolveCapability(args)

	secret, err := shush.ResolveTokenWithCapability(socket, capability, rest[0])
	if err != nil {
		fmt.Fprintf(os.Stderr, "shush token resolve: %v\n", err)
		os.Exit(1)
	}
	// Best-effort: the immutable string copy still lives in memory, but we can
	// scrub the byte slice we hand to Stdout. Library may grow ResolveTokenBytes*
	// later; this avoids the trailing newline of fmt.Println in the meantime.
	buf := []byte(secret)
	defer shush.Wipe(buf)
	_, _ = os.Stdout.Write(buf)
}

func printUsage() {
	fmt.Print(`shush - in-memory secret cache agent

Usage:
  shush serve  [--socket <path>] [--capability <token>]   Run agent in foreground
  shush start  [--socket <path>] [--capability <token>]   Start agent in background
  shush stop   [--socket <path>] [--capability <token>]   Stop agent
  shush status [--socket <path>] [--capability <token>]   Check if agent is running
  shush ping   [--socket <path>] [--capability <token>]   Alias for status
  shush version                    Print version

  shush set <key> [--socket <path>] [--capability <token>] [--ttl <duration>] [--secret <value>]
      Store secret (from stdin or --secret)

  shush get <key> [--socket <path>] [--capability <token>]
      Retrieve and print secret

  shush clear <key> [--socket <path>] [--capability <token>]
      Clear secret for key

  shush token create [--socket <path>] [--capability <token>] [--ttl <d>] [--max-uses <n>]
      Create one-time token (secret from stdin)

  shush token resolve <token> [--socket <path>] [--capability <token>]
      Resolve token and print secret

  shush help
      Show this help

Default socket: ~/.config/shush/agent.sock
Override with --socket or SHUSH_SOCKET env var.
Capability: --capability/--cap or SHUSH_CAPABILITY env var.
`)
}
