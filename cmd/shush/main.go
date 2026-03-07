// Command shush provides a CLI for the in-memory secret cache agent.
package main

import (
	"bufio"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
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
	case "clear-all":
		runClearAll(args)
	case "token":
		runToken(args)
	case "help", "-h", "--help":
		printUsage()
	case "socket":
		runSocket(args)
	case "env":
		runEnv(args)
	case "run":
		runRun(args)
	default:
		fmt.Fprintf(os.Stderr, "shush: unknown command %q\n", cmd)
		printUsage()
		os.Exit(1)
	}
}

// filterSocketArgs returns args with --socket and its value removed (for flag parsers that don't know --socket).
func filterSocketArgs(args []string) []string {
	var out []string
	for i := 0; i < len(args); i++ {
		if args[i] == "--socket" {
			i++ // skip value
			continue
		}
		if strings.HasPrefix(args[i], "--socket=") {
			continue
		}
		out = append(out, args[i])
	}
	return out
}

// firstPositionalArg returns the first non-flag argument (skips --socket and --socket=value).
func firstPositionalArg(args []string) string {
	for i := 0; i < len(args); i++ {
		if args[i] == "--socket" {
			i++ // skip socket value
			continue
		}
		if strings.HasPrefix(args[i], "--socket=") {
			continue
		}
		if !strings.HasPrefix(args[i], "-") {
			return args[i]
		}
	}
	return ""
}

func runServe(args []string) {
	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	socket := fs.String("socket", "", "socket path")
	_ = fs.Parse(args)
	if *socket == "" {
		*socket = shush.ResolveSocketPath(nil)
	}
	if err := shush.Serve(*socket, os.Stderr); err != nil {
		fmt.Fprintf(os.Stderr, "shush serve: %v\n", err)
		os.Exit(1)
	}
}

func runStart(args []string) {
	socket := shush.ResolveSocketPath(args)
	if err := shush.StartProcess(socket, nil); err != nil {
		fmt.Fprintf(os.Stderr, "shush start: %v\n", err)
		os.Exit(1)
	}
	fmt.Fprintf(os.Stderr, "shush agent started at %s\n", socket)
}

func runStop(args []string) {
	socket := shush.ResolveSocketPath(args)
	if err := shush.Stop(socket); err != nil {
		fmt.Fprintf(os.Stderr, "shush stop: %v\n", err)
		os.Exit(1)
	}
}

func runStatus(args []string) {
	socket := shush.ResolveSocketPath(args)
	if err := shush.Ping(socket); err != nil {
		fmt.Fprintf(os.Stderr, "shush agent not running at %s\n", socket)
		os.Exit(1)
	}
	fmt.Println("shush agent is running")
}

func runSet(args []string) {
	fs := flag.NewFlagSet("set", flag.ExitOnError)
	ttl := fs.Duration("ttl", 10*time.Minute, "secret TTL")
	secretFlag := fs.String("secret", "", "secret value (default: read from stdin)")
	_ = fs.Parse(filterSocketArgs(args))

	sock := shush.ResolveSocketPath(args)
	key := firstPositionalArg(args)
	if key == "" {
		fmt.Fprintln(os.Stderr, "shush set: key is required")
		os.Exit(1)
	}

	var secret []byte
	if *secretFlag != "" {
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

	client := shush.NewClient(sock, key, *ttl)
	if err := client.Set(secret); err != nil {
		fmt.Fprintf(os.Stderr, "shush set: %v\n", err)
		os.Exit(1)
	}
}

func runGet(args []string) {
	_ = flag.NewFlagSet("get", flag.ExitOnError).Parse(filterSocketArgs(args))

	sock := shush.ResolveSocketPath(args)
	key := firstPositionalArg(args)
	if key == "" {
		fmt.Fprintln(os.Stderr, "shush get: key is required")
		os.Exit(1)
	}

	client := shush.NewClient(sock, key, 0)
	secret, found, err := client.Get()
	if err != nil {
		fmt.Fprintf(os.Stderr, "shush get: %v\n", err)
		os.Exit(1)
	}
	if !found {
		os.Exit(1)
	}
	defer shush.Wipe(secret)
	os.Stdout.Write(secret)
}

func runClear(args []string) {
	_ = flag.NewFlagSet("clear", flag.ExitOnError).Parse(filterSocketArgs(args))

	sock := shush.ResolveSocketPath(args)
	key := firstPositionalArg(args)
	if key == "" {
		fmt.Fprintln(os.Stderr, "shush clear: key is required")
		os.Exit(1)
	}

	client := shush.NewClient(sock, key, 0)
	if err := client.Clear(); err != nil {
		fmt.Fprintf(os.Stderr, "shush clear: %v\n", err)
		os.Exit(1)
	}
}

func runClearAll(args []string) {
	socket := shush.ResolveSocketPath(args)
	if err := shush.ClearAll(socket); err != nil {
		fmt.Fprintf(os.Stderr, "shush clear-all: %v\n", err)
		os.Exit(1)
	}
}

func runToken(args []string) {
	if len(args) < 1 {
		fmt.Fprintln(os.Stderr, "shush token: subcommand required (create, resolve)")
		os.Exit(1)
	}
	sub := args[0]
	subArgs := args[1:]

	switch sub {
	case "create":
		runTokenCreate(subArgs)
	case "resolve":
		runTokenResolve(subArgs)
	default:
		fmt.Fprintf(os.Stderr, "shush token: unknown subcommand %q\n", sub)
		os.Exit(1)
	}
}

func runTokenCreate(args []string) {
	// Filter out --socket for flag parser (it doesn't know about it)
	argsForFlags := filterSocketArgs(args)

	fs := flag.NewFlagSet("token create", flag.ExitOnError)
	ttl := fs.Duration("ttl", 2*time.Minute, "token TTL")
	maxUses := fs.Int("max-uses", 8, "max use count")
	bindPID := fs.Int("bind-pid", 0, "bind token to peer process PID")
	bindProcessStartTime := fs.Int64("bind-process-start-time", 0, "bind token to peer process start time")
	bindParentPID := fs.Int("bind-parent-pid", 0, "bind token to peer parent PID")
	bindAncestorPID := fs.Int("bind-ancestor-pid", 0, "bind token to peer ancestor PID")
	bindExecutable := fs.String("bind-executable", "", "bind token to peer executable (full path or basename)")
	singleUseShort := fs.Bool("single-use-short", false, "use single-use short-lived template")
	_ = fs.Parse(argsForFlags)

	sock := shush.ResolveSocketPath(args)

	scanner := bufio.NewScanner(os.Stdin)
	var secret string
	if scanner.Scan() {
		secret = strings.TrimSuffix(scanner.Text(), "\n")
	}
	if secret == "" {
		fmt.Fprintln(os.Stderr, "shush token create: secret required (read from stdin)")
		os.Exit(1)
	}

	opts := shush.TokenOptions{
		TTL:                  *ttl,
		MaxUses:              *maxUses,
		BindPID:              *bindPID,
		BindProcessStartTime: *bindProcessStartTime,
		BindParentPID:        *bindParentPID,
		BindAncestorPID:      *bindAncestorPID,
		BindExecutable:       *bindExecutable,
	}
	if *singleUseShort {
		short := shush.NewShortLivedSingleUseTokenOptions()
		opts.TTL = short.TTL
		opts.MaxUses = short.MaxUses
	}

	token, _, err := shush.RegisterTokenWithOptions(sock, secret, opts)
	if err != nil {
		fmt.Fprintf(os.Stderr, "shush token create: %v\n", err)
		os.Exit(1)
	}
	fmt.Println(token)
}

func runTokenResolve(args []string) {
	sock := shush.ResolveSocketPath(args)
	// Extract token (first non-flag arg; flag pkg stops at first non-flag)
	var token string
	for i := 0; i < len(args); i++ {
		if args[i] == "--socket" {
			i++ // skip socket value
			continue
		}
		if strings.HasPrefix(args[i], "--socket=") {
			continue
		}
		if !strings.HasPrefix(args[i], "-") {
			token = args[i]
			break
		}
	}
	if token == "" {
		fmt.Fprintln(os.Stderr, "shush token resolve: token is required")
		os.Exit(1)
	}

	secret, err := shush.ResolveToken(sock, token)
	if err != nil {
		fmt.Fprintf(os.Stderr, "shush token resolve: %v\n", err)
		os.Exit(1)
	}
	fmt.Println(secret)
}

func runSocket(args []string) {
	fmt.Println(shush.ResolveSocketPath(args))
}

func runEnv(args []string) {
	socket := shush.ResolveSocketPath(args)
	fmt.Printf("export SHUSH_SOCKET=%q\n", socket)
}

func runRun(args []string) {
	fs := flag.NewFlagSet("run", flag.ExitOnError)
	envVar := fs.String("env", "SHUSH_SECRET", "environment variable name for secret")
	_ = fs.Parse(filterSocketArgs(args))

	sock := shush.ResolveSocketPath(args)
	rest := fs.Args()
	if len(rest) < 2 {
		fmt.Fprintln(os.Stderr, "shush run: key and command required")
		os.Exit(1)
	}

	key := rest[0]

	// Support "shush run <key> -- <cmd> <args>" or "shush run <key> <cmd> [args...]"
	var cmdArgs []string
	for i := 1; i < len(rest); i++ {
		if rest[i] == "--" {
			cmdArgs = rest[i+1:]
			break
		}
	}
	if len(cmdArgs) == 0 {
		cmdArgs = rest[1:]
	}
	if len(cmdArgs) == 0 {
		fmt.Fprintln(os.Stderr, "shush run: command required")
		os.Exit(1)
	}

	client := shush.NewClient(sock, key, 0)
	secret, found, err := client.Get()
	if err != nil {
		fmt.Fprintf(os.Stderr, "shush run: %v\n", err)
		os.Exit(1)
	}
	if !found {
		fmt.Fprintln(os.Stderr, "shush run: secret not found for key")
		os.Exit(1)
	}
	defer shush.Wipe(secret)

	cmd := exec.Command(cmdArgs[0], cmdArgs[1:]...)
	cmd.Stdin = os.Stdin
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	cmd.Env = append(os.Environ(), fmt.Sprintf("%s=%s", *envVar, string(secret)))

	if err := cmd.Run(); err != nil {
		if exitErr, ok := err.(*exec.ExitError); ok {
			os.Exit(exitErr.ExitCode())
		}
		fmt.Fprintf(os.Stderr, "shush run: %v\n", err)
		os.Exit(1)
	}
}

func printUsage() {
	fmt.Print(`shush - in-memory secret cache agent

Usage:
  shush serve  [--socket <path>]     Run agent in foreground
  shush start  [--socket <path>]      Start agent in background
  shush stop   [--socket <path>]      Stop agent
  shush status [--socket <path>]      Check if agent is running
  shush ping   [--socket <path>]      Alias for status
  shush version                       Print version

  shush set <key> [--socket <path>] [--ttl <duration>] [--secret <value>]
      Store secret (from stdin or --secret)

  shush get <key> [--socket <path>]
      Retrieve and print secret

  shush clear <key> [--socket <path>]
      Clear secret for key

  shush clear-all [--socket <path>]
      Clear all cached secrets and tokens

  shush token create [--socket <path>] [--ttl <d>] [--max-uses <n>] [--bind-pid <pid>] [--bind-process-start-time <ticks>] [--bind-parent-pid <pid>] [--bind-ancestor-pid <pid>] [--bind-executable <name|path>] [--single-use-short]
      Create one-time token (secret from stdin)

  shush token resolve <token> [--socket <path>]
      Resolve token and print secret

  shush socket [--socket <path>]
      Print socket path

  shush env [--socket <path>]
      Print export SHUSH_SOCKET=... for eval

  shush run <key> [--socket <path>] [--env <var>] [--] <command> [args...]
      Run command with secret in environment variable (default: SHUSH_SECRET)

  shush help
      Show this help

Default socket: ~/.config/shush/agent.sock
Override with --socket or SHUSH_SOCKET env var.
`)
}
