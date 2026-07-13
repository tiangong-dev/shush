// Capability token resolution: --capability/--cap flag > SHUSH_CAPABILITY env > empty.
package shush

import (
	"os"
	"strings"
)

const EnvCapability = "SHUSH_CAPABILITY"

// ResolveCapability resolves capability in this order:
// --capability/--cap flag, SHUSH_CAPABILITY env, then empty.
func ResolveCapability(args []string) string {
	if capability := capabilityFromArgs(args); capability != "" {
		return capability
	}
	return strings.TrimSpace(os.Getenv(EnvCapability))
}

func capabilityFromArgs(args []string) string {
	for i := 0; i < len(args); i++ {
		if (args[i] == "--capability" || args[i] == "--cap") && i+1 < len(args) {
			return strings.TrimSpace(args[i+1])
		}
		if strings.HasPrefix(args[i], "--capability=") {
			return strings.TrimSpace(strings.TrimPrefix(args[i], "--capability="))
		}
		if strings.HasPrefix(args[i], "--cap=") {
			return strings.TrimSpace(strings.TrimPrefix(args[i], "--cap="))
		}
	}
	return ""
}
