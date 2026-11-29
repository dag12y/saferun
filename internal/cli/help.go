package cli

import "fmt"

func HelpText(version string) string {
	return fmt.Sprintf(`SafeRun %s

Secure package installation with sandboxed security analysis.

Usage:
  saferun <command> [arguments]

Commands:
  setup       Check and prepare the SafeRun environment
  npm         Securely install npm packages
  pnpm scan   Analyze a frozen pnpm install in Docker and emit SARIF
  audit       View or clear the SafeRun audit log
  version     Show SafeRun version
  help        Show help information

Options:
    -h, --help         Show help
      --version        Show version information
      --json           Output security report as JSON
      --format=<fmt>   Scan and output a report (json, sarif)
      --allow-host-scripts  Ask separately before running npm rebuild on the host
  audit --all          Show all audit events
  audit --clear        Clear audit history
`, version)
}
