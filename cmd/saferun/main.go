package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/dag12y/saferun/internal/audit"
	"github.com/dag12y/saferun/internal/cli"
	"github.com/dag12y/saferun/internal/osv"
	"github.com/dag12y/saferun/internal/package_manager"
	"github.com/dag12y/saferun/internal/registry"
	"github.com/dag12y/saferun/internal/sandbox"
	"github.com/dag12y/saferun/internal/setup"
	"github.com/dag12y/saferun/internal/version"
)

func main() {
	command, err := cli.Parse(os.Args[1:])
	if err != nil {
		if command.JSON {
			writeJSONError(err)
			os.Exit(1)
		}
		fmt.Fprintln(os.Stderr, "Error:", err)
		os.Exit(1)
	}

	switch command.PackageManager {
	case "help":
		fmt.Print(cli.HelpText(version.Version))
		return
	case "version":
		fmt.Printf("SafeRun %s\n", version.Version)
		return
	}

	if !command.JSON && command.Format == "" && command.PackageManager != "pnpm" {
		fmt.Println("SafeRun")
		fmt.Println("Secure package installation sandbox")
		fmt.Println()
	}

	config := sandbox.DefaultConfig()
	dockerCtx, dockerCancel := setup.DockerTimeoutContext()
	defer dockerCancel()
	pullCtx, pullCancel := setup.PullTimeoutContext()
	defer pullCancel()

	switch command.PackageManager {
	case "audit":
		showAll := false
		clear := false
		if len(command.Arguments) == 1 {
			switch command.Arguments[0] {
			case "--all":
				showAll = true
			case "--clear":
				clear = true
			}
		}
		if clear {
			if err := audit.Clear(); err != nil {
				fmt.Fprintf(os.Stderr, "Error: clear audit log: %v\n", err)
				os.Exit(1)
			}
			fmt.Println("SafeRun audit history cleared.")
			return
		}
		limit := 10
		if showAll {
			limit = -1
		}
		events, malformed, err := audit.ReadRecentWithStats(audit.DefaultPath(), limit)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error: read audit log: %v\n", err)
			os.Exit(1)
		}
		if malformed > 0 {
			fmt.Printf("Warning: skipped %d malformed audit entry(s).\n\n", malformed)
		}
		fmt.Println("SafeRun Audit Log")
		fmt.Println("-----------------")
		fmt.Println(audit.FormatRecent(events))
		if showAll {
			fmt.Printf("\nShowing %d total event(s).\n", len(events))
		} else if len(events) == 0 {
			fmt.Println("\nShowing 0 most recent events. Use 'saferun audit --all' to view all events.")
		} else if len(events) < 10 {
			fmt.Printf("\nShowing %d most recent event(s). Use 'saferun audit --all' to view all events.\n", len(events))
		} else {
			fmt.Println("\nShowing 10 most recent events. Use 'saferun audit --all' to view all events.")
		}
		return
	case "setup":
		fmt.Println("SafeRun")
		fmt.Println("Secure package installation sandbox")
		fmt.Println()
		fmt.Println("SafeRun Setup")
		fmt.Println("-------------")
		fmt.Println()
		fmt.Println("Docker")
		dockerStatus, err := setup.CheckDockerAvailability(dockerCtx, setup.RealDocker{})
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error: determine Docker status: %v\n", err)
			os.Exit(1)
		}
		if !dockerStatus.Installed {
			fmt.Println("✗ Docker is not installed")
			fmt.Println()
			fmt.Println("SafeRun requires Docker to create isolated package sandboxes.")
			fmt.Println("Please install Docker and run `saferun setup` again.")
			os.Exit(1)
		}
		fmt.Println("✓ Docker is installed")
		if !dockerStatus.DaemonRunning {
			fmt.Println("✗ Docker daemon is not running")
			fmt.Println()
			fmt.Println("Please start Docker and run `saferun setup` again.")
			os.Exit(1)
		}
		fmt.Println("✓ Docker daemon is running")
		fmt.Println()
		fmt.Println("Sandbox Image")
		imageAvailable, err := setup.CheckSandboxImage(dockerCtx, setup.RealDocker{}, config.Image)
		if err != nil {
			fmt.Printf("✗ SafeRun sandbox image not found\n\nPulling %s...\n", config.Image)
			if _, err := setup.EnsureSandboxImage(pullCtx, setup.RealDocker{}, config.Image); err != nil {
				fmt.Println("✗ Failed to download SafeRun sandbox image")
				fmt.Fprintf(os.Stderr, "Error: %v\n", err)
				os.Exit(1)
			}
			fmt.Println("✓ Sandbox image downloaded")
		} else if imageAvailable {
			fmt.Println("✓ SafeRun sandbox image is available")
		}
		fmt.Println()
		fmt.Println("✓ SafeRun setup complete.")
		fmt.Println()
		fmt.Println("You can now run:")
		fmt.Println()
		fmt.Printf("  saferun npm install <package>\n")
		return
	case "pnpm":
		if command.Operation != "scan" || len(command.Arguments) != 0 || command.JSON || (command.Format != "" && command.Format != "sarif") {
			fmt.Fprintln(os.Stderr, "Usage: saferun pnpm scan [--format=sarif]")
			os.Exit(1)
		}
		if err := package_manager.ScanPNPM(config, ".", os.Stdout); err != nil {
			fmt.Fprintln(os.Stderr, "Error:", err)
			if errors.Is(err, package_manager.ErrPolicyBlocked) {
				os.Exit(3)
			}
			os.Exit(1)
		}
	case "npm":
		if command.Operation != "install" {
			if command.JSON {
				writeJSONError(fmt.Errorf("unsupported npm operation: %s", command.Operation))
				os.Exit(1)
			}
			fmt.Fprintf(os.Stderr, "Error: unsupported npm operation: %s\n\nUsage:\n  saferun npm install <package> [options]\n", command.Operation)
			os.Exit(1)
		}

		manager := package_manager.NPM{
			Sandbox: config,
			Registry: registry.NPMRegistry{
				BaseURL: "https://registry.npmjs.org",
			},
			CheckVulnsFunc: osv.DefaultClient().CheckPackage,
			JSON:           command.JSON,
			Format:         command.Format,
		}

		if err := manager.Install(command.Arguments); err != nil {
			if errors.Is(err, package_manager.ErrPolicyBlocked) {
				fmt.Fprintf(os.Stderr, "Error: %s\n", err)
				os.Exit(3)
			}
			if command.JSON || command.Format == "sarif" {
				if command.JSON {
					writeJSONError(err)
				} else {
					fmt.Fprintf(os.Stderr, "Error: %s\n", err)
				}
				os.Exit(1)
			}
			fmt.Fprintf(os.Stderr, "Error: %s\n", err)
			os.Exit(1)
		}

	default:
		if command.JSON {
			writeJSONError(fmt.Errorf("unsupported package manager: %s", command.PackageManager))
			os.Exit(1)
		}
		fmt.Fprintf(
			os.Stderr,
			"Error: unsupported package manager: %s\n\nUsage:\n  saferun npm install <package> [options]\n",
			command.PackageManager,
		)
		os.Exit(1)
	}
}

func writeJSONError(err error) {
	category := "saferun operation failed"
	if strings.Contains(err.Error(), "failed to resolve package") {
		category = "package resolution failed"
	} else if strings.Contains(err.Error(), "failed to download package") {
		category = "package download failed"
	}
	_ = json.NewEncoder(os.Stdout).Encode(struct {
		Error   string `json:"error"`
		Message string `json:"message"`
	}{Error: category, Message: err.Error()})
}
