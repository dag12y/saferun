package analyzer

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
)

type ProcessFinding struct {
	Command  string
	Severity string
	Reason   string
}

func AnalyzeProcesses(ctx context.Context, containerID string) ([]ProcessFinding, error) {
	cmd := exec.CommandContext(ctx,
		"docker",
		"exec",
		containerID,
		"sh",
		"-c",
		`if [ -s /tmp/saferun-process.log ]; then cat /tmp/saferun-process.log; else for proc in /proc/[0-9]*/cmdline; do [ -r "$proc" ] || continue; tr '\0' ' ' < "$proc"; echo; done; fi`,
	)

	output, err := cmd.CombinedOutput()
	if err != nil {
		return nil, fmt.Errorf("inspect sandbox processes: %w", err)
	}

	return DeduplicateProcessFindings(AnalyzeProcessOutput(string(output))), nil
}

// DeduplicateProcessFindings removes duplicate process findings while preserving order.
func DeduplicateProcessFindings(findings []ProcessFinding) []ProcessFinding {
	seen := make(map[string]struct{}, len(findings))
	unique := make([]ProcessFinding, 0, len(findings))
	for _, f := range findings {
		key := strings.ToLower(f.Command) + "|" + f.Severity + "|" + f.Reason
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		unique = append(unique, f)
	}
	return unique
}

func AnalyzeProcRoot(root string) ([]ProcessFinding, error) {
	entries, err := os.ReadDir(root)
	if err != nil {
		return nil, fmt.Errorf("read proc root: %w", err)
	}

	var lines []string
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		if _, err := strconv.Atoi(entry.Name()); err != nil {
			continue
		}

		cmdlinePath := filepath.Join(root, entry.Name(), "cmdline")
		data, err := os.ReadFile(cmdlinePath)
		if err != nil {
			continue
		}
		if len(data) == 0 {
			continue
		}

		line := strings.TrimSpace(strings.ReplaceAll(string(data), "\x00", " "))
		if line != "" {
			lines = append(lines, line)
		}
	}

	return AnalyzeProcessOutput(strings.Join(lines, "\n")), nil
}

func AnalyzeProcessOutput(output string) []ProcessFinding {
	var findings []ProcessFinding

	for _, line := range strings.Split(output, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}

		cmdName := firstCommandName(line)
		if cmdName == "" {
			continue
		}

		lowerLine := strings.ToLower(line)
		lowerName := strings.ToLower(cmdName)

		switch lowerName {
		case "curl", "wget", "nc", "netcat":
			findings = append(findings, ProcessFinding{
				Command:  cmdName,
				Severity: "HIGH",
				Reason:   "Network download utility executed",
			})
		case "bash":
			if strings.Contains(lowerLine, "curl") ||
				strings.Contains(lowerLine, "wget") ||
				strings.Contains(lowerLine, "nc ") ||
				strings.Contains(lowerLine, "netcat") ||
				strings.Contains(lowerLine, "bash -c") {
				findings = append(findings, ProcessFinding{
					Command:  cmdName,
					Severity: "MEDIUM",
					Reason:   "Shell process executed suspicious payload",
				})
			}
		}
	}

	return findings
}

func firstCommandName(line string) string {
	fields := strings.Fields(line)
	if len(fields) == 0 {
		return ""
	}
	return filepath.Base(fields[0])
}
