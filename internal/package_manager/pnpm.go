package package_manager

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/dag12y/saferun/internal/analyzer"
	"github.com/dag12y/saferun/internal/config"
	"github.com/dag12y/saferun/internal/policy"
	"github.com/dag12y/saferun/internal/report"
	"github.com/dag12y/saferun/internal/risk"
	"github.com/dag12y/saferun/internal/sandbox"
	"github.com/dag12y/saferun/internal/version"
)

// ScanPNPM observes a frozen install in a disposable project copy.
func ScanPNPM(cfg sandbox.Config, dir string, output io.Writer) error {
	for _, name := range []string{"package.json", "pnpm-lock.yaml"} {
		info, err := os.Lstat(filepath.Join(dir, name))
		if err != nil {
			return err
		}
		if !info.Mode().IsRegular() {
			return fmt.Errorf("%s must be a regular file", name)
		}
	}
	hosts, err := config.LoadEgressHosts()
	if err != nil {
		return err
	}
	cfg.AllowedHosts = hosts
	cfg.ProjectDir = dir
	cfg.Output = os.Stderr
	// Bootstrap outside the staged project and invoke the pinned CLI directly.
	const install = `
cd /tmp
npm install --prefix /tmp/tool --no-audit --no-fund --ignore-scripts pnpm@10.34.9
cd /saferun/workspace
exec node /tmp/tool/node_modules/pnpm/bin/pnpm.cjs install --config.manage-package-manager-versions=false --frozen-lockfile --store-dir=/tmp/pnpm-store
`
	changes, processes, connections, err := sandbox.Run(cfg, "sh", "-ec", install)
	if err != nil {
		return err
	}
	findings := analyzer.AnalyzeNetworkConnectionsWithAllowed(connections, hosts)
	for _, f := range analyzer.AnalyzeFileChanges(changes) {
		findings = append(findings, risk.Finding{Name: f.Path, Description: f.Description, Severity: risk.Level(f.Severity)})
	}
	for _, f := range processes {
		findings = append(findings, risk.Finding{Name: f.Command, Description: f.Reason, Severity: risk.Level(f.Severity)})
	}
	result := risk.Analyze(findings)
	decision, reason, err := policy.Evaluate(result)
	if err != nil {
		return err
	}
	if err := json.NewEncoder(output).Encode(report.NewSARIFReport(version.Version, "pnpm-lock.yaml", result)); err != nil {
		return err
	}
	if decision != policy.Allow {
		return fmt.Errorf("%w: %s", ErrPolicyBlocked, reason)
	}
	return nil
}
