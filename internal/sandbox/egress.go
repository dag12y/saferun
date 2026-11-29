package sandbox

import (
	"bufio"
	"context"
	_ "embed"
	"encoding/json"
	"fmt"
	"net"
	"os/exec"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/dag12y/saferun/internal/analyzer"
)

const (
	networkFiltered = "filtered"
	networkNone     = "none"
	proxyAddress    = "http://127.0.0.1:13793"
	egressMount     = "/saferun-egress"
)

//go:embed egress.js
var egressProgram string

// The workload listens only on loopback. Its adapter cannot make external connections.
const egressAdapter = `
const net = require('node:net');
net.createServer(client => {
	const gateway = net.connect('/saferun-egress/proxy.sock');
	client.on('error', () => gateway.destroy());
	gateway.on('error', () => client.destroy());
	client.on('close', () => gateway.destroy());
	gateway.on('close', () => client.destroy());
	client.pipe(gateway).pipe(client);
}).listen(13793, '127.0.0.1');
`

var dnsName = regexp.MustCompile(`^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?$`)

func allowedEgressHosts(extra []string) ([]string, error) {
	hosts := []string{"registry.npmjs.org"}
	for _, entry := range extra {
		pattern := strings.ToLower(strings.TrimSpace(entry))
		host := strings.TrimPrefix(pattern, "*.")
		if len(host) > 253 || !dnsName.MatchString(host) || net.ParseIP(host) != nil ||
			strings.HasSuffix(host, ".localhost") || strings.HasSuffix(host, ".local") {
			return nil, fmt.Errorf("invalid sandbox egress host %q: use a public DNS name or *.subdomain pattern", entry)
		}
		if !slices.Contains(hosts, pattern) {
			hosts = append(hosts, pattern)
		}
	}
	return hosts, nil
}

type egressBroker struct {
	name   string
	volume string
}

func startEgressBroker(ctx context.Context, container string, hosts []string) (*egressBroker, error) {
	broker := &egressBroker{name: container + "-egress", volume: container + "-egress"}
	if out, err := exec.CommandContext(ctx, "docker", "volume", "create", broker.volume).CombinedOutput(); err != nil {
		broker.close()
		return nil, fmt.Errorf("create sandbox egress volume: %w: %s", err, out)
	}
	encoded, err := json.Marshal(hosts)
	if err != nil {
		broker.close()
		return nil, err
	}
	args := []string{
		"run", "-d", "--pull=never", "--name", broker.name,
		"--network=bridge", "--cap-drop=ALL", "--security-opt=no-new-privileges",
		"--read-only", "--memory=128m", "--pids-limit=32",
		"--log-driver=local", "--log-opt=max-size=256k", "--log-opt=max-file=1", "--log-opt=compress=false",
		"--volume=" + broker.volume + ":" + egressMount,
		"--entrypoint=node", DefaultImage, "-e", egressProgram, string(encoded),
	}
	if out, err := exec.CommandContext(ctx, "docker", args...).CombinedOutput(); err != nil {
		broker.close()
		return nil, fmt.Errorf("start sandbox egress broker: %w: %s", err, out)
	}
	if err := waitEgress(ctx, func(probeCtx context.Context) bool {
		out, err := exec.CommandContext(probeCtx, "docker", "logs", broker.name).Output()
		return err == nil && strings.Contains(string(out), "ready\n")
	}); err != nil {
		broker.close()
		return nil, fmt.Errorf("sandbox egress broker did not become ready: %w", err)
	}
	return broker, nil
}

func (b *egressBroker) close() {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_ = exec.CommandContext(ctx, "docker", "rm", "-f", b.name).Run()
	_ = exec.CommandContext(ctx, "docker", "volume", "rm", b.volume).Run()
}

func (b *egressBroker) connections(ctx context.Context) ([]analyzer.NetworkConnection, error) {
	status, err := exec.CommandContext(ctx, "docker", "inspect", "--format={{.State.Running}}", b.name).Output()
	if err != nil {
		return nil, fmt.Errorf("check sandbox egress broker: %w", err)
	}
	if strings.TrimSpace(string(status)) != "true" {
		return nil, fmt.Errorf("sandbox egress broker exited during analysis")
	}

	out, err := exec.CommandContext(ctx, "docker", "logs", b.name).Output()
	if err != nil {
		return nil, fmt.Errorf("read sandbox egress decisions: %w", err)
	}
	var connections []analyzer.NetworkConnection
	scanner := bufio.NewScanner(strings.NewReader(string(out)))
	for scanner.Scan() {
		line := scanner.Text()
		if line == "ready" {
			continue
		}
		var event struct {
			Host   string `json:"host"`
			Denied bool   `json:"denied"`
		}
		if err := json.Unmarshal([]byte(line), &event); err != nil {
			return nil, fmt.Errorf("parse sandbox egress decision: %w", err)
		}
		connections = append(connections, analyzer.NetworkConnection{
			Process: analyzer.EgressBrokerProcess, Destination: event.Host, Port: 443, Denied: event.Denied,
		})
	}
	return connections, scanner.Err()
}

func startEgressAdapter(ctx context.Context, container string) error {
	if out, err := exec.CommandContext(ctx, "docker", "exec", "-d", container, "node", "-e", egressAdapter).CombinedOutput(); err != nil {
		return fmt.Errorf("start sandbox egress adapter: %w: %s", err, out)
	}
	const probe = `const s = require('node:net').connect(13793, '127.0.0.1', () => s.end()); s.on('error', () => process.exit(1));`
	return waitEgress(ctx, func(probeCtx context.Context) bool {
		return exec.CommandContext(probeCtx, "docker", "exec", container, "node", "-e", probe).Run() == nil
	})
}

func waitEgress(ctx context.Context, ready func(context.Context) bool) error {
	startup, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	for {
		if startup.Err() != nil {
			return startup.Err()
		}
		if ready(startup) {
			return nil
		}
		select {
		case <-startup.Done():
			return startup.Err()
		case <-ticker.C:
		}
	}
}
