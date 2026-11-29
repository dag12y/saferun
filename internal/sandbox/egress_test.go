package sandbox

import (
	"bytes"
	"os"
	"os/exec"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/dag12y/saferun/internal/analyzer"
)

func TestAllowedEgressHosts(t *testing.T) {
	hosts, err := allowedEgressHosts([]string{" CDN.Example.COM ", "*.assets.example.org", "registry.npmjs.org"})
	want := []string{"registry.npmjs.org", "cdn.example.com", "*.assets.example.org"}
	if err != nil || !reflect.DeepEqual(hosts, want) {
		t.Fatalf("allowedEgressHosts = %v, %v; want %v", hosts, err, want)
	}
	for _, host := range []string{"*", "*.com", "localhost", "127.0.0.1", "https://example.org", "example.org:80", "files.example.local"} {
		if _, err := allowedEgressHosts([]string{host}); err == nil {
			t.Errorf("accepted invalid host %q", host)
		}
	}
}

func TestRunRejectsUnrestrictedNetwork(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Network = "bridge"
	if _, _, _, err := Run(cfg, "npm", "ci"); err == nil || !strings.Contains(err.Error(), "unsupported sandbox network mode") {
		t.Fatalf("expected unrestricted network to be rejected, got %v", err)
	}
}

func TestRunFilteredEgress(t *testing.T) {
	for _, args := range [][]string{{"info"}, {"image", "inspect", DefaultImage}} {
		if out, err := exec.Command("docker", args...).CombinedOutput(); err != nil {
			if os.Getenv("SAFERUN_REQUIRE_DOCKER") == "1" {
				t.Fatalf("docker %v: %v: %s", args, err, out)
			}
			t.Skipf("docker %v: %v", args, err)
		}
	}

	cfg := DefaultConfig()
	cfg.Workspace = t.TempDir()
	var output bytes.Buffer
	cfg.Output = &output
	containersBefore := safeRunContainers(t)
	const checkEgress = `
const assert = require('node:assert/strict');
const net = require('node:net');
const os = require('node:os');
assert.deepEqual(Object.keys(os.networkInterfaces()), ['lo']);
const direct = net.connect(443, '203.0.113.1');
direct.setTimeout(3000, () => direct.destroy(new Error('direct connection timed out')));
direct.on('connect', () => assert.fail('direct network connection succeeded'));
direct.on('error', error => assert.equal(error.code, 'ENETUNREACH'));

const proxy = new URL(process.env.HTTPS_PROXY);
const socket = net.connect(Number(proxy.port), proxy.hostname);
socket.setTimeout(4000, () => socket.destroy(new Error('proxy timed out')));
socket.on('connect', () => socket.write('CONNECT example.org:443 HTTP/1.1\r\nHost: example.org:443\r\n\r\n'));
let response = '';
socket.on('data', data => response += data);
socket.on('end', () => assert.match(response, /^HTTP\/1\.1 403 /));
const http = require('node:http');
const tls = require('node:tls');
const { once } = require('node:events');
const registry = 'registry.npmjs.org';

async function handshake(servername) {
    const req = http.request(proxy, { method: 'CONNECT', path: registry + ':443' });
    const connected = once(req, 'connect');
    req.end();
    const [response, tunnel] = await connected;
    try {
        assert.equal(response.statusCode, 200);
        const client = tls.connect({ socket: tunnel, servername });
        await once(client, 'secureConnect');
        assert.equal(client.authorized, true);
    } finally {
        tunnel.destroy();
    }
}

async function checkRegistry() {
    const timer = setTimeout(() => { throw new Error('registry handshake timed out'); }, 30000);
    try {
        await handshake(registry);
        await assert.rejects(handshake('example.org'), { code: 'ECONNRESET' });
    } finally {
        clearTimeout(timer);
    }
}
checkRegistry().catch(error => { console.error(error); process.exitCode = 1; });
`
	_, _, connections, err := Run(cfg, "node", "-e", checkEgress)
	if err != nil {
		t.Fatalf("%v\n%s", err, &output)
	}
	want := []analyzer.NetworkConnection{
		{Process: analyzer.EgressBrokerProcess, Destination: "example.org", Port: 443, Denied: true},
		{Process: analyzer.EgressBrokerProcess, Destination: "registry.npmjs.org", Port: 443},
		{Process: analyzer.EgressBrokerProcess, Destination: "registry.npmjs.org", Port: 443, Denied: true},
	}
	if len(connections) != len(want) {
		t.Fatalf("unexpected broker decisions: %+v", connections)
	}
	for _, decision := range want {
		if !slices.Contains(connections, decision) {
			t.Errorf("missing broker decision %+v in %+v", decision, connections)
		}
	}
	findings := analyzer.AnalyzeNetworkConnectionsWithAllowed(connections, []string{"example.org"})
	if len(findings) != 2 {
		t.Fatalf("expected two denied egress findings, got %+v", findings)
	}
	for _, finding := range findings {
		if !strings.Contains(finding.Description, "denied") {
			t.Errorf("unexpected finding: %+v", finding)
		}
	}
	assertNoNewSafeRunContainers(t, containersBefore)
}
