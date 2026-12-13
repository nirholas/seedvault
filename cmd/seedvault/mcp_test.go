package main

import (
	"bufio"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// buildSeedvault compiles this command once per test binary run.
func buildSeedvault(t *testing.T) string {
	t.Helper()
	bin := filepath.Join(t.TempDir(), "seedvault")
	cmd := exec.Command("go", "build", "-o", bin, ".")
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("go build: %v\n%s", err, out)
	}
	return bin
}

type mcpClient struct {
	t   *testing.T
	in  io.WriteCloser
	out *bufio.Scanner
	cmd *exec.Cmd
}

func startMCP(t *testing.T, bin string) *mcpClient {
	t.Helper()
	cmd := exec.Command(bin, "mcp")
	cmd.Env = append(os.Environ(), "HOME="+t.TempDir(), "SEEDVAULT_API=http://127.0.0.1:1")
	in, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	sc := bufio.NewScanner(stdout)
	sc.Buffer(make([]byte, 64*1024), 16<<20)
	c := &mcpClient{t: t, in: in, out: sc, cmd: cmd}
	t.Cleanup(func() {
		_ = in.Close()
		done := make(chan struct{})
		go func() { _ = cmd.Wait(); close(done) }()
		select {
		case <-done:
		case <-time.After(10 * time.Second):
			_ = cmd.Process.Kill()
			t.Error("mcp server did not exit after stdin closed")
		}
	})
	return c
}

func (c *mcpClient) call(id int, method string, params any) map[string]any {
	c.t.Helper()
	msg := map[string]any{"jsonrpc": "2.0", "id": id, "method": method}
	if params != nil {
		msg["params"] = params
	}
	b, _ := json.Marshal(msg)
	if _, err := c.in.Write(append(b, '\n')); err != nil {
		c.t.Fatal(err)
	}
	if !c.out.Scan() {
		c.t.Fatalf("no reply to %s: %v", method, c.out.Err())
	}
	var reply map[string]any
	if err := json.Unmarshal(c.out.Bytes(), &reply); err != nil {
		c.t.Fatalf("bad reply %q: %v", c.out.Text(), err)
	}
	if reply["id"] != float64(id) {
		c.t.Fatalf("reply id = %v, want %d", reply["id"], id)
	}
	return reply
}

func resultText(t *testing.T, reply map[string]any) (string, bool) {
	t.Helper()
	res, ok := reply["result"].(map[string]any)
	if !ok {
		t.Fatalf("no result: %v", reply)
	}
	content := res["content"].([]any)
	text := content[0].(map[string]any)["text"].(string)
	isErr, _ := res["isError"].(bool)
	return text, isErr
}

func TestMCPStdioEndToEnd(t *testing.T) {
	if testing.Short() {
		t.Skip("builds the binary")
	}
	bin := buildSeedvault(t)
	c := startMCP(t, bin)

	init := c.call(1, "initialize", map[string]any{"protocolVersion": "2025-06-18", "capabilities": map[string]any{}, "clientInfo": map[string]any{"name": "test", "version": "0"}})
	res := init["result"].(map[string]any)
	if res["protocolVersion"] != "2025-06-18" {
		t.Fatalf("negotiated %v", res["protocolVersion"])
	}
	if res["serverInfo"].(map[string]any)["name"] != "seedvault" {
		t.Fatalf("serverInfo %v", res["serverInfo"])
	}
	// The initialized notification gets no reply; the next reply must be for id 2.
	if _, err := c.in.Write([]byte(`{"jsonrpc":"2.0","method":"notifications/initialized"}` + "\n")); err != nil {
		t.Fatal(err)
	}

	list := c.call(2, "tools/list", nil)
	tools := list["result"].(map[string]any)["tools"].([]any)
	names := map[string]bool{}
	for _, raw := range tools {
		tool := raw.(map[string]any)
		names[tool["name"].(string)] = true
		if tool["inputSchema"].(map[string]any)["type"] != "object" {
			t.Errorf("%s: inputSchema type", tool["name"])
		}
	}
	for _, want := range []string{"seedvault_search", "seedvault_resolve", "seedvault_find", "seedvault_verify", "seedvault_pack", "seedvault_seed_status", "seedvault_version"} {
		if !names[want] {
			t.Errorf("missing tool %s", want)
		}
	}

	text, isErr := resultText(t, c.call(3, "tools/call", map[string]any{"name": "seedvault_version", "arguments": map[string]any{}}))
	if isErr || !strings.Contains(text, "seedvault "+version) {
		t.Fatalf("version: %q err=%v", text, isErr)
	}

	// Pack a tiny directory, then verify the produced torrent + manifest + files.
	data := t.TempDir()
	if err := os.WriteFile(filepath.Join(data, "config.json"), []byte(`{"model_type":"test"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(data, "weights.bin"), []byte(strings.Repeat("seedvault", 4096)), 0o644); err != nil {
		t.Fatal(err)
	}
	out := t.TempDir()
	text, isErr = resultText(t, c.call(4, "tools/call", map[string]any{"name": "seedvault_pack", "arguments": map[string]any{
		"dir": data, "repo": "test-org/tiny-model", "rev": "abc123", "license": "Apache-2.0", "out": out,
	}}))
	if isErr || !strings.Contains(text, "infohash_v2") || !strings.Contains(text, "magnet") {
		t.Fatalf("pack: %q err=%v", text, isErr)
	}
	torrents, _ := filepath.Glob(filepath.Join(out, "*.torrent"))
	manifests, _ := filepath.Glob(filepath.Join(out, "*.json"))
	if len(torrents) != 1 || len(manifests) != 1 {
		t.Fatalf("pack output: torrents=%v manifests=%v", torrents, manifests)
	}
	text, isErr = resultText(t, c.call(5, "tools/call", map[string]any{"name": "seedvault_verify", "arguments": map[string]any{
		"torrent": torrents[0], "manifest": manifests[0], "dir": data, "allow_unverified": true,
	}}))
	if isErr || !strings.Contains(text, "[OK] torrent parsed") || !strings.Contains(text, "SHA-256 checksums for all 2 files") {
		t.Fatalf("verify: %q err=%v", text, isErr)
	}

	// An unsigned manifest must fail closed without allow_unverified.
	if _, isErr = resultText(t, c.call(6, "tools/call", map[string]any{"name": "seedvault_verify", "arguments": map[string]any{
		"torrent": torrents[0], "manifest": manifests[0],
	}})); !isErr {
		t.Fatal("verify of an unsigned manifest should fail without allow_unverified")
	}

	// Argument validation: unknown args, flag injection, bad enums.
	for i, args := range []map[string]any{
		{"name": "seedvault_resolve", "arguments": map[string]any{"repo": "a/b", "bogus": 1}},
		{"name": "seedvault_resolve", "arguments": map[string]any{"repo": "--api=http://evil"}},
		{"name": "seedvault_resolve", "arguments": map[string]any{"repo": "a/b", "type": "space"}},
		{"name": "seedvault_search", "arguments": map[string]any{"limit": 0}},
	} {
		text, isErr := resultText(t, c.call(10+i, "tools/call", args))
		if !isErr || !strings.HasPrefix(text, "Invalid arguments") {
			t.Errorf("case %d: want invalid arguments, got %q err=%v", i, text, isErr)
		}
	}

	// A catalog call against an unreachable API is a tool error, not a crash.
	if _, isErr := resultText(t, c.call(20, "tools/call", map[string]any{"name": "seedvault_search", "arguments": map[string]any{"query": "qwen"}})); !isErr {
		t.Error("search against an unreachable API should report an error")
	}

	if r := c.call(21, "nope/method", nil); r["error"].(map[string]any)["code"] != float64(-32601) {
		t.Errorf("unknown method: %v", r)
	}
	if r := c.call(22, "tools/call", map[string]any{"name": "nope"}); r["error"] == nil {
		t.Errorf("unknown tool: %v", r)
	}
	if r := c.call(23, "ping", nil); r["result"] == nil {
		t.Errorf("ping: %v", r)
	}
}
