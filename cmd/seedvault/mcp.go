package main

// seedvault mcp: a Model Context Protocol server over stdio (JSON-RPC 2.0,
// newline-delimited). Each tool runs this same binary as a subprocess, so the
// MCP surface always matches the CLI exactly and a failing command can never
// take the server down (the CLI's flag sets exit the process on bad input).

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"time"
)

var mcpSupportedVersions = []string{"2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"}

const mcpInstructions = `Seedvault is a permanent, censorship-resistant archive for open-weight AI models and datasets (BitTorrent v2 swarms, HTTP WebSeeds, Tor mirrors, Ed25519-signed BEP-44 DHT pointers).

Use seedvault_search to find archived repos, seedvault_resolve to get the verified infohash, magnet and manifest pointer for one repo (dht=true works with no servers at all), seedvault_find to identify a local weight file or SHA-256, seedvault_verify to check a .torrent / manifest / local directory, and seedvault_pack to derive the canonical torrent for a local directory.

Catalog tools (search, find, resolve without dht) need a reachable Seedvault catalog API. Set SEEDVAULT_API to point at one. Downloads (seedvault pull) are not exposed as a tool because they can be hundreds of gigabytes: give the user the pull command instead.`

type mcpTool struct {
	Name        string         `json:"name"`
	Title       string         `json:"title,omitempty"`
	Description string         `json:"description"`
	InputSchema map[string]any `json:"inputSchema"`
	Annotations map[string]any `json:"annotations,omitempty"`
	build       func(args map[string]any) ([]string, time.Duration, error)
}

func obj(props map[string]any, required ...string) map[string]any {
	s := map[string]any{"type": "object", "properties": props, "additionalProperties": false}
	if len(required) > 0 {
		s["required"] = required
	}
	return s
}

func str(desc string) map[string]any { return map[string]any{"type": "string", "description": desc} }
func boolean(desc string) map[string]any {
	return map[string]any{"type": "boolean", "description": desc, "default": false}
}
func repoTypeSchema() map[string]any {
	return map[string]any{"type": "string", "enum": []string{"model", "dataset"}, "default": "model", "description": "Repository type"}
}

func argString(args map[string]any, key string) string {
	v, _ := args[key].(string)
	return strings.TrimSpace(v)
}

func argBool(args map[string]any, key string) bool {
	v, _ := args[key].(bool)
	return v
}

func argInt(args map[string]any, key string, def, min, max int) (int, error) {
	raw, ok := args[key]
	if !ok || raw == nil {
		return def, nil
	}
	f, ok := raw.(float64)
	if !ok || f != float64(int(f)) {
		return 0, fmt.Errorf("%s must be an integer", key)
	}
	n := int(f)
	if n < min || n > max {
		return 0, fmt.Errorf("%s must be between %d and %d", key, min, max)
	}
	return n, nil
}

func argRepoType(args map[string]any) (string, error) {
	t := argString(args, "type")
	if t == "" {
		return "model", nil
	}
	if t != "model" && t != "dataset" {
		return "", errors.New("type must be model or dataset")
	}
	return t, nil
}

// noFlag rejects values that the CLI would parse as a flag.
func noFlag(key, v string) error {
	if strings.HasPrefix(v, "-") {
		return fmt.Errorf("%s must not start with '-'", key)
	}
	return nil
}

func required(args map[string]any, key string) (string, error) {
	v := argString(args, key)
	if v == "" {
		return "", fmt.Errorf("%s is required", key)
	}
	return v, noFlag(key, v)
}

var readOnly = map[string]any{"readOnlyHint": true, "destructiveHint": false, "idempotentHint": true, "openWorldHint": true}

func mcpTools() []mcpTool {
	return []mcpTool{
		{
			Name:        "seedvault_search",
			Title:       "Search the Seedvault archive",
			Description: "Search verified, archived open-weight models and datasets in the Seedvault catalog. Every result is checked against the pinned Ed25519 witness key. Returns JSON matches with repo id, revision, infohash, size and security status.",
			InputSchema: obj(map[string]any{
				"query":    str("Free-text query matched against repo id, org, license and tags. Empty lists everything."),
				"type":     map[string]any{"type": "string", "enum": []string{"model", "dataset"}, "description": "Only models or only datasets"},
				"official": boolean("Only official allowlisted organizations"),
				"tier":     map[string]any{"type": "integer", "minimum": -1, "maximum": 2, "default": -1, "description": "Archival tier 0, 1 or 2 (-1 = all)"},
				"limit":    map[string]any{"type": "integer", "minimum": 1, "maximum": 500, "default": 25, "description": "Maximum results"},
				"offline":  boolean("Search only the locally cached, verified catalog snapshot (no network)"),
				"refresh":  boolean("Force a refresh of the local snapshot cache first"),
			}),
			Annotations: readOnly,
			build: func(a map[string]any) ([]string, time.Duration, error) {
				tier, err := argInt(a, "tier", -1, -1, 2)
				if err != nil {
					return nil, 0, err
				}
				limit, err := argInt(a, "limit", 25, 1, 500)
				if err != nil {
					return nil, 0, err
				}
				cmd := []string{"search", "--json", "--tier", strconv.Itoa(tier), "--limit", strconv.Itoa(limit)}
				if t := argString(a, "type"); t != "" {
					if t != "model" && t != "dataset" {
						return nil, 0, errors.New("type must be model or dataset")
					}
					cmd = append(cmd, "--type", t)
				}
				for _, f := range []string{"official", "offline", "refresh"} {
					if argBool(a, f) {
						cmd = append(cmd, "--"+f)
					}
				}
				if q := argString(a, "query"); q != "" {
					cmd = append(cmd, "--", q)
				}
				return cmd, 2 * time.Minute, nil
			},
		},
		{
			Name:        "seedvault_resolve",
			Title:       "Resolve a repo to its verified archive",
			Description: "Resolve an archived repo (for example Qwen/Qwen3-0.6B-FP8) to its witness-verified infohash, magnet link and manifest pointer. With dht=true it resolves through the Mainline BitTorrent DHT (BEP-44 signed items) with no HTTP or DNS, so it works even if every Seedvault server is offline.",
			InputSchema: obj(map[string]any{
				"repo":            str("Repository id, org/name"),
				"type":            repoTypeSchema(),
				"subset":          str("Optional archive subset label for partitioned datasets (e.g. eng_Latn)"),
				"dht":             boolean("Resolve only via the serverless Mainline DHT"),
				"timeout_seconds": map[string]any{"type": "integer", "minimum": 1, "maximum": 300, "default": 20, "description": "Resolution timeout"},
			}, "repo"),
			Annotations: readOnly,
			build: func(a map[string]any) ([]string, time.Duration, error) {
				repo, err := required(a, "repo")
				if err != nil {
					return nil, 0, err
				}
				rt, err := argRepoType(a)
				if err != nil {
					return nil, 0, err
				}
				secs, err := argInt(a, "timeout_seconds", 20, 1, 300)
				if err != nil {
					return nil, 0, err
				}
				cmd := []string{"resolve", "--json", "--type", rt, "--timeout", fmt.Sprintf("%ds", secs)}
				if s := argString(a, "subset"); s != "" {
					cmd = append(cmd, "--subset", s)
				}
				if argBool(a, "dht") {
					cmd = append(cmd, "--dht")
				}
				return append(cmd, repo), time.Duration(secs+15) * time.Second, nil
			},
		},
		{
			Name:        "seedvault_find",
			Title:       "Identify a weight file or SHA-256",
			Description: "Reverse-identify a local weight file (.safetensors, .gguf, ...) or a 64-character SHA-256 against the verified catalog: which repos and revisions contain exactly this file.",
			InputSchema: obj(map[string]any{
				"target":  str("Absolute path to a local file, or a SHA-256 hex digest"),
				"offline": boolean("Use only the locally cached catalog snapshot"),
				"refresh": boolean("Force a refresh of the local snapshot cache first"),
			}, "target"),
			Annotations: readOnly,
			build: func(a map[string]any) ([]string, time.Duration, error) {
				target, err := required(a, "target")
				if err != nil {
					return nil, 0, err
				}
				cmd := []string{"find", "--json"}
				for _, f := range []string{"offline", "refresh"} {
					if argBool(a, f) {
						cmd = append(cmd, "--"+f)
					}
				}
				return append(cmd, target), 30 * time.Minute, nil
			},
		},
		{
			Name:        "seedvault_verify",
			Title:       "Verify a torrent, manifest and files",
			Description: "Verify a .torrent's v1/v2 infohashes, the manifest's Ed25519 witness signatures (fail-closed against the pinned key) and, if dir is given, every file's SHA-256 against the manifest.",
			InputSchema: obj(map[string]any{
				"torrent":          str("Path to the .torrent file"),
				"manifest":         str("Optional path to the Seedvault manifest JSON"),
				"dir":              str("Optional local directory whose files are hashed against the manifest"),
				"allow_unverified": boolean("Accept an unsigned or untrusted manifest (unsafe; reported in the output)"),
			}, "torrent"),
			Annotations: map[string]any{"readOnlyHint": true, "destructiveHint": false, "idempotentHint": true, "openWorldHint": false},
			build: func(a map[string]any) ([]string, time.Duration, error) {
				t, err := required(a, "torrent")
				if err != nil {
					return nil, 0, err
				}
				cmd := []string{"verify", "--torrent", t}
				for _, k := range []string{"manifest", "dir"} {
					if v := argString(a, k); v != "" {
						if err := noFlag(k, v); err != nil {
							return nil, 0, err
						}
						cmd = append(cmd, "--"+k, v)
					}
				}
				if argBool(a, "allow_unverified") {
					cmd = append(cmd, "--allow-unverified")
				}
				return cmd, 60 * time.Minute, nil
			},
		},
		{
			Name:        "seedvault_pack",
			Title:       "Pack a directory into a canonical torrent",
			Description: "Deterministically pack a local model or dataset directory into the canonical hybrid BitTorrent v1+v2 .torrent and Seedvault manifest. Anyone packing the same repo@revision gets the same infohash. Writes the .torrent and manifest JSON into out (a new temporary directory if omitted) and never publishes anything.",
			InputSchema: obj(map[string]any{
				"dir":     str("Directory to pack"),
				"repo":    str("Repository id, org/name"),
				"type":    repoTypeSchema(),
				"rev":     map[string]any{"type": "string", "default": "local", "description": "Git commit revision of the upstream repo"},
				"license": map[string]any{"type": "string", "default": "unknown", "description": "SPDX license id of the model or dataset"},
				"tier":    map[string]any{"type": "integer", "minimum": 0, "maximum": 2, "default": 1, "description": "Archival tier"},
				"webseed": str("Optional BEP-19 HTTP WebSeed base URL"),
				"out":     str("Output directory (default: a new temporary directory)"),
			}, "dir", "repo"),
			Annotations: map[string]any{"readOnlyHint": false, "destructiveHint": false, "idempotentHint": true, "openWorldHint": false},
			build: func(a map[string]any) ([]string, time.Duration, error) {
				dir, err := required(a, "dir")
				if err != nil {
					return nil, 0, err
				}
				repo, err := required(a, "repo")
				if err != nil {
					return nil, 0, err
				}
				rt, err := argRepoType(a)
				if err != nil {
					return nil, 0, err
				}
				tier, err := argInt(a, "tier", 1, 0, 2)
				if err != nil {
					return nil, 0, err
				}
				out := argString(a, "out")
				if out == "" {
					if out, err = os.MkdirTemp("", "seedvault-pack-"); err != nil {
						return nil, 0, err
					}
				}
				cmd := []string{"pack", "--dir", dir, "--repo", repo, "--type", rt, "--tier", strconv.Itoa(tier), "--out", out}
				for _, k := range []string{"rev", "license", "webseed"} {
					if v := argString(a, k); v != "" {
						if err := noFlag(k, v); err != nil {
							return nil, 0, err
						}
						cmd = append(cmd, "--"+k, v)
					}
				}
				if err := noFlag("out", out); err != nil {
					return nil, 0, err
				}
				return cmd, 6 * time.Hour, nil
			},
		},
		{
			Name:        "seedvault_seed_status",
			Title:       "Background seeder status",
			Description: "Show whether the local zero-copy background seeder is running, its upload cap, and which repos it is seeding.",
			InputSchema: obj(map[string]any{}),
			Annotations: map[string]any{"readOnlyHint": true, "destructiveHint": false, "idempotentHint": true, "openWorldHint": false},
			build: func(map[string]any) ([]string, time.Duration, error) {
				return []string{"seed", "status"}, 30 * time.Second, nil
			},
		},
		{
			Name:        "seedvault_version",
			Title:       "Seedvault version",
			Description: "Print the installed seedvault CLI version and protocol.",
			InputSchema: obj(map[string]any{}),
			Annotations: map[string]any{"readOnlyHint": true, "destructiveHint": false, "idempotentHint": true, "openWorldHint": false},
			build: func(map[string]any) ([]string, time.Duration, error) {
				return []string{"version"}, 10 * time.Second, nil
			},
		},
	}
}

type rpcMsg struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method,omitempty"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type mcpServer struct {
	tools    []mcpTool
	byName   map[string]*mcpTool
	exe      string
	mu       sync.Mutex
	protocol string
}

func newMCPServer(exe string) *mcpServer {
	s := &mcpServer{tools: mcpTools(), byName: map[string]*mcpTool{}, exe: exe, protocol: mcpSupportedVersions[0]}
	for i := range s.tools {
		s.byName[s.tools[i].Name] = &s.tools[i]
	}
	return s
}

func cmdMCP(args []string) error {
	if len(args) > 0 && (args[0] == "-h" || args[0] == "--help" || args[0] == "help") {
		fmt.Print(`seedvault mcp — Model Context Protocol server over stdio

Usage:
  seedvault mcp

Add it to an MCP client, for example:
  claude mcp add seedvault -- seedvault mcp

Tools: seedvault_search, seedvault_resolve, seedvault_find, seedvault_verify,
       seedvault_pack, seedvault_seed_status, seedvault_version
Environment: SEEDVAULT_API (catalog API), SEEDVAULT_TRUSTED_WITNESSES
`)
		return nil
	}
	exe, err := os.Executable()
	if err != nil {
		return fmt.Errorf("locate seedvault binary: %w", err)
	}
	return newMCPServer(exe).serve(context.Background(), os.Stdin, os.Stdout)
}

func (s *mcpServer) serve(ctx context.Context, in io.Reader, out io.Writer) error {
	var writeMu sync.Mutex
	enc := json.NewEncoder(out)
	write := func(v any) {
		writeMu.Lock()
		defer writeMu.Unlock()
		_ = enc.Encode(v)
	}
	var wg sync.WaitGroup
	sc := bufio.NewScanner(in)
	sc.Buffer(make([]byte, 64*1024), 16<<20)
	for sc.Scan() {
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 {
			continue
		}
		raw := append([]byte(nil), line...)
		wg.Add(1)
		go func() {
			defer wg.Done()
			if reply := s.handleLine(ctx, raw); reply != nil {
				write(reply)
			}
		}()
	}
	wg.Wait()
	return sc.Err()
}

func (s *mcpServer) handleLine(ctx context.Context, line []byte) any {
	if line[0] == '[' {
		var batch []json.RawMessage
		if err := json.Unmarshal(line, &batch); err != nil {
			return errReply(nil, -32700, "Parse error")
		}
		var replies []any
		for _, m := range batch {
			if r := s.handle(ctx, m); r != nil {
				replies = append(replies, r)
			}
		}
		if len(replies) == 0 {
			return nil
		}
		return replies
	}
	return s.handle(ctx, line)
}

func errReply(id json.RawMessage, code int, msg string) map[string]any {
	var rid any = nil
	if len(id) > 0 {
		rid = id
	}
	return map[string]any{"jsonrpc": "2.0", "id": rid, "error": rpcError{Code: code, Message: msg}}
}

func (s *mcpServer) handle(ctx context.Context, raw json.RawMessage) any {
	var m rpcMsg
	if err := json.Unmarshal(raw, &m); err != nil {
		return errReply(nil, -32700, "Parse error")
	}
	if m.JSONRPC != "2.0" {
		return errReply(m.ID, -32600, "Invalid Request")
	}
	if len(m.ID) == 0 || string(m.ID) == "null" || m.Method == "" {
		return nil // notification or stray response
	}
	result, rerr := s.dispatch(ctx, m.Method, m.Params)
	if rerr != nil {
		return errReply(m.ID, rerr.Code, rerr.Message)
	}
	return map[string]any{"jsonrpc": "2.0", "id": m.ID, "result": result}
}

func (s *mcpServer) dispatch(ctx context.Context, method string, params json.RawMessage) (any, *rpcError) {
	switch method {
	case "initialize":
		var p struct {
			ProtocolVersion string `json:"protocolVersion"`
		}
		_ = json.Unmarshal(params, &p)
		v := mcpSupportedVersions[0]
		for _, sv := range mcpSupportedVersions {
			if sv == p.ProtocolVersion {
				v = sv
			}
		}
		s.mu.Lock()
		s.protocol = v
		s.mu.Unlock()
		return map[string]any{
			"protocolVersion": v,
			"capabilities":    map[string]any{"tools": map[string]any{"listChanged": false}},
			"serverInfo":      map[string]any{"name": "seedvault", "title": "Seedvault", "version": version},
			"instructions":    mcpInstructions,
		}, nil
	case "ping":
		return map[string]any{}, nil
	case "tools/list":
		return map[string]any{"tools": s.tools}, nil
	case "tools/call":
		var p struct {
			Name      string         `json:"name"`
			Arguments map[string]any `json:"arguments"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, &rpcError{-32602, "Invalid params"}
		}
		t, ok := s.byName[p.Name]
		if !ok {
			return nil, &rpcError{-32602, "Unknown tool: " + p.Name}
		}
		if p.Arguments == nil {
			p.Arguments = map[string]any{}
		}
		if err := checkKnownArgs(t.InputSchema, p.Arguments); err != nil {
			return toolResult("Invalid arguments: "+err.Error(), true), nil
		}
		argv, timeout, err := t.build(p.Arguments)
		if err != nil {
			return toolResult("Invalid arguments: "+err.Error(), true), nil
		}
		text, failed := s.run(ctx, argv, timeout)
		return toolResult(text, failed), nil
	case "resources/list":
		return map[string]any{"resources": []any{}}, nil
	case "prompts/list":
		return map[string]any{"prompts": []any{}}, nil
	}
	return nil, &rpcError{-32601, "Method not found: " + method}
}

func checkKnownArgs(schema map[string]any, args map[string]any) error {
	props, _ := schema["properties"].(map[string]any)
	for k := range args {
		if _, ok := props[k]; !ok {
			return fmt.Errorf("unknown argument %q", k)
		}
	}
	return nil
}

func toolResult(text string, isError bool) map[string]any {
	r := map[string]any{"content": []map[string]any{{"type": "text", "text": text}}}
	if isError {
		r["isError"] = true
	}
	return r
}

const maxToolOutput = 1 << 20

func (s *mcpServer) run(ctx context.Context, argv []string, timeout time.Duration) (string, bool) {
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cmd := exec.CommandContext(cctx, s.exe, argv...)
	cmd.Stdin = nil
	cmd.Env = append(os.Environ(), "SEEDVAULT_NO_UPDATE_CHECK=1")
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &limitedBuffer{buf: &stdout, max: maxToolOutput}
	cmd.Stderr = &limitedBuffer{buf: &stderr, max: 64 << 10}
	err := cmd.Run()
	out := strings.TrimSpace(stdout.String())
	errText := strings.TrimSpace(stderr.String())
	if cctx.Err() == context.DeadlineExceeded {
		return fmt.Sprintf("seedvault %s timed out after %s\n%s\n%s", argv[0], timeout, out, errText), true
	}
	if err != nil {
		msg := strings.TrimSpace(out + "\n" + errText)
		if msg == "" {
			msg = err.Error()
		}
		return msg, true
	}
	if out == "" {
		out = errText
	}
	if out == "" {
		out = "(no output)"
	}
	return out, false
}

type limitedBuffer struct {
	buf       *bytes.Buffer
	max       int
	truncated bool
}

func (l *limitedBuffer) Write(p []byte) (int, error) {
	if room := l.max - l.buf.Len(); room > 0 {
		if len(p) > room {
			l.buf.Write(p[:room])
			if !l.truncated {
				l.buf.WriteString("\n[output truncated]")
				l.truncated = true
			}
		} else {
			l.buf.Write(p)
		}
	}
	return len(p), nil
}
