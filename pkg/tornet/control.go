package tornet

import (
	"bufio"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

// ControlConn is a minimal client for tor's control protocol (control-spec.txt), covering
// what Seedvault needs: authentication, ADD_ONION/DEL_ONION, GETINFO and TAKEOWNERSHIP.
type ControlConn struct {
	conn net.Conn
	r    *bufio.Reader
	mu   sync.Mutex
}

// ControlReply is one complete control-port reply.
type ControlReply struct {
	Status int
	Lines  []string // reply text of every line, data blocks joined with "\n"
}

// ControlError is a non-2xx control-port reply.
type ControlError struct {
	Status int
	Text   string
}

func (e *ControlError) Error() string {
	return fmt.Sprintf("tornet: tor control error %d: %s", e.Status, e.Text)
}

const maxControlLine = 64 << 10

// DialControl connects to a tor control port. addr is "host:port" or "unix:/path/to/socket".
func DialControl(ctx context.Context, addr string) (*ControlConn, error) {
	network, address := "tcp", strings.TrimSpace(addr)
	if strings.HasPrefix(address, "unix:") {
		network, address = "unix", strings.TrimPrefix(address, "unix:")
	}
	d := net.Dialer{Timeout: 10 * time.Second}
	c, err := d.DialContext(ctx, network, address)
	if err != nil {
		return nil, fmt.Errorf("tornet: connect to tor control port %s: %w", addr, err)
	}
	return &ControlConn{conn: c, r: bufio.NewReaderSize(c, 4096)}, nil
}

// Close closes the control connection. Onion services added without the Detach flag are
// removed by tor when it closes.
func (c *ControlConn) Close() error { return c.conn.Close() }

// Command sends one command line and returns tor's reply. 2xx replies return nil error.
func (c *ControlConn) Command(ctx context.Context, line string) (*ControlReply, error) {
	if strings.ContainsAny(line, "\r\n") {
		return nil, errors.New("tornet: control command must be a single line")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	deadline, ok := ctx.Deadline()
	if !ok {
		deadline = time.Now().Add(60 * time.Second)
	}
	_ = c.conn.SetDeadline(deadline)
	defer func() { _ = c.conn.SetDeadline(time.Time{}) }()
	if _, err := c.conn.Write([]byte(line + "\r\n")); err != nil {
		return nil, err
	}
	return c.readReply()
}

func (c *ControlConn) readLine() (string, error) {
	var sb strings.Builder
	for {
		frag, isPrefix, err := c.r.ReadLine()
		if err != nil {
			return "", err
		}
		sb.Write(frag)
		if sb.Len() > maxControlLine {
			return "", errors.New("tornet: control reply line too long")
		}
		if !isPrefix {
			return sb.String(), nil
		}
	}
}

func (c *ControlConn) readReply() (*ControlReply, error) {
	reply := &ControlReply{}
	for {
		line, err := c.readLine()
		if err != nil {
			return nil, err
		}
		if len(line) < 4 {
			return nil, fmt.Errorf("tornet: malformed control reply %q", line)
		}
		status, err := strconv.Atoi(line[:3])
		if err != nil {
			return nil, fmt.Errorf("tornet: malformed control status in %q", line)
		}
		if status == 650 {
			continue // asynchronous event; Seedvault subscribes to none, so skip strays
		}
		sep, text := line[3], line[4:]
		reply.Status = status
		switch sep {
		case ' ':
			reply.Lines = append(reply.Lines, text)
			if status < 200 || status > 299 {
				return reply, &ControlError{Status: status, Text: strings.Join(reply.Lines, "; ")}
			}
			return reply, nil
		case '-':
			reply.Lines = append(reply.Lines, text)
		case '+':
			var data []string
			for {
				dl, err := c.readLine()
				if err != nil {
					return nil, err
				}
				if dl == "." {
					break
				}
				data = append(data, strings.TrimPrefix(dl, ".")) // dot-unstuffing
			}
			reply.Lines = append(reply.Lines, text+"\n"+strings.Join(data, "\n"))
		default:
			return nil, fmt.Errorf("tornet: malformed control reply separator in %q", line)
		}
	}
}

// ProtocolInfo is the parsed PROTOCOLINFO reply.
type ProtocolInfo struct {
	AuthMethods []string
	CookieFile  string
	TorVersion  string
}

// HasMethod reports whether tor offered the named auth method.
func (p ProtocolInfo) HasMethod(m string) bool {
	for _, x := range p.AuthMethods {
		if strings.EqualFold(x, m) {
			return true
		}
	}
	return false
}

// ProtocolInfo runs PROTOCOLINFO 1.
func (c *ControlConn) ProtocolInfo(ctx context.Context) (ProtocolInfo, error) {
	rep, err := c.Command(ctx, "PROTOCOLINFO 1")
	if err != nil {
		return ProtocolInfo{}, err
	}
	var pi ProtocolInfo
	for _, l := range rep.Lines {
		switch {
		case strings.HasPrefix(l, "AUTH "):
			kv := parseKeyValues(strings.TrimPrefix(l, "AUTH "))
			if m := kv["METHODS"]; m != "" {
				pi.AuthMethods = strings.Split(m, ",")
			}
			pi.CookieFile = kv["COOKIEFILE"]
		case strings.HasPrefix(l, "VERSION "):
			pi.TorVersion = parseKeyValues(strings.TrimPrefix(l, "VERSION "))["Tor"]
		}
	}
	return pi, nil
}

// Safe-cookie HMAC keys from control-spec section 3.24 (AUTHCHALLENGE).
const (
	safeCookieServerKey = "Tor safe cookie authentication server-to-controller hash"
	safeCookieClientKey = "Tor safe cookie authentication controller-to-server hash"
)

// Authenticate logs in with the strongest method tor offers: SAFECOOKIE (which also proves
// tor knows the cookie, so a fake control port can't harvest it), then COOKIE, then
// HASHEDPASSWORD using password, then NULL.
func (c *ControlConn) Authenticate(ctx context.Context, password string) error {
	pi, err := c.ProtocolInfo(ctx)
	if err != nil {
		return err
	}
	switch {
	case pi.HasMethod("SAFECOOKIE") && pi.CookieFile != "":
		return c.authSafeCookie(ctx, pi.CookieFile)
	case pi.HasMethod("COOKIE") && pi.CookieFile != "":
		cookie, err := readCookie(pi.CookieFile)
		if err != nil {
			return err
		}
		_, err = c.Command(ctx, "AUTHENTICATE "+hex.EncodeToString(cookie))
		return err
	case pi.HasMethod("HASHEDPASSWORD") && password != "":
		_, err := c.Command(ctx, "AUTHENTICATE "+quoteControlString(password))
		return err
	case pi.HasMethod("NULL"):
		_, err := c.Command(ctx, "AUTHENTICATE")
		return err
	case pi.HasMethod("HASHEDPASSWORD"):
		return errors.New("tornet: tor control port requires a password; set SEEDVAULT_TOR_CONTROL_PASSWORD")
	}
	return fmt.Errorf("tornet: no supported tor control auth method in %v", pi.AuthMethods)
}

func readCookie(path string) ([]byte, error) {
	cookie, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("tornet: read tor auth cookie (is this process allowed to read %s?): %w", path, err)
	}
	if len(cookie) != 32 {
		return nil, fmt.Errorf("tornet: tor auth cookie %s is %d bytes, expected 32", path, len(cookie))
	}
	return cookie, nil
}

func (c *ControlConn) authSafeCookie(ctx context.Context, cookieFile string) error {
	cookie, err := readCookie(cookieFile)
	if err != nil {
		return err
	}
	clientNonce := make([]byte, 32)
	if _, err := rand.Read(clientNonce); err != nil {
		return err
	}
	rep, err := c.Command(ctx, "AUTHCHALLENGE SAFECOOKIE "+hex.EncodeToString(clientNonce))
	if err != nil {
		return err
	}
	kv := parseKeyValues(strings.TrimPrefix(rep.Lines[len(rep.Lines)-1], "AUTHCHALLENGE "))
	serverHash, err1 := hex.DecodeString(kv["SERVERHASH"])
	serverNonce, err2 := hex.DecodeString(kv["SERVERNONCE"])
	if err1 != nil || err2 != nil || len(serverHash) != 32 || len(serverNonce) != 32 {
		return errors.New("tornet: malformed AUTHCHALLENGE reply")
	}
	msg := make([]byte, 0, 96)
	msg = append(msg, cookie...)
	msg = append(msg, clientNonce...)
	msg = append(msg, serverNonce...)
	if !hmac.Equal(serverHash, safeCookieHMAC(safeCookieServerKey, msg)) {
		return errors.New("tornet: tor control port failed SAFECOOKIE server proof (not the tor that owns this cookie)")
	}
	_, err = c.Command(ctx, "AUTHENTICATE "+hex.EncodeToString(safeCookieHMAC(safeCookieClientKey, msg)))
	return err
}

func safeCookieHMAC(key string, msg []byte) []byte {
	m := hmac.New(sha256.New, []byte(key))
	m.Write(msg)
	return m.Sum(nil)
}

// GetInfo runs GETINFO for one key and returns its value.
func (c *ControlConn) GetInfo(ctx context.Context, key string) (string, error) {
	rep, err := c.Command(ctx, "GETINFO "+key)
	if err != nil {
		return "", err
	}
	prefix := key + "="
	for _, l := range rep.Lines {
		if strings.HasPrefix(l, prefix) {
			return strings.TrimPrefix(strings.TrimPrefix(l, prefix), "\n"), nil
		}
	}
	return "", fmt.Errorf("tornet: GETINFO %s returned no value", key)
}

// AddOnion publishes an onion service for key, mapping each virtual port to a local
// target ("80" -> "127.0.0.1:8080"). The service lives as long as this connection.
func (c *ControlConn) AddOnion(ctx context.Context, keyBlob string, ports map[int]string) (string, error) {
	if len(ports) == 0 {
		return "", errors.New("tornet: ADD_ONION needs at least one port mapping")
	}
	var sb strings.Builder
	sb.WriteString("ADD_ONION ")
	sb.WriteString(keyBlob)
	for vport, target := range ports {
		if strings.ContainsAny(target, " \r\n") {
			return "", fmt.Errorf("tornet: invalid onion port target %q", target)
		}
		fmt.Fprintf(&sb, " Port=%d,%s", vport, target)
	}
	rep, err := c.Command(ctx, sb.String())
	if err != nil {
		return "", err
	}
	for _, l := range rep.Lines {
		if strings.HasPrefix(l, "ServiceID=") {
			return strings.TrimPrefix(l, "ServiceID="), nil
		}
	}
	return "", errors.New("tornet: ADD_ONION reply had no ServiceID")
}

// DelOnion removes an onion service by service ID.
func (c *ControlConn) DelOnion(ctx context.Context, serviceID string) error {
	_, err := c.Command(ctx, "DEL_ONION "+serviceID)
	return err
}

// BootstrapProgress returns tor's bootstrap percentage (100 = fully connected).
func (c *ControlConn) BootstrapProgress(ctx context.Context) (int, string, error) {
	v, err := c.GetInfo(ctx, "status/bootstrap-phase")
	if err != nil {
		return 0, "", err
	}
	kv := parseKeyValues(v)
	pct, _ := strconv.Atoi(kv["PROGRESS"])
	return pct, kv["SUMMARY"], nil
}

// parseKeyValues parses space-separated KEY=VALUE pairs where VALUE may be a quoted
// string with C-style escapes. Bare words without "=" are ignored.
func parseKeyValues(s string) map[string]string {
	out := map[string]string{}
	i := 0
	for i < len(s) {
		for i < len(s) && s[i] == ' ' {
			i++
		}
		start := i
		for i < len(s) && s[i] != '=' && s[i] != ' ' {
			i++
		}
		key := s[start:i]
		if i >= len(s) || s[i] != '=' {
			continue
		}
		i++ // '='
		var val strings.Builder
		if i < len(s) && s[i] == '"' {
			i++
			for i < len(s) && s[i] != '"' {
				if s[i] == '\\' && i+1 < len(s) {
					i++
					switch s[i] {
					case 'n':
						val.WriteByte('\n')
					case 't':
						val.WriteByte('\t')
					case 'r':
						val.WriteByte('\r')
					default:
						val.WriteByte(s[i])
					}
				} else {
					val.WriteByte(s[i])
				}
				i++
			}
			i++ // closing quote
		} else {
			for i < len(s) && s[i] != ' ' {
				val.WriteByte(s[i])
				i++
			}
		}
		if key != "" {
			out[key] = val.String()
		}
	}
	return out
}

func quoteControlString(s string) string {
	r := strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`, "\r", `\r`)
	return `"` + r.Replace(s) + `"`
}
