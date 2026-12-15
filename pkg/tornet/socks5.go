package tornet

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"time"
)

// SOCKS5 constants (RFC 1928, RFC 1929).
const (
	socksVersion     = 0x05
	socksCmdConnect  = 0x01
	socksAtypIPv4    = 0x01
	socksAtypDomain  = 0x03
	socksAtypIPv6    = 0x04
	socksAuthNone    = 0x00
	socksAuthUserPwd = 0x02
	socksAuthNoMatch = 0xff
)

// socksReplyText maps SOCKS5 reply codes, including Tor's extended onion-service codes
// (tor's doc/socks-extensions: 0xF0-0xF7), to human-readable explanations.
var socksReplyText = map[byte]string{
	0x01: "general SOCKS server failure",
	0x02: "connection not allowed by ruleset",
	0x03: "network unreachable",
	0x04: "host unreachable",
	0x05: "connection refused",
	0x06: "TTL expired (Tor could not build a circuit in time)",
	0x07: "command not supported",
	0x08: "address type not supported",
	0xF0: "onion service descriptor can not be found (the .onion is offline or mistyped)",
	0xF1: "onion service descriptor is invalid",
	0xF2: "onion service introduction failed",
	0xF3: "onion service rendezvous failed",
	0xF4: "onion service requires client authorization",
	0xF5: "onion service client authorization is wrong",
	0xF6: "invalid .onion address",
	0xF7: "onion service introduction timed out",
}

// SOCKSError is a non-success SOCKS5 CONNECT reply.
type SOCKSError struct {
	Code   byte
	Target string
}

func (e *SOCKSError) Error() string {
	msg, ok := socksReplyText[e.Code]
	if !ok {
		msg = "unknown SOCKS error"
	}
	return fmt.Sprintf("tornet: Tor could not connect to %s: %s (SOCKS reply 0x%02x)", e.Target, msg, e.Code)
}

// DialSOCKS5 opens a TCP connection to target ("host:port") through the SOCKS5 proxy pc.
// Host names are always sent unresolved (ATYP=DOMAINNAME) so Tor performs the lookup;
// the local resolver never sees them.
func DialSOCKS5(ctx context.Context, pc ProxyConfig, target string) (net.Conn, error) {
	host, portStr, err := net.SplitHostPort(target)
	if err != nil {
		return nil, fmt.Errorf("tornet: invalid target %q: %w", target, err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port <= 0 || port > 65535 {
		return nil, fmt.Errorf("tornet: invalid port in %q", target)
	}
	if len(host) == 0 || len(host) > 255 {
		return nil, fmt.Errorf("tornet: invalid host length in %q", target)
	}
	if len(pc.Username) > 255 || len(pc.Password) > 255 {
		return nil, errors.New("tornet: SOCKS username/password longer than 255 bytes")
	}

	d := net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}
	conn, err := d.DialContext(ctx, "tcp", pc.Addr)
	if err != nil {
		return nil, fmt.Errorf("%w at %s: %v", ErrNoTorProxy, pc.Addr, err)
	}

	// Bound the handshake by the context (building a circuit to an onion service can take
	// tens of seconds) and abort promptly on cancellation.
	deadline, hasDeadline := ctx.Deadline()
	if !hasDeadline {
		deadline = time.Now().Add(2 * time.Minute)
	}
	_ = conn.SetDeadline(deadline)
	stop := context.AfterFunc(ctx, func() { _ = conn.SetDeadline(time.Unix(1, 0)) })

	if err := socksHandshake(conn, pc, host, port); err != nil {
		stop()
		_ = conn.Close()
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, fmt.Errorf("tornet: dialing %s via Tor: %w", target, ctxErr)
		}
		var se *SOCKSError
		if errors.As(err, &se) {
			se.Target = target
			return nil, se
		}
		return nil, fmt.Errorf("tornet: SOCKS5 handshake with %s for %s failed: %w", pc.Addr, target, err)
	}
	if !stop() {
		// The context fired during the handshake; the deadline has already been poisoned.
		_ = conn.Close()
		return nil, fmt.Errorf("tornet: dialing %s via Tor: %w", target, ctx.Err())
	}
	_ = conn.SetDeadline(time.Time{})
	return conn, nil
}

func socksHandshake(conn net.Conn, pc ProxyConfig, host string, port int) error {
	useAuth := pc.Username != "" || pc.Password != ""
	greeting := []byte{socksVersion, 1, socksAuthNone}
	if useAuth {
		greeting = []byte{socksVersion, 2, socksAuthNone, socksAuthUserPwd}
	}
	if _, err := conn.Write(greeting); err != nil {
		return err
	}
	var sel [2]byte
	if _, err := io.ReadFull(conn, sel[:]); err != nil {
		return err
	}
	if sel[0] != socksVersion {
		return fmt.Errorf("proxy is not a SOCKS5 server (version byte 0x%02x)", sel[0])
	}
	switch sel[1] {
	case socksAuthNone:
	case socksAuthUserPwd:
		if !useAuth {
			return errors.New("proxy demands username/password authentication")
		}
		req := make([]byte, 0, 3+len(pc.Username)+len(pc.Password))
		req = append(req, 0x01, byte(len(pc.Username)))
		req = append(req, pc.Username...)
		req = append(req, byte(len(pc.Password)))
		req = append(req, pc.Password...)
		if _, err := conn.Write(req); err != nil {
			return err
		}
		var st [2]byte
		if _, err := io.ReadFull(conn, st[:]); err != nil {
			return err
		}
		if st[1] != 0x00 {
			return errors.New("proxy rejected username/password")
		}
	case socksAuthNoMatch:
		return errors.New("proxy accepted none of the offered authentication methods")
	default:
		return fmt.Errorf("proxy selected unsupported auth method 0x%02x", sel[1])
	}

	req := make([]byte, 0, 7+len(host))
	req = append(req, socksVersion, socksCmdConnect, 0x00, socksAtypDomain, byte(len(host)))
	req = append(req, host...)
	req = binary.BigEndian.AppendUint16(req, uint16(port))
	if _, err := conn.Write(req); err != nil {
		return err
	}

	var hdr [4]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		return err
	}
	if hdr[0] != socksVersion {
		return fmt.Errorf("bad SOCKS5 reply version 0x%02x", hdr[0])
	}
	if hdr[1] != 0x00 {
		return &SOCKSError{Code: hdr[1]}
	}
	// Drain the bound address so the stream starts at application data.
	var skip int
	switch hdr[3] {
	case socksAtypIPv4:
		skip = 4
	case socksAtypIPv6:
		skip = 16
	case socksAtypDomain:
		var l [1]byte
		if _, err := io.ReadFull(conn, l[:]); err != nil {
			return err
		}
		skip = int(l[0])
	default:
		return fmt.Errorf("bad SOCKS5 bound address type 0x%02x", hdr[3])
	}
	if _, err := io.CopyN(io.Discard, conn, int64(skip+2)); err != nil {
		return err
	}
	return nil
}
