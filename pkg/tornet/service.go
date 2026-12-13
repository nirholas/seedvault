package tornet

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

// superviseInterval is how often the control connection is health-checked.
var superviseInterval = 20 * time.Second

// DefaultControlAddr is tor's conventional control port.
const DefaultControlAddr = "127.0.0.1:9051"

// HiddenServiceConfig configures an onion service that forwards to a local listener.
type HiddenServiceConfig struct {
	// StateDir holds the persistent onion key and, when tor is launched by Seedvault,
	// tor's own data directory. Typically <data-dir>/tor.
	StateDir string
	// ControlAddr is the control port of an already-running tor ("host:port" or
	// "unix:/path"). Empty means SEEDVAULT_TOR_CONTROL, then DefaultControlAddr.
	ControlAddr string
	// ControlPassword is used when tor requires HASHEDPASSWORD authentication.
	ControlPassword string
	// Launch allows starting a private tor process when no control port is reachable.
	Launch bool
	// TorBinary is the tor executable for Launch (default "tor" on PATH).
	TorBinary string
	// VirtualPort is the port clients use on the .onion address (default 80).
	VirtualPort int
	// Target is where tor forwards onion connections, e.g. "127.0.0.1:8091".
	Target string
	// Logf receives progress messages (default log.Printf).
	Logf func(format string, args ...any)
}

// HiddenService is a running onion service supervised by Seedvault.
type HiddenService struct {
	cfg HiddenServiceConfig
	id  *OnionIdentity

	mu        sync.Mutex
	conn      *ControlConn
	proc      *torProcess
	socksAddr string
	lastErr   error
	published bool

	cancel    context.CancelFunc
	done      chan struct{}
	closeOnce sync.Once
}

// StartHiddenService loads (or creates) the onion identity, connects to tor (launching
// it if permitted), publishes the service, and keeps it published until Close or ctx ends.
// It returns once the first publication succeeds.
func StartHiddenService(ctx context.Context, cfg HiddenServiceConfig) (*HiddenService, error) {
	if strings.TrimSpace(cfg.StateDir) == "" {
		return nil, errors.New("tornet: hidden service needs a state directory")
	}
	if strings.TrimSpace(cfg.Target) == "" {
		return nil, errors.New("tornet: hidden service needs a target address")
	}
	if cfg.VirtualPort <= 0 {
		cfg.VirtualPort = 80
	}
	if cfg.TorBinary == "" {
		cfg.TorBinary = "tor"
	}
	if cfg.Logf == nil {
		cfg.Logf = log.Printf
	}
	if cfg.ControlAddr == "" {
		cfg.ControlAddr = strings.TrimSpace(os.Getenv("SEEDVAULT_TOR_CONTROL"))
	}
	explicitControl := cfg.ControlAddr != ""
	if !explicitControl {
		cfg.ControlAddr = DefaultControlAddr
	}

	id, created, err := LoadOrCreateOnionIdentity(cfg.StateDir)
	if err != nil {
		return nil, err
	}
	if created {
		cfg.Logf("[tornet] generated new onion identity %s (key: %s)", id.Hostname(), filepath.Join(cfg.StateDir, onionSeedFileName))
	}

	runCtx, cancel := context.WithCancel(context.Background())
	hs := &HiddenService{cfg: cfg, id: id, cancel: cancel, done: make(chan struct{})}
	if err := hs.connectAndPublish(ctx, explicitControl); err != nil {
		cancel()
		hs.shutdownTor()
		return nil, err
	}
	go hs.supervise(runCtx, explicitControl)
	go func() {
		select {
		case <-ctx.Done():
			_ = hs.Close()
		case <-hs.done:
		}
	}()
	return hs, nil
}

// Hostname returns "<id>.onion".
func (h *HiddenService) Hostname() string { return h.id.Hostname() }

// URL returns the service's base URL, e.g. "http://<id>.onion".
func (h *HiddenService) URL() string {
	if h.cfg.VirtualPort == 80 {
		return "http://" + h.id.Hostname()
	}
	return fmt.Sprintf("http://%s:%d", h.id.Hostname(), h.cfg.VirtualPort)
}

// SOCKSAddr returns the SOCKS listener of a tor process Seedvault launched itself, or "".
func (h *HiddenService) SOCKSAddr() string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.socksAddr
}

// Status reports whether the service is currently published, with the last error if not.
func (h *HiddenService) Status() (published bool, lastErr error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.published, h.lastErr
}

// Close withdraws the onion service and stops any tor process Seedvault launched.
func (h *HiddenService) Close() error {
	h.closeOnce.Do(h.close)
	return nil
}

func (h *HiddenService) close() {
	h.cancel()
	close(h.done)
	h.mu.Lock()
	conn := h.conn
	h.conn = nil
	h.published = false
	h.mu.Unlock()
	if conn != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		_ = conn.DelOnion(ctx, h.id.ServiceID())
		cancel()
		_ = conn.Close()
	}
	h.shutdownTor()
}

func (h *HiddenService) shutdownTor() {
	h.mu.Lock()
	p := h.proc
	h.proc = nil
	h.mu.Unlock()
	if p != nil {
		p.stop()
	}
}

func (h *HiddenService) setErr(err error) {
	h.mu.Lock()
	h.lastErr = err
	if err != nil {
		h.published = false
	}
	h.mu.Unlock()
}

// connectAndPublish establishes an authenticated control connection (launching tor when
// allowed and needed) and publishes the onion service on it.
func (h *HiddenService) connectAndPublish(ctx context.Context, explicitControl bool) error {
	conn, err := h.dialAndAuth(ctx, h.cfg.ControlAddr)
	if err != nil {
		if explicitControl || !h.cfg.Launch {
			h.setErr(err)
			if !h.cfg.Launch && !explicitControl {
				return fmt.Errorf("%w (tor auto-launch disabled; set SEEDVAULT_TOR_LAUNCH=true or point SEEDVAULT_TOR_CONTROL at a running tor)", err)
			}
			return err
		}
		conn, err = h.launchAndConnect(ctx, err)
		if err != nil {
			h.setErr(err)
			return err
		}
	}
	serviceID, err := conn.AddOnion(ctx, h.id.ControlPortKeyBlob(), map[int]string{h.cfg.VirtualPort: h.cfg.Target})
	if err != nil {
		_ = conn.Close()
		h.setErr(err)
		return fmt.Errorf("tornet: publish onion service: %w", err)
	}
	if serviceID != h.id.ServiceID() {
		_ = conn.Close()
		err := fmt.Errorf("tornet: tor reported service %s.onion but the local key derives %s", serviceID, h.id.Hostname())
		h.setErr(err)
		return err
	}
	h.mu.Lock()
	old := h.conn
	h.conn = conn
	h.published = true
	h.lastErr = nil
	h.mu.Unlock()
	if old != nil {
		_ = old.Close()
	}
	h.cfg.Logf("[tornet] onion service published: %s -> %s", h.URL(), h.cfg.Target)
	go h.logBootstrap(conn)
	return nil
}

func (h *HiddenService) dialAndAuth(ctx context.Context, addr string) (*ControlConn, error) {
	conn, err := DialControl(ctx, addr)
	if err != nil {
		return nil, err
	}
	if err := conn.Authenticate(ctx, h.cfg.ControlPassword); err != nil {
		_ = conn.Close()
		return nil, err
	}
	return conn, nil
}

func (h *HiddenService) launchAndConnect(ctx context.Context, dialErr error) (*ControlConn, error) {
	bin, err := exec.LookPath(h.cfg.TorBinary)
	if err != nil {
		return nil, fmt.Errorf("tornet: no tor control port at %s (%v) and no %q binary on PATH to launch; install tor or set SEEDVAULT_TOR_CONTROL",
			h.cfg.ControlAddr, dialErr, h.cfg.TorBinary)
	}
	h.cfg.Logf("[tornet] no tor control port at %s; launching %s", h.cfg.ControlAddr, bin)
	proc, err := launchTor(ctx, bin, filepath.Join(h.cfg.StateDir, "tor-process"), h.cfg.Logf)
	if err != nil {
		return nil, err
	}
	conn, err := h.dialAndAuth(ctx, proc.controlAddr)
	if err != nil {
		proc.stop()
		return nil, err
	}
	socks, serr := conn.GetInfo(ctx, "net/listeners/socks")
	h.mu.Lock()
	h.proc = proc
	if serr == nil {
		h.socksAddr = firstListener(socks)
	}
	h.mu.Unlock()
	return conn, nil
}

func (h *HiddenService) logBootstrap(conn *ControlConn) {
	last := -1
	for i := 0; i < 180; i++ {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		pct, summary, err := conn.BootstrapProgress(ctx)
		cancel()
		if err != nil {
			return
		}
		if pct != last && (pct == 100 || pct-last >= 25 || last < 0) {
			h.cfg.Logf("[tornet] tor bootstrap %d%%: %s", pct, summary)
			last = pct
		}
		if pct >= 100 {
			h.cfg.Logf("[tornet] tor is connected; %s is reachable once its descriptor propagates (usually under a minute)", h.URL())
			return
		}
		select {
		case <-h.done:
			return
		case <-time.After(2 * time.Second):
		}
	}
}

// supervise checks the control connection periodically and republishes the service
// after a control-port drop or a tor restart, backing off between attempts.
func (h *HiddenService) supervise(ctx context.Context, explicitControl bool) {
	backoff := time.Second
	ticker := time.NewTicker(superviseInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		case <-h.procExited():
		}
		h.mu.Lock()
		conn := h.conn
		proc := h.proc
		h.mu.Unlock()
		healthy := conn != nil && (proc == nil || !proc.exited())
		if healthy {
			pctx, cancel := context.WithTimeout(ctx, 10*time.Second)
			_, err := conn.GetInfo(pctx, "version")
			cancel()
			if err == nil {
				backoff = time.Second
				continue
			}
			h.cfg.Logf("[tornet] lost tor control connection: %v", err)
		}
		if ctx.Err() != nil {
			return
		}
		h.setErr(errors.New("tornet: onion service not published; reconnecting to tor"))
		if proc != nil && proc.exited() {
			h.cfg.Logf("[tornet] launched tor process exited; restarting it")
			h.shutdownTor()
		}
		for ctx.Err() == nil {
			actx, cancel := context.WithTimeout(ctx, 2*time.Minute)
			err := h.connectAndPublish(actx, explicitControl)
			cancel()
			if err == nil {
				backoff = time.Second
				break
			}
			h.cfg.Logf("[tornet] republish failed (retrying in %s): %v", backoff, err)
			select {
			case <-ctx.Done():
				return
			case <-time.After(backoff):
			}
			if backoff < time.Minute {
				backoff *= 2
			}
		}
	}
}

func (h *HiddenService) procExited() <-chan struct{} {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.proc == nil {
		return nil
	}
	return h.proc.exitCh
}

// torProcess is a tor child process owned by Seedvault.
type torProcess struct {
	cmd         *exec.Cmd
	controlAddr string
	exitCh      chan struct{}
	stopOnce    sync.Once
}

func (p *torProcess) exited() bool {
	select {
	case <-p.exitCh:
		return true
	default:
		return false
	}
}

func (p *torProcess) stop() {
	p.stopOnce.Do(func() {
		if p.exited() {
			return
		}
		_ = p.cmd.Process.Signal(os.Interrupt)
		select {
		case <-p.exitCh:
		case <-time.After(10 * time.Second):
			_ = p.cmd.Process.Kill()
			<-p.exitCh
		}
	})
}

// launchTor starts tor with a private data directory, an automatically chosen control
// port (written to a file tor creates), cookie authentication and an automatic SOCKS
// port. __OwningControllerProcess makes tor exit if this process dies unexpectedly.
func launchTor(ctx context.Context, bin, dir string, logf func(string, ...any)) (*torProcess, error) {
	dataDir := filepath.Join(dir, "data")
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return nil, fmt.Errorf("tornet: create tor data dir: %w", err)
	}
	_ = os.Chmod(dir, 0o700)
	_ = os.Chmod(dataDir, 0o700) // tor refuses group/world-accessible data directories
	portFile := filepath.Join(dir, "control-port")
	_ = os.Remove(portFile)
	torrc := strings.Join([]string{
		"# Generated by seedvault; rewritten on every start.",
		"DataDirectory " + dataDir,
		"ControlPort auto",
		"ControlPortWriteToFile " + portFile,
		"CookieAuthentication 1",
		"CookieAuthFile " + filepath.Join(dir, "control_auth_cookie"),
		"SocksPort auto",
		"AvoidDiskWrites 1",
		"Log notice stdout",
		"__OwningControllerProcess " + strconv.Itoa(os.Getpid()),
		"",
	}, "\n")
	torrcPath := filepath.Join(dir, "torrc")
	if err := os.WriteFile(torrcPath, []byte(torrc), 0o600); err != nil {
		return nil, fmt.Errorf("tornet: write torrc: %w", err)
	}

	cmd := exec.Command(bin, "-f", torrcPath, "--ignore-missing-torrc")
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	cmd.Stderr = cmd.Stdout
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("tornet: start tor: %w", err)
	}
	p := &torProcess{cmd: cmd, exitCh: make(chan struct{})}
	go relayTorLog(stdout, logf)
	go func() {
		_ = cmd.Wait()
		close(p.exitCh)
	}()

	deadline := time.Now().Add(90 * time.Second)
	for {
		if raw, err := os.ReadFile(portFile); err == nil {
			if addr := parseControlPortFile(string(raw)); addr != "" {
				p.controlAddr = addr
				return p, nil
			}
		}
		if p.exited() {
			return nil, fmt.Errorf("tornet: tor exited during startup (exit status %v); see [tor] log lines above", cmd.ProcessState)
		}
		if time.Now().After(deadline) {
			p.stop()
			return nil, errors.New("tornet: timed out waiting for tor to open its control port")
		}
		select {
		case <-ctx.Done():
			p.stop()
			return nil, ctx.Err()
		case <-time.After(200 * time.Millisecond):
		}
	}
}

// parseControlPortFile reads tor's ControlPortWriteToFile output ("PORT=127.0.0.1:9151").
func parseControlPortFile(s string) string {
	for _, line := range strings.Split(s, "\n") {
		line = strings.TrimSpace(line)
		if v, ok := strings.CutPrefix(line, "PORT="); ok && v != "" {
			return v
		}
		if v, ok := strings.CutPrefix(line, "UNIX_PORT="); ok && v != "" {
			return "unix:" + v
		}
	}
	return ""
}

func relayTorLog(r io.Reader, logf func(string, ...any)) {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 4096), 64<<10)
	for sc.Scan() {
		line := sc.Text()
		// Drop the timestamp tor prefixes; the Go logger adds its own.
		if i := strings.Index(line, "["); i > 0 && i < 40 {
			line = line[i:]
		}
		logf("[tor] %s", line)
	}
}

// firstListener extracts the first address from a GETINFO net/listeners/* value, which
// is a space-separated list of quoted "host:port" strings.
func firstListener(v string) string {
	for _, f := range strings.Fields(v) {
		if addr := strings.Trim(f, `"`); addr != "" {
			return addr
		}
	}
	return ""
}
