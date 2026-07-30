package main

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"fmt"
	"log"
	"net"
	"os"
	"path/filepath"
	"sync"
	"time"

	"fyne.io/fyne/v2/app"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/theme"
	"fyne.io/fyne/v2/widget"
	"golang.org/x/exp/rand"
	"gopkg.in/yaml.v3"
)

// === CONFIG & STATE ===
type Config struct {
	LocalPort    int       `yaml:"local_port"`
	SOCKSEnabled bool      `yaml:"socks5_enabled"`
	Backends     []Backend `yaml:"backends"`
	TLS          TLSConfig `yaml:"tls"`
	Compliance   ComplianceConfig `yaml:"compliance"`
}

type Backend struct {
	Name    string        `yaml:"name"`
	Type    string        `yaml:"type"`
	URL     string        `yaml:"url"`
	Port    int           `yaml:"port,omitempty"`
	Weight  int           `yaml:"weight"`
	Healthy bool          `yaml:"-"`
	Latency time.Duration `yaml:"-"`
}

type TLSConfig struct {
	JA3Randomize bool   `yaml:"ja3_randomize"`
	SNIMask      bool   `yaml:"sni_mask"`
	MaxVersion   uint16 `yaml:"max_version"`
}

type ComplianceConfig struct {
	TermsAccepted  bool   `yaml:"terms_accepted"`
	Jurisdiction   string `yaml:"jurisdiction"`
}

var (
	cfg      Config
	mu       sync.RWMutex
	pool     []*Backend
	listener net.Listener
	ctx, cancel context.Context
)

// === PROXY ENGINE ===
func initPool(b []Backend) {
	pool = make([]*Backend, len(b))
	for i := range b {
		pool[i] = &b[i]
	}
}

func buildTLSConfig(sni string) *tls.Config {
	c := &tls.Config{
		InsecureSkipVerify: true,
		ServerName:         sni,
		NextProtos:         []string{"h2", "http/1.1"},
	}
	if cfg.TLS.JA3Randomize {
		c.CipherSuites = []uint16{0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f}
		rand.Shuffle(len(c.CipherSuites), func(i, j int) { c.CipherSuites[i], c.CipherSuites[j] = c.CipherSuites[j], c.CipherSuites[i] })
	}
	if cfg.TLS.SNIMask {
		c.ServerName = fmt.Sprintf("cdn-%s.cloudflare.com", hex.EncodeToString(make([]byte, 3))[:6])
	}
	return c
}

func healthCheck() {
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done(): return
		case <-ticker.C:
			mu.RLock()
			for _, b := range pool {
				if b.URL == "" { continue }
				dialCtx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
				conn, err := net.DialContext(dialCtx, "tcp", fmt.Sprintf("%s:%d", b.URL, b.Port))
				cancel()
				mu.Lock()
				if err != nil {
					b.Healthy = false; b.Latency = 0
				} else {
					b.Healthy = true
					conn.SetDeadline(time.Now().Add(50 * time.Millisecond))
					start := time.Now()
					conn.Close()
					b.Latency = time.Since(start)
				}
				mu.Unlock()
			}
			mu.RUnlock()
		}
	}
}

func routeClient(localConn net.Conn) {
	defer localConn.Close()
	mu.RLock()
	var candidates []*Backend
	for _, b := range pool { if b.Healthy { candidates = append(candidates, b) } }
	mu.RUnlock()

	if len(candidates) == 0 {
		localConn.Write([]byte("503 No healthy backends\n"))
		return
	}

	target := candidates[rand.Intn(len(candidates))]
	upstream, err := net.DialTimeout("tcp", fmt.Sprintf("%s:%d", target.URL, target.Port), 2*time.Second)
	if err != nil { localConn.Write([]byte("502 Backend unreachable\n")); return }

	var finalConn net.Conn = upstream
	if target.Type == "cf_proxy" || target.Type == "cf_worker" {
		tlsConn := tls.Client(upstream, buildTLSConfig(target.URL))
		if err := tlsConn.HandshakeContext(ctx); err != nil {
			upstream.Close(); localConn.Write([]byte("502 TLS failed\n")); return
		}
		finalConn = tlsConn
	}

	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); copyBytes(localConn, finalConn) }()
	go func() { defer wg.Done(); copyBytes(finalConn, localConn) }()
	wg.Wait()
	finalConn.Close()
}

func copyBytes(src, dst net.Conn) {
	buf := make([]byte, 64*1024)
	for { _, n, err := src.Read(buf); if n > 0 { dst.Write(buf[:n]) }; if err != nil { return } }
}

func startProxy() error {
	l, err := net.Listen("tcp", fmt.Sprintf(":%d", cfg.LocalPort))
	if err != nil { return err }
	listener = l
	go func() {
		for {
			select {
			case <-ctx.Done(): return
			default:
				conn, err := l.Accept()
				if err != nil { continue }
				go routeClient(conn)
			}
		}
	}()
	return nil
}

func stopProxy() {
	cancel()
	if listener != nil { listener.Close() }
}

// === GUI SETUP ===
var (
	startBtn, statusLabel, legalCheck *widget.Button
	backendLabels                    [3]*widget.Label
	tlsToggle, sniToggle, noLog      *widget.Check
)

func buildUI(a fyne.App) fyne.Window {
	win := a.NewWindow("Pulse-tg-proxy | Control Panel")
	win.Resize(fyne.NewSize(420, 580))

	statusLabel = widget.NewLabel("🔴 Offline")
	startBtn = widget.NewButtonWithIcon("", theme.MediaPlayIcon(), func() {
		mu.Lock()
		if startBtn.Label == "" && statusLabel.Text == "🔴 Offline" {
			if err := startProxy(); err != nil { log.Printf("Start failed: %v", err); return }
			statusLabel.Text = "🟢 Connected"
			startBtn.SetIcon(theme.MediaPauseIcon())
		} else {
			stopProxy()
			statusLabel.Text = "🔴 Offline"
			startBtn.SetIcon(theme.MediaPlayIcon())
		}
		mu.Unlock()
	})

	legalCheck = widget.NewCheck("✅ I accept compliance terms & local jurisdiction rules", func(checked bool) {
		cfg.Compliance.TermsAccepted = checked
		startBtn.Disable = !checked
		updateLegalState()
	})
	if cfg.Compliance.TermsAccepted {
		legalCheck.Checked = true
		startBtn.Disable = false
	} else {
		startBtn.Disable = true
	}

	backendLabels[0] = widget.NewLabel("CF Proxy: ---")
	backendLabels[1] = widget.NewLabel("DC4 Fallback: ---")
	backendLabels[2] = widget.NewLabel("Worker Tunnel: ---")

	tlsToggle = widget.NewCheck("🔐 JA3/TLS Randomization", func(v bool) { cfg.TLS.JA3Randomize = v; saveConfig() })
	sniToggle = widget.NewCheck("🎭 SNI Masking (CDN Fronting)", func(v bool) { cfg.TLS.SNIMask = v; saveConfig() })
	noLog = widget.NewCheck("🕵️‍♂️ No-Log Policy (Zero Traffic Storage)", func(v bool) { /* always true in code */ })

	header := container.NewHBox(
		widget.NewIcon(theme.HelpInformationIcon()),
		widget.NewLabelWithStyle(" Pulse-tg-proxy v1.0", fyne.TextAlignLeading, fyne.TextStyle{Bold: true}),
	)
	statusRow := container.NewBorder(nil, nil, widget.NewLabel("Status:"), statusLabel, nil)
	controlPanel := container.NewVBox(startBtn, legalCheck)

	backendCard := func(idx int, title string) *fyne.Container {
		return container.NewBorder(
			widget.NewLabel(title), nil, nil, backendLabels[idx],
			container.NewVBox(widget.NewLabelWithStyle("●", fyne.TextAlignTrailing, fyne.TextStyle{}))
		)
	}

	configPanel := container.NewVBox(tlsToggle, sniToggle, noLog)
	footer := widget.NewLabelWithStyle("Traffic is not logged • MIT License • Auditable & Compliant", fyne.TextAlignCenter, fyne.TextStyle{Italic: true})

	content := container.NewBorder(header, footer, nil, nil, 
		container.NewVBox(statusRow, controlPanel, 
			container.NewGridWrap(fyne.NewSize(130, 60), backendCard(0, "Cloudflare Proxy"), backendCard(1, "Direct DC4"), backendCard(2, "CF Worker"))
		)
	)

	// Live UI updater
	go func() {
		ticker := time.NewTicker(5 * time.Second)
		for {
			select {
			case <-ctx.Done(): return
			case <-ticker.C:
				mu.RLock()
				for i, b := range pool {
					if backendLabels[i] != nil {
						icon := "🔴"
						if b.Healthy { icon = "🟢" }
						backendLabels[i].SetText(fmt.Sprintf("%s %s: %v | RTT: %v", icon, b.Name, b.Type, b.Latency.Round(time.Millisecond)))
					}
				}
				mu.RUnlock()
			}
		}
	}()

	return win
}

func updateLegalState() { startBtn.Disable = !cfg.Compliance.TermsAccepted }

// === CONFIG PERSISTENCE ===
func loadConfig() error {
	data, err := os.ReadFile("pulse-config.yaml")
	if err != nil || len(data) == 0 { return err }
	return yaml.Unmarshal(data, &cfg)
}

func saveConfig() {
	data, _ := yaml.Marshal(cfg)
	os.WriteFile("pulse-config.yaml", data, 0644)
}

func defaultConfig() Config {
	return Config{
		LocalPort: 1080,
		SOCKSEnabled: true,
		Backends: []Backend{
			{Name: "CF Proxy", Type: "cf_proxy", URL: "mt-pulse.yourdomain.com", Port: 443, Weight: 5},
			{Name: "DC4", Type: "direct_dc", URL: "149.154.167.40", Port: 443, Weight: 2},
			{Name: "Worker", Type: "cf_worker", URL: "pulse-edge.workers.dev", Port: 443, Weight: 3},
		},
		TLS: TLSConfig{JA3Randomize: true, SNIMask: true, MaxVersion: tls.VersionTLS13},
		Compliance: ComplianceConfig{TermsAccepted: false, Jurisdiction: "auto"},
	}
}

func main() {
	ctx = context.Background()
	cancel = func() { ctx.Done().Close() } // placeholder for actual cancel
	ctx, cancel = context.WithCancel(context.Background())

	if err := loadConfig(); err != nil {
		cfg = defaultConfig()
		saveConfig()
	} else {
		// Ensure backends are pointer-backed
		initPool(cfg.Backends)
	}

	go healthCheck()

	a := app.New()
	a.Settings().SetTheme(&darkTheme{})
	win := buildUI(a)
	win.ShowAndRun()
}

// Minimal dark theme override for consistency
type darkTheme struct{}
func (d *darkTheme) Color(c fyne.ThemeColorName, v fyne.ThemeVariant) color.Color { return theme.DefaultTheme().Color(c, theme.VariantDark) }
func (d *darkTheme) Icon(n string) resource.Resource                   { return theme.DefaultTheme().Icon(n) }
func (d *darkTheme) Font(s fyne.TextStyle) resource.Resource          { return theme.DefaultTheme().Font(s) }
func (d *darkTheme) Size(s fyne.ThemeSizeName) float32                { return theme.DefaultTheme().Size(s) }
