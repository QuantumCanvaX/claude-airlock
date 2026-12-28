package main

import (
	"bufio"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/QuantumCanvaX/claude-airlock/windows/internal/config"
	rt "github.com/QuantumCanvaX/claude-airlock/windows/internal/runtime"
	"github.com/QuantumCanvaX/claude-airlock/windows/internal/ui"
)

type cliMode int

const (
	modeGUI cliMode = iota
	modeUIPreview
	modeSelfTest
	modeTestFastWatchdog
	modeTestGateCutoff
	modeTestLifecycle
	modeLiveCheck
	modeInternalSandboxClient
)

type parsedCLI struct {
	mode        cliMode
	sandboxHost string
	sandboxPort int
	sandboxMode string
}

func parseCLIArgs(args []string) (parsedCLI, error) {
	if len(args) == 0 {
		return parsedCLI{mode: modeGUI}, nil
	}
	if args[0] == "--internal-sandbox-client" {
		if len(args) < 3 {
			return parsedCLI{}, fmt.Errorf("--internal-sandbox-client requires <host> <port> [--mode <hold|exit-immediate|sleep-only>]")
		}
		host := args[1]
		port, err := strconv.Atoi(args[2])
		if err != nil || host != "127.0.0.1" || port < 1024 || port > 65535 || port == int(rt.DefaultGatePort) {
			return parsedCLI{}, fmt.Errorf("--internal-sandbox-client forbids non-loopback host or port 17897")
		}
		submode := "hold"
		for i := 3; i < len(args); {
			if args[i] == "--mode" && i+1 < len(args) {
				submode = args[i+1]
				if submode != "hold" && submode != "exit-immediate" && submode != "sleep-only" {
					return parsedCLI{}, fmt.Errorf("invalid --mode value: %s", submode)
				}
				i += 2
			} else {
				return parsedCLI{}, fmt.Errorf("unknown argument: %s", args[i])
			}
		}
		return parsedCLI{mode: modeInternalSandboxClient, sandboxHost: host, sandboxPort: port, sandboxMode: submode}, nil
	}

	if len(args) != 1 {
		return parsedCLI{}, fmt.Errorf("unexpected or conflicting arguments: %s", strings.Join(args, " "))
	}

	switch args[0] {
	case "--self-test":
		return parsedCLI{mode: modeSelfTest}, nil
	case "--test-fast-watchdog":
		return parsedCLI{mode: modeTestFastWatchdog}, nil
	case "--test-gate-cutoff":
		return parsedCLI{mode: modeTestGateCutoff}, nil
	case "--test-lifecycle":
		return parsedCLI{mode: modeTestLifecycle}, nil
	case "--live-check":
		return parsedCLI{mode: modeLiveCheck}, nil
	case "--ui-preview":
		return parsedCLI{mode: modeUIPreview}, nil
	case "--portable":
		if exe, err := os.Executable(); err == nil {
			config.EnablePortableMode(filepath.Dir(exe))
		}
		return parsedCLI{mode: modeGUI}, nil
	case "--help", "-h":
		fmt.Println("Claude Airlock (Windows AEGIS GATE) v0.0.3")
		fmt.Println("Usage: ClaudeAirlock.exe [flag]")
		fmt.Println("  (no args)              Launch native Aura Bento GUI (auto-detects .portable / data\\ green mode)")
		fmt.Println("  --portable             Force portable green mode (stores all data in .\\data\\, zero AppData writes)")
		fmt.Println("  --self-test            Run deterministic 26-scenario isolated checklist suite (0 outbound)")
		fmt.Println("  --test-fast-watchdog   Run 250ms zero-subprocess watchdog & stale-budget tests")
		fmt.Println("  --test-gate-cutoff     Run exclusive bind, TCP RST cutoff & PortReleaseLease tests")
		fmt.Println("  --test-lifecycle       Run multi-session launch, shutdown & probe-drain tests")
		fmt.Println("  --live-check           Run local read-only environment audit (0 outbound / 0 writes)")
		fmt.Println("  --ui-preview           Launch demo UI preview with synthetic RFC 5737 data")
		os.Exit(0)
	}
	return parsedCLI{}, fmt.Errorf("unknown or forbidden argument: %s", args[0])
}

func main() {
	parsed, err := parseCLIArgs(os.Args[1:])
	if err != nil {
		fmt.Fprintf(os.Stderr, "[CLI ERROR] %v\n", err)
		os.Exit(2)
	}
	switch parsed.mode {
	case modeSelfTest:
		os.Exit(runSelfTests())
	case modeTestFastWatchdog:
		os.Exit(runFastWatchdogTests())
	case modeTestGateCutoff:
		os.Exit(runGateCutoffTests())
	case modeTestLifecycle:
		os.Exit(runLifecycleTests())
	case modeLiveCheck:
		os.Exit(runLiveReadOnlyAudit())
	case modeInternalSandboxClient:
		os.Exit(runInternalSandboxClient(parsed.sandboxHost, parsed.sandboxPort, parsed.sandboxMode))
	case modeUIPreview:
		os.Exit(ui.RunGUI(true))
	default:
		os.Exit(ui.RunGUI(false))
	}
}

func runInternalSandboxClient(host string, port int, submode string) int {
	if host != "127.0.0.1" || port == int(rt.DefaultGatePort) {
		return 2
	}
	if submode == "exit-immediate" {
		return 0
	}
	if submode == "sleep-only" {
		fmt.Println("SLEEP_READY")
		for {
			time.Sleep(100 * time.Millisecond)
		}
	}
	conn, err := net.DialTimeout("tcp4", fmt.Sprintf("%s:%d", host, port), 3*time.Second)
	if err != nil {
		fmt.Printf("CONNECT_FAILED:%v\n", err)
		return 4
	}
	defer conn.Close()
	fmt.Println("CONNECTED")

	done := make(chan struct{})
	go func() {
		defer close(done)
		sc := bufio.NewScanner(conn)
		for sc.Scan() {
			fmt.Printf("RX:%s\n", sc.Text())
		}
		fmt.Println("EOF_OR_RESET")
	}()

	go func() {
		sc := bufio.NewScanner(os.Stdin)
		for sc.Scan() {
			if _, err := fmt.Fprintln(conn, sc.Text()); err != nil {
				fmt.Println("SEND_FAILED")
				return
			}
		}
	}()

	<-done
	return 0
}
