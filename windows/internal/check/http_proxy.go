package check

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	rt "github.com/QuantumCanvaX/claude-airlock/windows/internal/runtime"
)

const MaxProxyResponseBytes = 1024 * 1024 // 1MB cap matching macOS --max-filesize 1048576

type HTTPProbeResult struct {
	ExitCode   int // 0 = OK, -3 = denied by policy, -4 = cancelled by epoch token, >0 = error/HTTP status error
	StatusCode int
	Body       string
	ErrMsg     string
	ElapsedMs  int
}

// FetchViaLoopbackProxy sends a strict proxied HTTP/HTTPS request through 127.0.0.1:<proxyPort>.
// ZERO direct fallback, ZERO redirects, 1MB cap, and atomic EpochCancellationToken permit enforcement.
func FetchViaLoopbackProxy(
	targetURL string,
	proxyPort int,
	timeoutSeconds int,
	allowHTTP bool,
	retries int,
	statusOnly bool,
	token *rt.EpochCancellationToken,
	gate rt.GateActivityChecker,
	beforeLockBarrier func(),
	onBetweenRetryBarrier func(),
) HTTPProbeResult {
	started := time.Now()
	if proxyPort <= 0 || proxyPort > 65535 {
		return HTTPProbeResult{ExitCode: -3, ErrMsg: "invalid proxy port"}
	}

	parsedTarget, err := url.Parse(targetURL)
	if err != nil {
		return HTTPProbeResult{ExitCode: -3, ErrMsg: "invalid target URL"}
	}
	scheme := strings.ToLower(parsedTarget.Scheme)
	if scheme != "https" && !(allowHTTP && scheme == "http") {
		return HTTPProbeResult{ExitCode: -3, ErrMsg: "disallowed URL scheme: " + scheme}
	}

	policy := rt.Shared.Policy()
	if policy == rt.PolicyLocalMetadataOnly {
		return HTTPProbeResult{ExitCode: -3, ErrMsg: "DENIED under localMetadataOnly"}
	}
	if policy == rt.PolicyStrictLoopbackAllowlist {
		if proxyPort == int(rt.DefaultGatePort) {
			return HTTPProbeResult{ExitCode: -3, ErrMsg: "DENIED: port 17897 forbidden in isolated test mode"}
		}
		okGate := rt.Shared.ValidateConnect("127.0.0.1", proxyPort, rt.ProtoTCP, rt.TargetGateListener) == nil
		okMock := rt.Shared.ValidateConnect("127.0.0.1", proxyPort, rt.ProtoTCP, rt.TargetMockTestServer) == nil
		if !okGate && !okMock {
			return HTTPProbeResult{ExitCode: -3, ErrMsg: "DENIED: unauthorized proxy port"}
		}
	}

	proxyAddr := fmt.Sprintf("127.0.0.1:%d", proxyPort)
	proxyURL, _ := url.Parse("http://" + proxyAddr)

	if timeoutSeconds <= 0 {
		timeoutSeconds = 10
	}
	connectTimeout := timeoutSeconds - 2
	if connectTimeout < 2 {
		connectTimeout = 2
	}
	if connectTimeout > 8 {
		connectTimeout = 8
	}

	var lastRes HTTPProbeResult
	for attempt := 0; attempt <= retries; attempt++ {
		if attempt > 0 {
			if onBetweenRetryBarrier != nil {
				onBetweenRetryBarrier()
			}
			waitDur := time.Duration(250*attempt) * time.Millisecond
			if token != nil {
				if !token.InterruptibleWait(waitDur) {
					return HTTPProbeResult{ExitCode: -4, ErrMsg: "cancelled during retry backoff", ElapsedMs: int(time.Since(started).Milliseconds())}
				}
			} else {
				time.Sleep(waitDur)
			}
		}
		if token != nil && token.IsRevoked() {
			return HTTPProbeResult{ExitCode: -4, ErrMsg: "cancelled before attempt", ElapsedMs: int(time.Since(started).Milliseconds())}
		}

		var barrier func()
		if attempt == 0 {
			barrier = beforeLockBarrier
		}
		res := executeSingleProxyFetch(targetURL, proxyURL, proxyAddr, time.Duration(connectTimeout)*time.Second, time.Duration(timeoutSeconds)*time.Second, statusOnly, token, gate, barrier)
		res.ElapsedMs = int(time.Since(started).Milliseconds())
		lastRes = res
		if res.ExitCode == 0 || res.ExitCode == -3 || res.ExitCode == -4 {
			return res
		}
		if !isTransientProxyError(res.ExitCode) {
			return res
		}
	}
	return lastRes
}

func executeSingleProxyFetch(
	targetURL string,
	proxyURL *url.URL,
	proxyAddr string,
	connectTimeout time.Duration,
	totalTimeout time.Duration,
	statusOnly bool,
	token *rt.EpochCancellationToken,
	gate rt.GateActivityChecker,
	beforeLockBarrier func(),
) HTTPProbeResult {
	baseCtx, baseCancel := context.WithTimeout(context.Background(), totalTimeout)
	defer baseCancel()

	reqCtx := baseCtx
	var permitID string
	if token != nil && gate != nil {
		permitID = token.ReservePermit(gate)
		if permitID == "" {
			return HTTPProbeResult{ExitCode: -4, ErrMsg: "cancelled before permit"}
		}
		defer token.MarkPermitDrained(permitID)

		var permitCancel context.CancelFunc
		var ok bool
		reqCtx, permitCancel, ok = token.ActivatePermit(permitID, gate, baseCtx, beforeLockBarrier)
		if !ok {
			return HTTPProbeResult{ExitCode: -4, ErrMsg: "revoked before request"}
		}
		defer permitCancel()
	}

	dialer := &net.Dialer{
		Timeout:   connectTimeout,
		KeepAlive: -1,
	}
	transport := &http.Transport{
		Proxy: http.ProxyURL(proxyURL),
		// Lock DialContext strictly to proxyAddr so NO request can ever dial directly!
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			if addr != proxyAddr {
				return nil, fmt.Errorf("DENIED: direct dial to %s blocked (must use %s)", addr, proxyAddr)
			}
			return dialer.DialContext(ctx, "tcp4", proxyAddr)
		},
		DisableKeepAlives:     true,
		TLSHandshakeTimeout:   connectTimeout,
		ResponseHeaderTimeout: totalTimeout,
	}
	defer transport.CloseIdleConnections()

	client := &http.Client{
		Transport: transport,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, targetURL, nil)
	if err != nil {
		return HTTPProbeResult{ExitCode: 3, ErrMsg: err.Error()}
	}
	req.Header.Set("Cache-Control", "no-cache, no-store")
	req.Header.Set("Pragma", "no-cache")
	req.Header.Set("User-Agent", "ClaudeAirlock-Windows/0.0.1")

	resp, err := client.Do(req)
	if err != nil {
		if token != nil && token.IsRevoked() {
			return HTTPProbeResult{ExitCode: -4, ErrMsg: "cancelled by epoch revocation"}
		}
		if errors.Is(err, context.DeadlineExceeded) {
			return HTTPProbeResult{ExitCode: 28, ErrMsg: "timeout: " + err.Error()}
		}
		return HTTPProbeResult{ExitCode: 7, ErrMsg: err.Error()}
	}
	defer resp.Body.Close()

	if statusOnly {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return HTTPProbeResult{
			ExitCode:   0,
			StatusCode: resp.StatusCode,
			Body:       fmt.Sprintf("%d", resp.StatusCode),
		}
	}

	if resp.StatusCode < 200 || resp.StatusCode >= 400 {
		return HTTPProbeResult{
			ExitCode:   22,
			StatusCode: resp.StatusCode,
			ErrMsg:     fmt.Sprintf("HTTP %d", resp.StatusCode),
		}
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, MaxProxyResponseBytes+1))
	if err != nil {
		if token != nil && token.IsRevoked() {
			return HTTPProbeResult{ExitCode: -4, ErrMsg: "cancelled during read"}
		}
		return HTTPProbeResult{ExitCode: 56, ErrMsg: err.Error()}
	}
	if len(body) > MaxProxyResponseBytes {
		return HTTPProbeResult{ExitCode: 63, ErrMsg: "response exceeded 1MB cap"}
	}
	return HTTPProbeResult{
		ExitCode:   0,
		StatusCode: resp.StatusCode,
		Body:       string(body),
	}
}

func isTransientProxyError(code int) bool {
	switch code {
	case 6, 7, 16, 18, 22, 28, 35, 52, 55, 56, 92:
		return true
	}
	return false
}

// ProbeDirectIPv6Literal directly tests public IPv6 connectivity ONLY when explicitly enabled AND in PolicyLive.
func ProbeDirectIPv6Literal(timeoutSeconds int) HTTPProbeResult {
	if rt.Shared.Policy() != rt.PolicyLive {
		return HTTPProbeResult{ExitCode: -3, ErrMsg: "DENIED: direct IPv6 literal probe blocked"}
	}
	if timeoutSeconds <= 0 {
		timeoutSeconds = 4
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(timeoutSeconds)*time.Second)
	defer cancel()
	transport := &http.Transport{
		Proxy: nil,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			d := net.Dialer{Timeout: 3 * time.Second}
			return d.DialContext(ctx, "tcp6", addr)
		},
		DisableKeepAlives: true,
	}
	defer transport.CloseIdleConnections()
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "https://[2606:4700:4700::1111]/cdn-cgi/trace", nil)
	resp, err := (&http.Client{Transport: transport}).Do(req)
	if err != nil {
		return HTTPProbeResult{ExitCode: 7, ErrMsg: err.Error()}
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	return HTTPProbeResult{ExitCode: 0, StatusCode: resp.StatusCode, Body: string(body)}
}
