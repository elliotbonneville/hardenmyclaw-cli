package scanner

import (
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/gorilla/websocket"
)

func ProbeTCP(host string, port int, timeout time.Duration) Finding {
	addr := fmt.Sprintf("%s:%d", host, port)
	conn, err := net.DialTimeout("tcp", addr, timeout)
	if err != nil {
		return Finding{
			Check:    "TCP Connect",
			Severity: CRITICAL,
			Detail:   fmt.Sprintf("Port %d unreachable: %v", port, err),
		}
	}
	conn.Close()
	return Finding{
		Check:    "TCP Connect",
		Severity: INFO,
		Detail:   fmt.Sprintf("Port %d is open and accepting connections", port),
	}
}

func ProbeHTTPHealth(target string, timeout time.Duration) (Finding, map[string]string) {
	client := &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		},
	}

	url := fmt.Sprintf("http://%s/health", target)
	resp, err := client.Get(url)
	if err != nil {
		return Finding{
			Check:    "HTTP Health",
			Severity: INFO,
			Detail:   fmt.Sprintf("/health endpoint not reachable: %v", err),
		}, nil
	}
	defer resp.Body.Close()

	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	bodyStr := string(body)

	headers := make(map[string]string)
	for k, v := range resp.Header {
		headers[k] = strings.Join(v, ", ")
	}

	if resp.StatusCode == 200 {
		return Finding{
			Check:    "HTTP Health",
			Severity: WARNING,
			Detail:   fmt.Sprintf("/health endpoint responds (status %d) — gateway is discoverable. Body: %s", resp.StatusCode, truncate(bodyStr, 120)),
		}, headers
	}

	return Finding{
		Check:    "HTTP Health",
		Severity: INFO,
		Detail:   fmt.Sprintf("/health returned status %d", resp.StatusCode),
	}, headers
}

func ProbeHTMLFingerprint(target string, timeout time.Duration) Finding {
	client := &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		},
	}

	url := fmt.Sprintf("http://%s/", target)
	resp, err := client.Get(url)
	if err != nil {
		return Finding{
			Check:    "HTML Fingerprint",
			Severity: INFO,
			Detail:   fmt.Sprintf("Root page not reachable: %v", err),
		}
	}
	defer resp.Body.Close()

	body, _ := io.ReadAll(io.LimitReader(resp.Body, 65536))
	bodyStr := string(body)
	lower := strings.ToLower(bodyStr)

	var indicators []string

	if strings.Contains(lower, "clawdbot control") {
		indicators = append(indicators, "\"Clawdbot Control\" in page title")
	}
	if strings.Contains(lower, "openclaw") {
		indicators = append(indicators, "\"OpenClaw\" string in body")
	}
	if strings.Contains(lower, "moltbot") {
		indicators = append(indicators, "\"Moltbot\" string in body")
	}

	if len(indicators) > 0 {
		return Finding{
			Check:    "HTML Fingerprint",
			Severity: WARNING,
			Detail:   fmt.Sprintf("OpenClaw control UI detected: %s", strings.Join(indicators, "; ")),
		}
	}

	return Finding{
		Check:    "HTML Fingerprint",
		Severity: PASS,
		Detail:   "No OpenClaw fingerprints detected on root page",
	}
}

func ProbeWebSocketAuth(target string, timeout time.Duration) Finding {
	dialer := websocket.Dialer{
		HandshakeTimeout: timeout,
		TLSClientConfig:  &tls.Config{InsecureSkipVerify: true},
	}

	url := fmt.Sprintf("ws://%s", target)
	conn, resp, err := dialer.Dial(url, nil)

	if err != nil {
		// If we get a 401/403, auth is enforced — that's good
		if resp != nil && (resp.StatusCode == 401 || resp.StatusCode == 403) {
			return Finding{
				Check:    "WebSocket Auth",
				Severity: PASS,
				Detail:   fmt.Sprintf("WebSocket handshake rejected (HTTP %d) — authentication is enforced", resp.StatusCode),
			}
		}
		// Connection refused or other error
		return Finding{
			Check:    "WebSocket Auth",
			Severity: INFO,
			Detail:   fmt.Sprintf("WebSocket connection failed: %v", err),
		}
	}
	defer conn.Close()

	// If we connected without any token, that's critical
	return Finding{
		Check:    "WebSocket Auth",
		Severity: CRITICAL,
		Detail:   "WebSocket connected without authentication — unauthenticated access to gateway",
	}
}

func ProbeTLS(host string, port int, timeout time.Duration) Finding {
	addr := fmt.Sprintf("%s:%d", host, port)

	// Try TLS connection with verification
	connVerified, err := tls.DialWithDialer(
		&net.Dialer{Timeout: timeout},
		"tcp",
		addr,
		&tls.Config{},
	)
	if err == nil {
		connVerified.Close()
		state := connVerified.ConnectionState()
		if len(state.PeerCertificates) > 0 {
			cert := state.PeerCertificates[0]
			return Finding{
				Check:    "TLS",
				Severity: PASS,
				Detail:   fmt.Sprintf("Valid TLS certificate (CN=%s, expires %s)", cert.Subject.CommonName, cert.NotAfter.Format("2006-01-02")),
			}
		}
		return Finding{
			Check:    "TLS",
			Severity: PASS,
			Detail:   "TLS connection established with valid certificate",
		}
	}

	// Try without verification to detect self-signed
	connInsecure, err := tls.DialWithDialer(
		&net.Dialer{Timeout: timeout},
		"tcp",
		addr,
		&tls.Config{InsecureSkipVerify: true},
	)
	if err == nil {
		connInsecure.Close()
		state := connInsecure.ConnectionState()
		detail := "Self-signed or invalid TLS certificate"
		if len(state.PeerCertificates) > 0 {
			cert := state.PeerCertificates[0]
			detail = fmt.Sprintf("Self-signed/invalid TLS certificate (CN=%s, issuer=%s)", cert.Subject.CommonName, cert.Issuer.CommonName)
		}
		return Finding{
			Check:    "TLS",
			Severity: WARNING,
			Detail:   detail,
		}
	}

	// No TLS at all
	return Finding{
		Check:    "TLS",
		Severity: CRITICAL,
		Detail:   "No TLS configured — traffic is unencrypted",
	}
}

func ProbeHeaders(target string, timeout time.Duration) []Finding {
	client := &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		},
	}

	var findings []Finding

	url := fmt.Sprintf("http://%s/", target)
	resp, err := client.Get(url)
	if err != nil {
		findings = append(findings, Finding{
			Check:    "Headers",
			Severity: INFO,
			Detail:   fmt.Sprintf("Could not fetch headers: %v", err),
		})
		return findings
	}
	defer resp.Body.Close()

	// Check Server header
	server := resp.Header.Get("Server")
	if server != "" {
		findings = append(findings, Finding{
			Check:    "Headers",
			Severity: WARNING,
			Detail:   fmt.Sprintf("Server header exposes software: %q", server),
		})
	} else {
		findings = append(findings, Finding{
			Check:    "Headers",
			Severity: PASS,
			Detail:   "Server header not exposed",
		})
	}

	// Check CORS
	cors := resp.Header.Get("Access-Control-Allow-Origin")
	if cors == "*" {
		findings = append(findings, Finding{
			Check:    "Headers",
			Severity: WARNING,
			Detail:   "CORS allows all origins (Access-Control-Allow-Origin: *)",
		})
	} else if cors != "" {
		findings = append(findings, Finding{
			Check:    "Headers",
			Severity: INFO,
			Detail:   fmt.Sprintf("CORS origin restricted to: %s", cors),
		})
	} else {
		findings = append(findings, Finding{
			Check:    "Headers",
			Severity: PASS,
			Detail:   "No permissive CORS policy detected",
		})
	}

	// Check for sensitive headers
	sensitiveHeaders := []string{"X-Powered-By", "X-AspNet-Version", "X-Runtime"}
	for _, h := range sensitiveHeaders {
		val := resp.Header.Get(h)
		if val != "" {
			findings = append(findings, Finding{
				Check:    "Headers",
				Severity: WARNING,
				Detail:   fmt.Sprintf("Sensitive header leaks info: %s: %s", h, val),
			})
		}
	}

	return findings
}

func truncate(s string, n int) string {
	s = strings.ReplaceAll(s, "\n", " ")
	s = strings.ReplaceAll(s, "\r", "")
	if len(s) > n {
		return s[:n] + "..."
	}
	return s
}
