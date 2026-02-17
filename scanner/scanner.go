package scanner

import (
	"fmt"
	"time"

	"github.com/fatih/color"
)

type Config struct {
	Host    string
	Port    int
	Timeout time.Duration
	JSON    bool
}

type Scanner struct {
	config Config
}

func New(host string, port int, timeout time.Duration) *Scanner {
	return &Scanner{
		config: Config{
			Host:    host,
			Port:    port,
			Timeout: timeout,
		},
	}
}

func (s *Scanner) Run() *Report {
	target := fmt.Sprintf("%s:%d", s.config.Host, s.config.Port)
	report := NewReport(target)

	bold := color.New(color.Bold)
	dim := color.New(color.FgHiBlack)
	amber := color.New(color.FgYellow)

	fmt.Println()
	amber.Println("  ╦ ╦┌─┐┬─┐┌┬┐┌─┐┌┐┌╔╦╗┬ ┬╔═╗┬  ┌─┐┬ ┬")
	amber.Println("  ╠═╣├─┤├┬┘ ││├┤ │││║║║└┬┘║  │  ├─┤│││")
	amber.Println("  ╩ ╩┴ ┴┴└──┴┘└─┘┘└┘╩ ╩ ┴ ╚═╝┴─┘┴ ┴└┴┘")
	dim.Println("  OpenClaw Gateway Security Scanner")
	fmt.Println()
	bold.Printf("  Target: %s\n", target)
	fmt.Println()

	// 1. TCP Connect
	s.printProbe("TCP Connect")
	tcpResult := ProbeTCP(s.config.Host, s.config.Port, s.config.Timeout)
	report.Add(tcpResult)
	s.printResult(tcpResult)

	// Bail early if port is unreachable
	if tcpResult.Severity == CRITICAL {
		report.Summarize()
		return report
	}

	// 2. HTTP Health
	s.printProbe("HTTP Health Endpoint")
	healthResult, _ := ProbeHTTPHealth(target, s.config.Timeout)
	report.Add(healthResult)
	s.printResult(healthResult)

	// 3. HTML Fingerprint
	s.printProbe("HTML Fingerprint")
	fpResult := ProbeHTMLFingerprint(target, s.config.Timeout)
	report.Add(fpResult)
	s.printResult(fpResult)

	// 4. WebSocket Auth
	s.printProbe("WebSocket Auth")
	wsResult := ProbeWebSocketAuth(target, s.config.Timeout)
	report.Add(wsResult)
	s.printResult(wsResult)

	// 5. TLS Check
	s.printProbe("TLS Configuration")
	tlsResult := ProbeTLS(s.config.Host, s.config.Port, s.config.Timeout)
	report.Add(tlsResult)
	s.printResult(tlsResult)

	// 6. Headers Check
	s.printProbe("HTTP Headers")
	headerResults := ProbeHeaders(target, s.config.Timeout)
	report.AddAll(headerResults)
	for _, f := range headerResults {
		s.printResult(f)
	}

	report.Summarize()
	return report
}

func (s *Scanner) printProbe(name string) {
	dim := color.New(color.FgHiBlack)
	dim.Printf("  [*] Probing %s...\n", name)
}

func (s *Scanner) printResult(f Finding) {
	var sev string
	switch f.Severity {
	case CRITICAL:
		sev = color.New(color.FgRed, color.Bold).Sprint("CRIT")
	case WARNING:
		sev = color.New(color.FgYellow, color.Bold).Sprint("WARN")
	case INFO:
		sev = color.New(color.FgCyan).Sprint("INFO")
	case PASS:
		sev = color.New(color.FgGreen).Sprint("PASS")
	}
	fmt.Printf("      [%s] %s\n", sev, f.Detail)
}
