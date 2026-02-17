package main

import (
	"flag"
	"fmt"
	"os"
	"time"

	"github.com/elliotbonneville/hardenmyclaw-cli/scanner"
)

func main() {
	target := flag.String("target", "", "Target host (required)")
	port := flag.Int("port", 18789, "Target port")
	timeout := flag.Duration("timeout", 5*time.Second, "Connection timeout")
	jsonOutput := flag.Bool("json", false, "Output results as JSON")

	flag.Usage = func() {
		fmt.Fprintf(os.Stderr, "Usage: hardenmyclaw -target <host> [options]\n\n")
		fmt.Fprintf(os.Stderr, "OpenClaw gateway security scanner.\n\n")
		fmt.Fprintf(os.Stderr, "Options:\n")
		flag.PrintDefaults()
		fmt.Fprintf(os.Stderr, "\nExamples:\n")
		fmt.Fprintf(os.Stderr, "  hardenmyclaw -target 192.168.1.42\n")
		fmt.Fprintf(os.Stderr, "  hardenmyclaw -target gateway.example.com -port 8080\n")
		fmt.Fprintf(os.Stderr, "  hardenmyclaw -target 10.0.0.1 -json\n")
	}

	flag.Parse()

	if *target == "" {
		fmt.Fprintf(os.Stderr, "Error: -target is required\n\n")
		flag.Usage()
		os.Exit(2)
	}

	s := scanner.New(*target, *port, *timeout)
	report := s.Run()

	if *jsonOutput {
		data, err := report.JSONReport()
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error marshalling JSON: %v\n", err)
			os.Exit(1)
		}
		fmt.Println(string(data))
	} else {
		report.PrintReport()
	}

	if report.HasCritical() {
		os.Exit(1)
	}
}
