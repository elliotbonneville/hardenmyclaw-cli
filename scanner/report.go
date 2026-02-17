package scanner

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/fatih/color"
)

type Severity int

const (
	PASS Severity = iota
	INFO
	WARNING
	CRITICAL
)

func (s Severity) String() string {
	switch s {
	case CRITICAL:
		return "CRITICAL"
	case WARNING:
		return "WARNING"
	case INFO:
		return "INFO"
	case PASS:
		return "PASS"
	default:
		return "UNKNOWN"
	}
}

func (s Severity) MarshalJSON() ([]byte, error) {
	return json.Marshal(s.String())
}

type Finding struct {
	Check    string   `json:"check"`
	Severity Severity `json:"severity"`
	Detail   string   `json:"detail"`
}

type Summary struct {
	Critical int `json:"critical"`
	Warning  int `json:"warning"`
	Info     int `json:"info"`
	Pass     int `json:"pass"`
}

type Report struct {
	Target    string    `json:"target"`
	Timestamp time.Time `json:"timestamp"`
	Findings  []Finding `json:"findings"`
	Summary   Summary   `json:"summary"`
}

func NewReport(target string) *Report {
	return &Report{
		Target:    target,
		Timestamp: time.Now(),
		Findings:  []Finding{},
	}
}

func (r *Report) Add(f Finding) {
	r.Findings = append(r.Findings, f)
}

func (r *Report) AddAll(findings []Finding) {
	r.Findings = append(r.Findings, findings...)
}

func (r *Report) Summarize() {
	for _, f := range r.Findings {
		switch f.Severity {
		case CRITICAL:
			r.Summary.Critical++
		case WARNING:
			r.Summary.Warning++
		case INFO:
			r.Summary.Info++
		case PASS:
			r.Summary.Pass++
		}
	}
}

func (r *Report) HasCritical() bool {
	return r.Summary.Critical > 0
}

func (r *Report) PrintReport() {
	bold := color.New(color.Bold)
	dim := color.New(color.FgHiBlack)
	red := color.New(color.FgRed, color.Bold)
	yellow := color.New(color.FgYellow, color.Bold)
	green := color.New(color.FgGreen, color.Bold)
	cyan := color.New(color.FgCyan)

	fmt.Println()
	dim.Println(strings.Repeat("-", 60))
	bold.Printf("  HardenMyClaw Security Report\n")
	dim.Printf("  Target:    %s\n", r.Target)
	dim.Printf("  Scanned:   %s\n", r.Timestamp.Format("2006-01-02 15:04:05 MST"))
	dim.Println(strings.Repeat("-", 60))
	fmt.Println()

	for _, f := range r.Findings {
		var tag string
		switch f.Severity {
		case CRITICAL:
			tag = red.Sprintf("  CRITICAL ")
		case WARNING:
			tag = yellow.Sprintf("  WARNING  ")
		case INFO:
			tag = cyan.Sprintf("  INFO     ")
		case PASS:
			tag = green.Sprintf("  PASS     ")
		}
		fmt.Printf("%s %s\n", tag, f.Detail)
	}

	fmt.Println()
	dim.Println(strings.Repeat("-", 60))
	fmt.Printf("  ")
	if r.Summary.Critical > 0 {
		red.Printf("%d critical", r.Summary.Critical)
	} else {
		fmt.Print("0 critical")
	}
	fmt.Print("  ")
	if r.Summary.Warning > 0 {
		yellow.Printf("%d warnings", r.Summary.Warning)
	} else {
		fmt.Print("0 warnings")
	}
	fmt.Print("  ")
	if r.Summary.Info > 0 {
		cyan.Printf("%d info", r.Summary.Info)
	} else {
		fmt.Print("0 info")
	}
	fmt.Print("  ")
	if r.Summary.Pass > 0 {
		green.Printf("%d passed", r.Summary.Pass)
	} else {
		fmt.Print("0 passed")
	}
	fmt.Println()
	dim.Println(strings.Repeat("-", 60))
	fmt.Println()
}

func (r *Report) JSONReport() ([]byte, error) {
	return json.MarshalIndent(r, "", "  ")
}
