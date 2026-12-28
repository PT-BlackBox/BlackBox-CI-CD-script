// Package cli implements the blackbox-ci command.
package cli

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"strings"
	"time"

	"github.com/PT-BlackBox/BlackBox-CI-CD-script/internal/scan"
)

const (
	exitOK       = 0
	exitError    = 1
	exitUsage    = 2
	exitLowScore = 3
)

// Pause between targets of one file.
var targetPause = 3 * time.Second

// Run executes the command and returns its exit code.
func Run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	slog.SetDefault(slog.New(&logHandler{out: stderr}))

	o, err := parseOptions(args)
	if errors.Is(err, flag.ErrHelp) {
		_, _ = fmt.Fprint(stdout, usage)
		return exitOK
	}
	var targets []string
	if err == nil && o.targetFile != "" {
		targets, err = readTargets(o.targetFile, stdin)
	}
	if err == nil && o.authDataFile != "" {
		err = o.readAuthData(stdin)
	}
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "Usage: blackbox-ci [OPTIONS]\nTry 'blackbox-ci --help' for help.\n\nError: %v\n", err)
		return exitUsage
	}

	var reports []scan.Report
	var output any
	if o.targetFile != "" {
		reports = o.processAll(targets)
		output = reports
	} else {
		reports = []scan.Report{o.process(o.Config)}
		output = reports[0]
	}
	encoder := json.NewEncoder(stdout)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(output); err != nil {
		slog.Error(fmt.Sprintf("cannot print the report: %v", err))
		return exitError
	}
	return o.exitCode(reports)
}

func (o *options) processAll(targets []string) []scan.Report {
	reports := []scan.Report{}
	var failed []string
	for i, target := range targets {
		if i > 0 {
			time.Sleep(targetPause)
		}
		slog.Info(fmt.Sprintf("Starting scan for target `%s`", target))
		cfg := o.Config
		cfg.TargetURL = target
		report := o.process(cfg)
		if len(report.Errors) > 0 {
			failed = append(failed, target)
		}
		reports = append(reports, report)
	}
	if len(failed) > 0 {
		slog.Error(fmt.Sprintf("errors occurred for targets:\n\"%s\"\nSee error log above",
			strings.Join(failed, "\"\n\"")))
	}
	return reports
}

func (o *options) process(cfg scan.Config) scan.Report {
	run := scan.Run
	if o.resultsMode() {
		run = scan.Collect
	}
	report := run(cfg)
	for _, e := range report.Errors {
		details := ""
		if e.JSON != nil {
			var pretty bytes.Buffer
			if json.Indent(&pretty, e.JSON, "", "  ") == nil {
				details = "\n" + pretty.String()
			}
		}
		slog.Error(e.ShortInfo + ": " + e.Message + details)
	}
	return report
}

func (o *options) exitCode(reports []scan.Report) int {
	code := exitOK
	for _, r := range reports {
		if len(r.Errors) > 0 {
			return exitError
		}
		if r.Score != nil && *r.Score < o.failUnderScore {
			code = exitLowScore
		}
	}
	return code
}

// readTargets returns unique targets in the file order.
func readTargets(path string, stdin io.Reader) ([]string, error) {
	data, err := readInput(path, stdin)
	if err != nil {
		return nil, fmt.Errorf("--target-file: %w", err)
	}
	var targets []string
	count := map[string]int{}
	for _, line := range strings.Split(string(data), "\n") {
		target := strings.TrimSpace(line)
		if target == "" {
			continue
		}
		if count[target]++; count[target] == 1 {
			targets = append(targets, target)
		}
	}
	for _, target := range targets {
		if count[target] > 1 {
			slog.Warn(fmt.Sprintf("Target %s is repeated in list %d times", target, count[target]))
		}
	}
	if len(targets) == 0 {
		slog.Warn("there are no targets in " + path)
	}
	return targets, nil
}

func (o *options) readAuthData(stdin io.Reader) error {
	data, err := readInput(o.authDataFile, stdin)
	if err == nil {
		o.AuthData, err = scan.ReadAuthData(bytes.NewReader(data))
	}
	if err != nil {
		return fmt.Errorf("--auth-data: %w", err)
	}
	return nil
}

func readInput(path string, stdin io.Reader) ([]byte, error) {
	if path == "-" {
		return io.ReadAll(stdin)
	}
	return os.ReadFile(path)
}
