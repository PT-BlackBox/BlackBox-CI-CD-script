package cli

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/PT-BlackBox/BlackBox-CI-CD-script/internal/scan"
)

const usage = `Usage: blackbox-ci [OPTIONS]

Connection:
  --blackbox-url URL          BlackBox server [env BLACKBOX_URL]
                              (default "https://bbs.ptcloud.ru/")
  --blackbox-api-token TOKEN  API token, required [env BLACKBOX_API_TOKEN]
  --ignore-ssl                Skip verification of the server certificate [env IGNORE_SSL]

Target, exactly one of:
  --target-url URL            URL of the scan target [env TARGET_URL]
  --target-file FILE          File with target URLs, one per line, "-" for stdin
                              [env TARGET_FILE]
  --target-uuid UUID          UUID of the scan target [env TARGET_UUID]

Site:
  --group-uuid UUID           Group of the site [env GROUP_UUID]
  --auto-create               Create a site if the group has no site with the target URL
  --scan-profile UUID         Scan profile for the new scan [env SCAN_PROFILE]
  --auth-profile UUID|RESET   Authentication profile for the site, RESET to scan without
                              authentication. Not allowed with --auth-data [env AUTH_PROFILE]
  --auth-data FILE            File with authentication data, "-" for stdin. A new profile is
                              created from it and used for the scan. Keep secrets in env
                              variables: AUTH_PASSWORD, AUTH_TOKEN, AUTH_API_KEY_VALUE
  --api-schema UUID|RESET     API schema for the site, RESET to scan without it [env API_SCHEMA]

Scan:
  --previous wait|stop|fail   What to do if the target is being scanned (default "fail")
  --no-wait                   Do not wait until the scan is finished
  --results-only              Do not scan, get results of the last scan
  --scan-uuid, --scan-id ID   Do not scan, get results of this scan: UUID, or number on
                              servers older than 3.1

Result:
  --fail-under-score N        Exit with code 3 if the score is less than N, 1 to 10
  --vuln-status LIST          Print only vulnerabilities with these statuses, separated by
                              commas: open, fixed, false_positive (default all)
  --shared-link               Create a shared link to the scan
  --report-dir DIR            Save a report file to this directory. The scan must be over,
                              so it is not allowed with --no-wait
  --report-template NAME      html, nist, oud4, owasp, owasp_mobile, pcidss, sarif or sans
                              (default "html")
  --report-locale ru|en       Language of the report file (default "ru")

  --help                      Show this message

Exit codes: 0 success, 1 scan or server error, 2 wrong options, 3 low score.
`

type options struct {
	scan.Config
	targetFile     string
	authDataFile   string
	resultsOnly    bool
	failUnderScore float64 // 0 if not set
}

func parseOptions(args []string) (*options, error) {
	o := &options{}
	flags := flag.NewFlagSet("blackbox-ci", flag.ContinueOnError)
	flags.SetOutput(io.Discard)

	ignoreSSL, err := envBool("IGNORE_SSL")
	if err != nil {
		return nil, err
	}
	var failUnder, vulnStatus string
	for _, f := range []struct {
		value     *string
		name, env string
		preset    string
	}{
		{&o.ServerURL, "blackbox-url", "BLACKBOX_URL", "https://bbs.ptcloud.ru/"},
		{&o.Token, "blackbox-api-token", "BLACKBOX_API_TOKEN", ""},
		{&o.TargetURL, "target-url", "TARGET_URL", ""},
		{&o.targetFile, "target-file", "TARGET_FILE", ""},
		{&o.TargetUUID, "target-uuid", "TARGET_UUID", ""},
		{&o.GroupUUID, "group-uuid", "GROUP_UUID", ""},
		{&o.ScanProfile, "scan-profile", "SCAN_PROFILE", ""},
		{&o.AuthProfile, "auth-profile", "AUTH_PROFILE", ""},
		{&o.authDataFile, "auth-data", "", ""},
		{&o.APISchema, "api-schema", "API_SCHEMA", ""},
		{&o.Previous, "previous", "", scan.PreviousFail},
		{&o.ScanID, "scan-uuid", "", ""},
		{&o.ScanID, "scan-id", "", ""},
		{&failUnder, "fail-under-score", "", ""},
		{&vulnStatus, "vuln-status", "", ""},
		{&o.ReportDir, "report-dir", "", ""},
		{&o.ReportTemplate, "report-template", "", "html"},
		{&o.ReportLocale, "report-locale", "", "ru"},
	} {
		preset := f.preset
		if f.env != "" && os.Getenv(f.env) != "" {
			preset = os.Getenv(f.env)
		}
		*f.value = preset
		flags.Func(f.name, "", func(s string) error {
			if s == "" { // an empty option means "not set"
				s = preset
			}
			*f.value = s
			return nil
		})
	}
	flags.BoolVar(&o.IgnoreSSL, "ignore-ssl", ignoreSSL, "")
	flags.BoolVar(&o.AutoCreate, "auto-create", false, "")
	flags.BoolVar(&o.NoWait, "no-wait", false, "")
	flags.BoolVar(&o.SharedLink, "shared-link", false, "")
	flags.BoolVar(&o.resultsOnly, "results-only", false, "")

	if err := flags.Parse(args); err != nil {
		return nil, err
	}
	if flags.NArg() > 0 {
		return nil, fmt.Errorf("unexpected argument %q", flags.Arg(0))
	}
	if failUnder != "" {
		score, err := strconv.ParseFloat(failUnder, 64)
		if err != nil || !(score >= 1 && score <= 10) {
			return nil, fmt.Errorf("--fail-under-score must be a number from 1 to 10, got %q", failUnder)
		}
		o.failUnderScore = score
	}
	if vulnStatus != "" {
		for _, status := range strings.Split(vulnStatus, ",") {
			status = strings.ToLower(strings.TrimSpace(status))
			if !slices.Contains(scan.VulnStatuses, status) {
				return nil, fmt.Errorf("--vuln-status must be a list of %s, got %q",
					strings.Join(scan.VulnStatuses, ", "), vulnStatus)
			}
			o.VulnStatuses = append(o.VulnStatuses, status)
		}
	}
	return o, o.validate()
}

func (o *options) resultsMode() bool { return o.resultsOnly || o.ScanID != "" }

func (o *options) validate() error {
	if o.Token == "" {
		return errors.New("--blackbox-api-token option or BLACKBOX_API_TOKEN variable required")
	}
	targets := 0
	for _, t := range []string{o.TargetURL, o.targetFile, o.TargetUUID} {
		if t != "" {
			targets++
		}
	}
	switch {
	case targets > 1:
		return errors.New("only one of --target-url, --target-file or --target-uuid options allowed, " +
			"check provided options and environment variables")
	case targets < 1:
		return errors.New("one of --target-url, --target-file or --target-uuid options required")
	case o.AutoCreate && o.TargetUUID != "":
		return errors.New("--target-uuid option cannot be used with --auto-create flag")
	}

	if !slices.Contains([]string{scan.PreviousWait, scan.PreviousStop, scan.PreviousFail}, o.Previous) {
		return fmt.Errorf("--previous must be wait, stop or fail, got %q", o.Previous)
	}
	o.ReportTemplate = strings.ToLower(o.ReportTemplate)
	if _, ok := scan.Templates[o.ReportTemplate]; !ok {
		return fmt.Errorf("unknown --report-template %q", o.ReportTemplate)
	}
	o.ReportLocale = strings.ToLower(o.ReportLocale)
	if o.ReportLocale != "ru" && o.ReportLocale != "en" {
		return fmt.Errorf("--report-locale must be ru or en, got %q", o.ReportLocale)
	}

	if o.resultsMode() {
		// No scan is started, so its settings do not matter.
		o.ScanProfile, o.AuthProfile, o.APISchema, o.authDataFile = "", "", "", ""
	} else {
		if o.NoWait && o.ReportDir != "" {
			return errors.New("--report-dir option cannot be used with --no-wait option, " +
				"to generate a report the scan must be finished or stopped")
		}
		if o.authDataFile != "" && o.AuthProfile != "" {
			return errors.New("only one of --auth-profile or --auth-data options allowed, " +
				"check provided options and environment variables")
		}
	}
	return o.resolveReportDir()
}

// resolveReportDir makes the path absolute and checks that a file can be created there,
// so that a wrong path is found before the scan and not after it.
func (o *options) resolveReportDir() error {
	if o.ReportDir == "" {
		return nil
	}
	dir, err := filepath.EvalSymlinks(o.ReportDir)
	if err == nil {
		dir, err = filepath.Abs(dir)
	}
	if err != nil {
		return fmt.Errorf("--report-dir: %w", err)
	}
	probe, err := os.CreateTemp(dir, ".blackbox-ci-*")
	if err != nil {
		return fmt.Errorf("--report-dir is not a writable directory: %w", err)
	}
	_ = probe.Close()
	_ = os.Remove(probe.Name())
	o.ReportDir = dir
	return nil
}

func envBool(name string) (bool, error) {
	switch value := os.Getenv(name); strings.ToLower(strings.TrimSpace(value)) {
	case "1", "true", "t", "yes", "y", "on":
		return true, nil
	case "", "0", "false", "f", "no", "n", "off":
		return false, nil
	default:
		return false, fmt.Errorf("%s: %q is not a valid boolean", name, value)
	}
}
