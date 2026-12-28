package scan

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/PT-BlackBox/BlackBox-CI-CD-script/internal/api"
)

const (
	pageLimit        = 100
	templateSARIF    = "sarif"
	statusInProgress = "in_progress"
)

// Templates maps report template names to API names; SARIF has its own API call.
var Templates = map[string]string{
	"html":         "plain",
	"nist":         "nist",
	"oud4":         "oud4",
	"owasp":        "owasp",
	"owasp_mobile": "owasp_mobile",
	"pcidss":       "pcidss",
	"sans":         "sans",
	templateSARIF:  "",
}

// Statuses of a vulnerability. A false positive that is also fixed is a false positive.
const (
	VulnOpen          = "open"
	VulnFixed         = "fixed"
	VulnFalsePositive = "false_positive"
)

// VulnStatuses lists all statuses of a vulnerability.
var VulnStatuses = []string{VulnOpen, VulnFixed, VulnFalsePositive}

// Report is the result of processing one target.
type Report struct {
	TargetURL  *string       `json:"target_url"`
	TargetUUID *string       `json:"target_uuid"`
	URL        *string       `json:"url"`
	ScanStatus *string       `json:"scan_status"`
	Score      *float64      `json:"score"`
	SharedLink *string       `json:"sharedLink"`
	ReportPath *string       `json:"report_path"`
	Vulns      *Vulns        `json:"vulns"`
	Errors     []ErrorReport `json:"errors"`
}

type ErrorReport struct {
	ShortInfo string          `json:"short_info"`
	Message   string          `json:"message"`
	JSON      json.RawMessage `json:"json"`
}

type Vulns struct {
	IssueGroups     []IssueGroup     `json:"issue_groups"`
	ErrorPageGroups []ErrorPageGroup `json:"error_page_groups"`
	CVEGroups       []CVEGroup       `json:"cve_groups"`
	TrendingGroups  []IssueGroup     `json:"trending_groups"`
}

type IssueGroup struct {
	Severity string    `json:"severity"`
	Category string    `json:"category"`
	Title    string    `json:"group_title"`
	Vulns    []URLVuln `json:"vulns"`
}

type ErrorPageGroup struct {
	Title    string    `json:"group_title"`
	Category string    `json:"category"`
	Vulns    []URLVuln `json:"vulns"`
}

type CVEGroup struct {
	Category string    `json:"category"`
	Title    string    `json:"group_title"`
	Vulns    []CVEVuln `json:"vulns"`
}

type URLVuln struct {
	URL string `json:"url"`
}

type CVEVuln struct {
	CVEID  string `json:"cve_id"`
	Vector string `json:"vector"`
}

func errorReport(err error) ErrorReport {
	var httpErr *api.HTTPError
	var urlErr *api.URLError
	switch {
	case errors.As(err, &httpErr):
		return ErrorReport{"BlackBox API call failed", err.Error(), httpErr.JSON}
	case errors.As(err, &urlErr):
		return ErrorReport{"Invalid BlackBox url or server connection failed", err.Error(), nil}
	}
	return ErrorReport{"BlackBox error", err.Error(), nil}
}

// report describes the target; withResults adds the score and vulnerabilities.
// If err is set, whatever is known about the target is returned along with it.
func (s *session) report(withResults bool, err error) Report {
	r := Report{
		TargetURL:  optional(s.cfg.TargetURL),
		TargetUUID: optional(s.siteUUID),
		ReportPath: optional(s.reportPath),
	}
	if s.siteUUID == "" {
		r.TargetUUID = optional(s.cfg.TargetUUID)
	}
	if err != nil {
		r.Errors = append(r.Errors, errorReport(err))
	}
	if s.scanID != "" {
		if fillErr := s.fill(&r, withResults); fillErr != nil {
			r.Errors = append(r.Errors, errorReport(fillErr))
		}
	}
	return r
}

func (s *session) fill(r *Report, withResults bool) error {
	r.URL = optional(s.scanURL())
	if r.TargetURL == nil {
		site, err := s.client.Site(s.siteUUID)
		if err != nil {
			return err
		}
		r.TargetURL = &site.URL
	}
	scan, err := s.client.Scan(s.siteUUID, s.scanID)
	if err != nil {
		return err
	}
	status := statusInProgress
	if scan.Idle() {
		status = string(scan.Status)
	}
	r.ScanStatus = &status
	if s.cfg.SharedLink {
		uuid, err := s.client.CreateSharedLink(s.siteUUID, s.scanID)
		if err != nil {
			return err
		}
		r.SharedLink = optional(s.uiURL("/shared/" + uuid))
	}
	if withResults {
		r.Score = scan.Score
		if r.Vulns, err = s.vulns(); err != nil {
			return err
		}
	}
	return nil
}

func (s *session) vulns() (*Vulns, error) {
	groups, err := s.client.VulnGroups(s.siteUUID, s.scanID)
	if err != nil {
		return nil, err
	}
	out := &Vulns{
		IssueGroups:     []IssueGroup{},
		ErrorPageGroups: []ErrorPageGroup{},
		CVEGroups:       []CVEGroup{},
		TrendingGroups:  []IssueGroup{},
	}
	for _, g := range groups {
		severity := g.Severity
		switch g.IssueType {
		case api.IssueTypeIssue, api.IssueTypeTrending:
		case api.IssueTypeErrorPage, api.IssueTypeCVE:
			severity = api.SeverityInfo
		default:
			continue
		}
		items, err := s.groupItems(g, severity)
		if err != nil {
			return nil, err
		}
		if len(s.cfg.VulnStatuses) > 0 {
			items = slices.DeleteFunc(items, func(v api.Vuln) bool {
				return !slices.Contains(s.cfg.VulnStatuses, vulnStatus(v))
			})
			if len(items) == 0 {
				continue
			}
		}
		switch g.IssueType {
		case api.IssueTypeIssue:
			out.IssueGroups = append(out.IssueGroups,
				IssueGroup{g.Severity, g.Category, g.Title, urlVulns(items)})
		case api.IssueTypeTrending:
			out.TrendingGroups = append(out.TrendingGroups,
				IssueGroup{g.Severity, g.Category, g.Title, urlVulns(items)})
		case api.IssueTypeErrorPage:
			vulns := make([]URLVuln, len(items))
			for i, v := range items {
				vulns[i] = URLVuln{v.URL}
			}
			out.ErrorPageGroups = append(out.ErrorPageGroups, ErrorPageGroup{g.Title, g.Category, vulns})
		case api.IssueTypeCVE:
			vulns := make([]CVEVuln, len(items))
			for i, v := range items {
				vulns[i] = CVEVuln{v.CVEID, v.CVSSVector}
			}
			out.CVEGroups = append(out.CVEGroups, CVEGroup{g.Category, g.Title, vulns})
		}
	}
	return out, nil
}

func urlVulns(items []api.Vuln) []URLVuln {
	vulns := make([]URLVuln, len(items))
	for i, v := range items {
		vulns[i] = URLVuln{v.URLFull}
	}
	return vulns
}

// vulnStatus returns one of VulnStatuses. Only issues have marks on the server,
// vulnerabilities of other kinds are always open.
func vulnStatus(v api.Vuln) string {
	switch {
	case v.FalsePositive:
		return VulnFalsePositive
	case v.Fixed:
		return VulnFixed
	}
	return VulnOpen
}

func (s *session) groupItems(g api.VulnGroup, severity string) ([]api.Vuln, error) {
	if g.Count == 1 {
		return []api.Vuln{g.Vulnerability}, nil
	}
	if g.RequestKey == nil {
		return nil, fmt.Errorf("vulnerability group %q has no request key", g.Title)
	}
	var items []api.Vuln
	for page := 1; ; page++ {
		p, err := s.client.VulnPage(s.siteUUID, s.scanID, g.IssueType, *g.RequestKey, severity, page, pageLimit)
		if err != nil {
			return nil, err
		}
		items = append(items, p.Items...)
		if p.Last() {
			return items, nil
		}
	}
}

// saveReportFile downloads the report file and remembers its path.
func (s *session) saveReportFile() error {
	if !s.finished {
		return errors.New("scan must be finished or stopped to generate report")
	}
	var content []byte
	var err error
	extension := "html"
	if s.cfg.ReportTemplate == templateSARIF {
		extension = "sarif"
		content, err = s.client.SARIFReport(s.siteUUID, s.scanID, s.cfg.ReportLocale)
	} else {
		content, err = s.client.HTMLReport(s.siteUUID, s.scanID, s.cfg.ReportLocale, Templates[s.cfg.ReportTemplate])
	}
	if err != nil {
		return err
	}
	site, err := s.client.Site(s.siteUUID)
	if err != nil {
		return err
	}
	name := reportFileName(time.Now(), site.Name, s.cfg.ReportTemplate, s.cfg.ReportLocale, extension)
	path := filepath.Join(s.cfg.ReportDir, name)
	if err := os.WriteFile(path, content, 0o644); err != nil {
		return err
	}
	s.reportPath = path
	return nil
}

func reportFileName(now time.Time, siteName, template, locale, extension string) string {
	words := strings.FieldsFunc(siteName, func(r rune) bool { return !unicode.IsLetter(r) && !unicode.IsNumber(r) })
	if template == extension {
		template = ""
	} else {
		template += "_"
	}
	return fmt.Sprintf("%s_%s.%s%s.%s",
		now.UTC().Format("20060102_150405"), strings.Join(words, "_"), template, locale, extension)
}

func optional(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}
