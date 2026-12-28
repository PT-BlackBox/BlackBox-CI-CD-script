package api

import (
	"encoding/json"
	"strconv"
	"strings"
)

// Values of enumerated API fields used by the tool.
const (
	GroupTypeUser = "user"

	ScanFinished = "finished"
	ScanStopped  = "stopped"

	IssueTypeIssue     = "issue"
	IssueTypeErrorPage = "error_page"
	IssueTypeCVE       = "cve"
	IssueTypeTrending  = "trending"

	SeverityInfo = "info"
)

// enum is a value of an enumerated field in lower case: servers 2.x send upper case.
type enum string

func (e *enum) UnmarshalJSON(data []byte) error {
	var s string
	if err := json.Unmarshal(data, &s); err != nil {
		return err
	}
	*e = enum(strings.ToLower(s))
	return nil
}

type Group struct {
	UUID string `json:"uuid"`
	Name string `json:"name"`
	Type enum   `json:"type"`
}

type Scan struct {
	UUID        string   `json:"uuid"` // servers 3.1 and newer
	Number      int      `json:"id"`   // older servers, unique within the site
	Status      enum     `json:"status"`
	Score       *float64 `json:"score"`
	ErrorReason *string  `json:"errorReason"`
}

// ID returns the UUID or the number of the scan, whichever the server uses.
func (s *Scan) ID() string {
	if s.UUID == "" && s.Number > 0 {
		return strconv.Itoa(s.Number)
	}
	return s.UUID
}

// IsScanNumber reports whether a scan ID is a number, as on servers older than 3.1.
func IsScanNumber(id string) bool {
	n, err := strconv.Atoi(id)
	return err == nil && n > 0
}

// Idle reports whether the scan is over.
func (s *Scan) Idle() bool {
	return s.Status == ScanFinished || s.Status == ScanStopped
}

type Site struct {
	UUID     string `json:"uuid"`
	Name     string `json:"name"`
	URL      string `json:"url"`
	Group    Ref    `json:"group"`
	LastScan *Scan  `json:"lastScan"`
}

// Ref is a nested object of which only the UUID matters.
type Ref struct {
	UUID string `json:"uuid"`
}

type SiteSettings struct {
	Profile        Ref  `json:"profile"`
	Authentication *Ref `json:"authentication"`
	APIProfile     *Ref `json:"apiProfile"`
}

// NewSiteSettings is the body of SetSiteSettings; nil clears a setting.
type NewSiteSettings struct {
	ProfileUUID        string  `json:"profileUUID"`
	AuthenticationUUID *string `json:"authenticationUUID"`
	APIProfileUUID     *string `json:"apiProfileUUID"`
}

type VulnGroup struct {
	IssueType  string  `json:"issueType"`
	Severity   string  `json:"severity"`
	Category   string  `json:"categoryLocaleKey"`
	Title      string  `json:"groupTitle"`
	Count      int     `json:"count"`
	RequestKey *string `json:"requestKey"`
	// Vulnerability is the only item of the group when Count is 1.
	Vulnerability Vuln `json:"vulnerability"`
}

// Vuln merges the fields of all vulnerability kinds.
type Vuln struct {
	URLFull    string `json:"urlFull"`    // issue, trending
	URL        string `json:"url"`        // error_page
	CVEID      string `json:"cveId"`      // cve
	CVSSVector string `json:"cvssVector"` // cve

	FalsePositive bool `json:"falsePositive"` // issue
	Fixed         bool `json:"fixed"`         // issue
}

type VulnPage struct {
	Items       []Vuln `json:"items"`
	CurrentPage int    `json:"currentPage"`
	TotalPages  int    `json:"totalCount"`
	HasNextPage *bool  `json:"hasNextPage"` // servers 2.x, which have no totalCount
}

// Last reports whether there are no more pages.
func (p *VulnPage) Last() bool {
	if p.HasNextPage != nil {
		return !*p.HasNextPage
	}
	return p.TotalPages <= p.CurrentPage
}
