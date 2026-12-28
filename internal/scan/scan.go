// Package scan runs BlackBox scans and builds their reports.
package scan

import (
	"errors"
	"fmt"
	"net/url"
	"time"

	"github.com/PT-BlackBox/BlackBox-CI-CD-script/internal/api"
)

// Reset clears the auth profile or the API schema of the site.
const Reset = "RESET"

// What to do if the target is already being scanned.
const (
	PreviousWait = "wait"
	PreviousStop = "stop"
	PreviousFail = "fail"
)

var pollInterval = 2 * time.Second

// Config describes one target; an empty string means "not set".
type Config struct {
	ServerURL string
	Token     string
	IgnoreSSL bool

	TargetURL  string
	TargetUUID string
	GroupUUID  string
	AutoCreate bool

	ScanID      string // Collect only
	Previous    string
	NoWait      bool
	ScanProfile string
	AuthProfile string
	APISchema   string
	AuthData    *AuthData

	VulnStatuses   []string // statuses to report, all if empty
	SharedLink     bool
	ReportDir      string
	ReportTemplate string
	ReportLocale   string
}

type session struct {
	cfg    Config
	client *api.Client

	groupUUID  string
	siteUUID   string
	scanID     string // UUID or number, see api.Scan
	finished   bool
	reportPath string
}

// Run starts a new scan of the target.
func Run(cfg Config) Report {
	s := &session{cfg: cfg}
	if err := s.run(); err != nil {
		return s.report(true, err)
	}
	return s.report(s.finished, nil)
}

// Collect reports on an existing scan of the target.
func Collect(cfg Config) Report {
	s := &session{cfg: cfg}
	return s.report(true, s.collect())
}

func (s *session) run() error {
	if err := s.open(); err != nil {
		return err
	}
	if err := s.ensureIdle(); err != nil {
		return err
	}
	if err := s.createAuthProfile(); err != nil {
		return err
	}
	if err := s.updateSettings(); err != nil {
		return err
	}
	scan, err := s.client.StartScan(s.siteUUID)
	if err != nil {
		return err
	}
	if s.scanID = scan.ID(); s.scanID == "" {
		return errors.New("the server did not return the ID of the started scan")
	}
	if s.cfg.NoWait {
		return nil
	}
	if err := s.waitForScan(); err != nil {
		return err
	}
	if s.cfg.ReportDir != "" {
		return s.saveReportFile()
	}
	return nil
}

func (s *session) collect() error {
	if err := s.open(); err != nil {
		return err
	}
	if err := s.selectScan(); err != nil {
		return err
	}
	if s.cfg.ReportDir != "" {
		return s.saveReportFile()
	}
	return nil
}

// open connects to the server and selects the target site.
func (s *session) open() error {
	for _, id := range []*string{
		&s.cfg.TargetUUID, &s.cfg.GroupUUID,
		&s.cfg.ScanProfile, &s.cfg.AuthProfile, &s.cfg.APISchema,
	} {
		if *id == "" || *id == Reset && (id == &s.cfg.AuthProfile || id == &s.cfg.APISchema) {
			continue
		}
		var err error
		if *id, err = api.ParseUUID(*id); err != nil {
			return err
		}
	}
	var err error
	if s.cfg.ScanID != "" && !api.IsScanNumber(s.cfg.ScanID) {
		if s.cfg.ScanID, err = api.ParseUUID(s.cfg.ScanID); err != nil {
			return err
		}
	}
	if s.client, err = api.New(s.cfg.ServerURL, s.cfg.Token, s.cfg.IgnoreSSL); err != nil {
		return err
	}
	if s.cfg.TargetUUID != "" {
		return s.selectSiteByUUID()
	}
	return s.selectSiteByURL()
}

func (s *session) selectGroup() error {
	groups, err := s.client.Groups()
	if err != nil {
		return err
	}
	var found []string
	for _, g := range groups {
		if g.Type == api.GroupTypeUser && (s.cfg.GroupUUID == "" || g.UUID == s.cfg.GroupUUID) {
			found = append(found, g.UUID)
		}
	}
	switch {
	case len(found) == 1:
		s.groupUUID = found[0]
		return nil
	case s.cfg.GroupUUID == "":
		return errors.New("the group UUID for site is required, use UI to create new group or choose existing one")
	default:
		return errors.New("the group with the UUID specified was not found, " +
			"use UI to create new or choose existing one")
	}
}

func (s *session) selectSiteByUUID() error {
	inGroup := ""
	if s.cfg.GroupUUID != "" {
		inGroup = " in the group"
		if err := s.selectGroup(); err != nil {
			return err
		}
	}
	sites, err := s.client.Sites()
	if err != nil {
		return err
	}
	for _, site := range sites {
		if site.UUID == s.cfg.TargetUUID && (s.cfg.GroupUUID == "" || site.Group.UUID == s.cfg.GroupUUID) {
			s.groupUUID = site.Group.UUID
			s.siteUUID = site.UUID
			return nil
		}
	}
	return fmt.Errorf("the site with the UUID specified was not found%s, "+
		"choose existing one via UI, use UI to create new one manually "+
		"or use --target-url option and --auto-create flag to do so automatically", inGroup)
}

func (s *session) selectSiteByURL() error {
	if err := s.selectGroup(); err != nil {
		return err
	}
	targetURL, err := normalizeURL(s.cfg.TargetURL)
	if err != nil {
		return err
	}
	sites, err := s.client.Sites()
	if err != nil {
		return err
	}
	for _, site := range sites {
		if site.URL == targetURL && site.Group.UUID == s.groupUUID {
			s.siteUUID = site.UUID
			return nil
		}
	}
	if !s.cfg.AutoCreate {
		return errors.New("the site with the URL specified was not found in the group, " +
			"use UI to create one manually, or use --auto-create flag to do so automatically")
	}
	site, err := s.client.AddSite(s.cfg.TargetURL, s.groupUUID)
	if err != nil {
		return err
	}
	s.siteUUID = site.UUID
	return nil
}

// selectScan picks the given scan or the last one.
func (s *session) selectScan() error {
	site, err := s.client.Site(s.siteUUID)
	if err != nil {
		return err
	}
	if site.LastScan == nil {
		return errors.New("this site has not yet been scanned")
	}
	scan := *site.LastScan
	id := scan.ID()
	if s.cfg.ScanID != "" && s.cfg.ScanID != id {
		if api.IsScanNumber(s.cfg.ScanID) != api.IsScanNumber(id) {
			return fmt.Errorf("this server has scan IDs like %q, got %q", id, s.cfg.ScanID)
		}
		id = s.cfg.ScanID
		if scan, err = s.client.Scan(s.siteUUID, id); err != nil {
			return err
		}
	}
	s.scanID = id
	s.finished = scan.Idle()
	return nil
}

func (s *session) ensureIdle() error {
	for stopped := false; ; time.Sleep(pollInterval) {
		site, err := s.client.Site(s.siteUUID)
		if err != nil {
			return err
		}
		if site.LastScan == nil || site.LastScan.Idle() {
			return nil
		}
		switch {
		case s.cfg.Previous == PreviousFail:
			return errors.New("the target is busy")
		case s.cfg.Previous == PreviousStop && !stopped:
			if err := s.client.StopScan(s.siteUUID); err != nil {
				return err
			}
			stopped = true
		}
	}
}

func (s *session) createAuthProfile() error {
	auth := s.cfg.AuthData
	if auth == nil {
		return nil
	}
	if auth.profileUUID == "" {
		group, err := s.client.Group(s.groupUUID)
		if err != nil {
			return err
		}
		body, err := auth.profileBody(s.groupUUID, group.Name, s.client.Legacy())
		if err != nil {
			return err
		}
		if auth.profileUUID, err = s.client.CreateAuthProfile(body); err != nil {
			return err
		}
	}
	s.cfg.AuthProfile = auth.profileUUID
	return nil
}

func (s *session) updateSettings() error {
	if s.cfg.ScanProfile == "" && s.cfg.AuthProfile == "" && s.cfg.APISchema == "" {
		return nil
	}
	current, err := s.client.SiteSettings(s.siteUUID)
	if err != nil {
		return err
	}
	profile := s.cfg.ScanProfile
	if profile == "" {
		profile = current.Profile.UUID
	}
	auth, authChanged := newSetting(current.Authentication, s.cfg.AuthProfile)
	schema, schemaChanged := newSetting(current.APIProfile, s.cfg.APISchema)
	if profile == current.Profile.UUID && !authChanged && !schemaChanged {
		return nil
	}
	return s.client.SetSiteSettings(s.siteUUID, api.NewSiteSettings{
		ProfileUUID:        profile,
		AuthenticationUUID: auth,
		APIProfileUUID:     schema,
	})
}

// newSetting applies an option to the current value of a setting that may be empty.
func newSetting(current *api.Ref, option string) (value *string, changed bool) {
	old := ""
	if current != nil {
		old = current.UUID
	}
	switch option {
	case "":
		return optional(old), false
	case Reset:
		return nil, old != ""
	}
	return &option, option != old
}

func (s *session) waitForScan() error {
	for ; ; time.Sleep(pollInterval) {
		scan, err := s.client.Scan(s.siteUUID, s.scanID)
		if err != nil {
			return err
		}
		if !scan.Idle() {
			continue
		}
		s.finished = true
		if scan.Status == api.ScanFinished && scan.ErrorReason == nil {
			return nil
		}
		reason := `scan status is "stopped"`
		if scan.ErrorReason != nil && *scan.ErrorReason != "" {
			reason = `the error reason is "` + *scan.ErrorReason + `"`
		}
		return fmt.Errorf("the scan did not succeed, %s, see UI for details: %s", reason, s.scanURL())
	}
}

func (s *session) scanURL() string {
	return s.uiURL("/sites/" + s.siteUUID + "/scans/" + s.scanID)
}

// uiURL resolves an absolute path against the server URL.
func (s *session) uiURL(path string) string {
	base, err := url.Parse(s.cfg.ServerURL)
	if err != nil {
		return path
	}
	return base.ResolveReference(&url.URL{Path: path}).String()
}
