package cli

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const (
	group = "ee2e5f90-c9ee-454e-a4db-123463d29851"
	site  = "ccb7de77-ff51-464d-bf25-7ebcfe0403d6"
	first = "aaaaaaaa-3d56-46e6-9826-b53df8e0ff9f" // last scan before the run
	added = "d1b06ccb-3d56-46e6-9826-b53df8e0ff9f" // scan started by the run
	prof  = "11111111-3d56-46e6-9826-b53df8e0ff9f"
	auth  = "22222222-3d56-46e6-9826-b53df8e0ff9f"
	siteU = "http://staging.example.com/"
)

// fakeServer is a BlackBox server with one group and one site.
type fakeServer struct {
	lastScan string // status of the last scan, empty if there is none
	newScan  string // JSON fields of the started scan
	deny     string // calls with this path suffix fail
	marks    bool   // the "sqli" issue is a fixed false positive, the second "tls" one is fixed
	posts    []string
}

func (f *fakeServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/" {
		return
	}
	path, ok := strings.CutPrefix(r.URL.EscapedPath(), "/app/api/v1")
	if !ok || r.Header.Get("Authorization") != "Basic token" {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	if f.deny != "" && strings.HasSuffix(path, f.deny) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusForbidden)
		_, _ = fmt.Fprint(w, `{"detail":"denied"}`)
		return
	}
	if r.Method == http.MethodPost {
		body, _ := io.ReadAll(r.Body)
		f.posts = append(f.posts, strings.TrimSpace(path+" "+string(body)))
	}
	last := "null"
	if f.lastScan != "" {
		last = fmt.Sprintf(`{"uuid":%q,"status":%q}`, first, f.lastScan)
	}
	siteJSON := fmt.Sprintf(`{"uuid":%q,"name":"staging.example.com","url":%q,"group":{"uuid":%q},"lastScan":%s}`,
		site, siteU, group, last)

	answers := map[string]string{
		"/groups":                              fmt.Sprintf(`[{"uuid":%q,"type":"user"},{"uuid":"p","type":"personal"}]`, group),
		"/groups/" + group:                     `{"name":"My group"}`,
		"/sites":                               "[" + siteJSON + "]",
		"/sites/add":                           siteJSON,
		"/sites/" + site:                       siteJSON,
		"/sites/" + site + "/stop":             "",
		"/sites/" + site + "/start":            fmt.Sprintf(`{"uuid":%q,"status":"created"}`, added),
		"/sites/" + site + "/settings":         fmt.Sprintf(`{"profile":{"uuid":%q},"authentication":{"uuid":%q}}`, prof, auth),
		"/scans/" + first:                      fmt.Sprintf(`{"uuid":%q,"status":"finished","score":9}`, first),
		"/scans/" + added:                      fmt.Sprintf(`{"uuid":%q,%s}`, added, f.newScan),
		"/scans/" + added + "/shared":          `{"uuid":"dee4Lyx"}`,
		"/scans/" + first + "/vulnerabilities": `[]`,
		"/scans/" + added + "/vulnerabilities": `[
			{"issueType":"issue","severity":"high","categoryLocaleKey":"injection","groupTitle":"sqli","count":1,"vulnerability":{"urlFull":"http://a/?x=1&y"}},
			{"issueType":"issue","severity":"low","categoryLocaleKey":"cryptography","groupTitle":"tls","count":2,"requestKey":"a/b c"},
			{"issueType":"cve","severity":"high","categoryLocaleKey":"cve","groupTitle":"Apache","count":1,"vulnerability":{"cveId":"CVE-1","cvssVector":"V"}},
			{"issueType":"trending","severity":"high","categoryLocaleKey":"trending","groupTitle":"t","count":2,"requestKey":"t"},
			{"issueType":"apps","severity":"info","categoryLocaleKey":"tech_info","groupTitle":"apps","count":1,"vulnerability":{"apps":[]}}]`,
		"/reports/html/" + added: "<html>",
		"/auth-profiles":         fmt.Sprintf(`{"uuid":%q}`, first),
	}
	answer, ok := answers[path]
	if path == "/scans/"+added+"/vulnerabilities/issue/a%2Fb%20c/low" {
		page := r.URL.Query().Get("page")
		answer, ok = fmt.Sprintf(`{"items":[{"urlFull":"http://b/%s"}],"currentPage":%s,"totalCount":2}`, page, page), true
	}
	if path == "/scans/"+added+"/vulnerabilities/trending/t/high" {
		answer, ok = `{"items":[{"urlFull":"http://t/"}],"currentPage":1,"totalCount":1}`, true
	}
	if f.marks {
		answer = strings.NewReplacer(
			`"urlFull":"http://a/?x=1&y"`, `"urlFull":"http://a/?x=1&y","falsePositive":true,"fixed":true`,
			`"urlFull":"http://b/1"`, `"urlFull":"http://b/1","falsePositive":false,"fixed":false`,
			`"urlFull":"http://b/2"`, `"urlFull":"http://b/2","falsePositive":false,"fixed":true`,
		).Replace(answer)
	}
	if strings.HasSuffix(path, "/stop") {
		f.lastScan = "stopped"
	}
	if !ok {
		w.WriteHeader(http.StatusNotFound)
	}
	_, _ = fmt.Fprint(w, answer)
}

type result struct {
	code           int
	stdout, stderr string
	posts          []string
}

func run(t *testing.T, f fakeServer, stdin string, args ...string) result {
	t.Helper()
	targetPause = 0
	if f.newScan == "" {
		f.newScan = `"status":"finished","score":3.5`
	}
	srv := httptest.NewServer(&f)
	defer srv.Close()
	t.Setenv("BLACKBOX_URL", srv.URL)
	t.Setenv("BLACKBOX_API_TOKEN", "token")
	var stdout, stderr bytes.Buffer
	code := Run(args, strings.NewReader(stdin), &stdout, &stderr)
	return result{code, strings.ReplaceAll(stdout.String(), srv.URL, "SERVER"), stderr.String(), f.posts}
}

func (r result) check(t *testing.T, code int, stdout string, posts ...string) {
	t.Helper()
	if r.code != code {
		t.Errorf("exit code %d, want %d; stderr:\n%s", r.code, code, r.stderr)
	}
	if !strings.Contains(r.stdout, stdout) {
		t.Errorf("stdout:\n%s\nwant:\n%s", r.stdout, stdout)
	}
	if strings.Join(r.posts, "\n") != strings.Join(posts, "\n") {
		t.Errorf("posts:\n%s\nwant:\n%s", strings.Join(r.posts, "\n"), strings.Join(posts, "\n"))
	}
}

const (
	start    = "/sites/" + site + "/start"
	settings = "/sites/" + site + "/settings "
)

func TestScan(t *testing.T) {
	run(t, fakeServer{}, "", "--target-url", siteU, "--shared-link").check(t, exitOK,
		`{"target_url":"http://staging.example.com/","target_uuid":"`+site+`",`+
			`"url":"SERVER/sites/`+site+`/scans/`+added+`","scan_status":"finished","score":3.5,`+
			`"sharedLink":"SERVER/shared/dee4Lyx","report_path":null,"vulns":{"issue_groups":[`+
			`{"severity":"high","category":"injection","group_title":"sqli","vulns":[{"url":"http://a/?x=1&y"}]},`+
			`{"severity":"low","category":"cryptography","group_title":"tls","vulns":[{"url":"http://b/1"},{"url":"http://b/2"}]}],`+
			`"error_page_groups":[],"cve_groups":[{"category":"cve","group_title":"Apache","vulns":[{"cve_id":"CVE-1","vector":"V"}]}],`+
			`"trending_groups":[{"severity":"high","category":"trending","group_title":"t","vulns":[{"url":"http://t/"}]}]},`+
			`"errors":null}`+"\n",
		start, "/scans/"+added+"/shared {}")
}

func TestScanOutcomes(t *testing.T) {
	target := []string{"--target-uuid", site}
	for _, c := range []struct {
		name   string
		server fakeServer
		args   []string
		code   int
		stdout string
		posts  []string
	}{
		{"low score", fakeServer{}, []string{"--fail-under-score", "3.6"}, exitLowScore, `"score":3.5`, []string{start}},
		{"enough score", fakeServer{}, []string{"--fail-under-score", "3.5"}, exitOK, `"score":3.5`, []string{start}},
		{"no wait", fakeServer{newScan: `"status":"started"`}, []string{"--no-wait"}, exitOK,
			`"scan_status":"in_progress","score":null,"sharedLink":null,"report_path":null,"vulns":null`, []string{start}},
		{"scan failed", fakeServer{newScan: `"status":"finished","errorReason":"boom","score":2`}, nil, exitError,
			`the error reason is \"boom\"`, []string{start}},
		{"scan stopped", fakeServer{newScan: `"status":"stopped"`}, nil, exitError, `scan status is \"stopped\"`, []string{start}},
		{"busy", fakeServer{lastScan: "started"}, nil, exitError, `the target is busy`, nil},
		{"stop previous", fakeServer{lastScan: "started"}, []string{"--previous", "stop"}, exitOK, `"errors":null`,
			[]string{"/sites/" + site + "/stop", start}},
		{"API error", fakeServer{deny: "/start"}, nil, exitError,
			`"errors":[{"short_info":"BlackBox API call failed","message":"HTTP 403","json":{"detail":"denied"}}]`, nil},
		{"error while reporting", fakeServer{deny: added + "/vulnerabilities"}, nil, exitError, `"score":3.5`, []string{start}},
		{"same settings", fakeServer{}, []string{"--scan-profile", prof, "--auth-profile", auth}, exitOK, "", []string{start}},
		{"new settings", fakeServer{}, []string{"--scan-profile", first}, exitOK, "", []string{
			settings + `{"profileUUID":"` + first + `","authenticationUUID":"` + auth + `","apiProfileUUID":null}`, start}},
		{"reset auth", fakeServer{}, []string{"--auth-profile", "RESET", "--api-schema", "RESET"}, exitOK, "", []string{
			settings + `{"profileUUID":"` + prof + `","authenticationUUID":null,"apiProfileUUID":null}`, start}},
		{"bad UUID", fakeServer{}, []string{"--scan-profile", "x"}, exitError, `invalid UUID \"x\"`, nil},
		{"last results", fakeServer{lastScan: "finished"}, []string{"--results-only"}, exitOK, `"score":9`, nil},
		{"no results", fakeServer{}, []string{"--results-only"}, exitError, `has not yet been scanned`, nil},
		{"results by scan", fakeServer{lastScan: "finished"}, []string{"--scan-id", added, "--no-wait"}, exitOK, `"score":3.5`, nil},
		{"unknown scan", fakeServer{lastScan: "finished"}, []string{"--scan-uuid", prof}, exitError,
			`the specified scan was not found`, nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			run(t, c.server, "", append(target, c.args...)...).check(t, c.code, c.stdout, c.posts...)
		})
	}
}

func TestVulnStatus(t *testing.T) {
	const (
		sqli  = `{"severity":"high","category":"injection","group_title":"sqli","vulns":[{"url":"http://a/?x=1&y"}]}`
		cve   = `"cve_groups":[{"category":"cve",`
		noCVE = `"error_page_groups":[],"cve_groups":[],"trending_groups":[]}`
	)
	tls := func(urls string) string {
		return `{"severity":"low","category":"cryptography","group_title":"tls","vulns":[` + urls + `]}`
	}
	for _, c := range []struct{ status, stdout string }{
		{"", `"issue_groups":[` + sqli + `,` + tls(`{"url":"http://b/1"},{"url":"http://b/2"}`) + `],"error_page_groups":[],` + cve},
		{"open", `"issue_groups":[` + tls(`{"url":"http://b/1"}`) + `],"error_page_groups":[],` + cve},
		{"fixed", `"issue_groups":[` + tls(`{"url":"http://b/2"}`) + `],` + noCVE},
		{"false_positive", `"issue_groups":[` + sqli + `],` + noCVE},
		{"Fixed, FALSE_POSITIVE", `"issue_groups":[` + sqli + `,` + tls(`{"url":"http://b/2"}`) + `],` + noCVE},
	} {
		t.Run(c.status, func(t *testing.T) {
			run(t, fakeServer{marks: true}, "", "--target-url", siteU, "--vuln-status", c.status).
				check(t, exitOK, c.stdout, start)
		})
	}
}

func TestSiteNotFound(t *testing.T) {
	run(t, fakeServer{}, "", "--target-url", "new.example.com").check(t, exitError, "was not found in the group")
	run(t, fakeServer{}, "", "--target-url", "new.example.com", "--auto-create").check(t, exitOK, "",
		`/sites/add {"groupUUID":"`+group+`","url":"new.example.com"}`, start)
	run(t, fakeServer{}, "", "--target-uuid", prof).check(t, exitError, "site with the UUID specified was not found")
	run(t, fakeServer{}, "", "--target-url", siteU, "--group-uuid", prof).check(t, exitError, "group with the UUID specified was not found")
}

func TestTargetFile(t *testing.T) {
	authFile := filepath.Join(t.TempDir(), "auth")
	if err := os.WriteFile(authFile, []byte("TYPE=bearer\nSUCCESS_URL=s"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("AUTH_TOKEN", "secret")
	newAuth := settings + `{"profileUUID":"` + prof + `","authenticationUUID":"` + first + `","apiProfileUUID":null}`
	list := "http://staging.example.com\r\n\nhttp://staging.example.com\nHTTP://staging.example.com/\nhttp://none\n"

	r := run(t, fakeServer{}, list, "--target-file", "-", "--auth-data", authFile, "--fail-under-score", "9")
	r.check(t, exitError, "", `/auth-profiles {"bearer":{"successString":null,"successUrl":"s","token":"secret"},`+
		`"groupUUID":"`+group+`","name":"My group","type":"BEARER"}`, newAuth, start, newAuth, start)
	var reports []map[string]any
	if err := json.Unmarshal([]byte(r.stdout), &reports); err != nil || len(reports) != 3 {
		t.Fatalf("got %d reports, %v", len(reports), err)
	}
	if !strings.Contains(r.stderr, "repeated in list 2 times") || strings.Contains(r.stderr, "secret") {
		t.Errorf("stderr:\n%s", r.stderr)
	}
	run(t, fakeServer{}, "\n", "--target-file", "-").check(t, exitOK, "[]\n")
}

func TestReportFile(t *testing.T) {
	dir := t.TempDir()
	run(t, fakeServer{}, "", "--target-url", siteU, "--report-dir", dir, "--report-template", "OWASP").
		check(t, exitOK, `staging_example_com.owasp_ru.html"`, start)
	files, _ := os.ReadDir(dir)
	if len(files) != 1 {
		t.Fatalf("got %d files", len(files))
	}
	if data, _ := os.ReadFile(filepath.Join(dir, files[0].Name())); string(data) != "<html>" {
		t.Errorf("got %q", data)
	}
	run(t, fakeServer{lastScan: "started"}, "", "--target-url", siteU, "--report-dir", dir, "--results-only").
		check(t, exitError, "scan must be finished or stopped")
}

func TestUsageErrors(t *testing.T) {
	for _, args := range [][]string{
		{},
		{"--target-url", ""},
		{"--target-url", "a", "--target-uuid", site},
		{"--target-uuid", site, "--auto-create"},
		{"--target-url", "a", "--no-wait", "--report-dir", "."},
		{"--target-url", "a", "--report-dir", "/no/such/dir"},
		{"--target-url", "a", "--auth-profile", auth, "--auth-data", "-"},
		{"--target-url", "a", "--fail-under-score", "11"},
		{"--target-url", "a", "--fail-under-score", "NaN"},
		{"--target-url", "a", "--previous", "x"},
		{"--target-url", "a", "--report-template", "x"},
		{"--target-url", "a", "--report-locale", "x"},
		{"--target-url", "a", "--vuln-status", "x"},
		{"--target-url", "a", "--vuln-status", "open,"},
		{"--target-url", "a", "--unknown"},
		{"--target-url", "a", "extra"},
		{"--target-file", "/no/such/file"},
	} {
		if r := run(t, fakeServer{}, "", args...); r.code != exitUsage || r.stdout != "" {
			t.Errorf("%q: exit code %d, stdout %q", args, r.code, r.stdout)
		}
	}
	if r := run(t, fakeServer{}, "", "--help"); r.code != exitOK || !strings.HasPrefix(r.stdout, "Usage:") {
		t.Errorf("--help: exit code %d", r.code)
	}
}

func TestEnv(t *testing.T) {
	t.Setenv("TARGET_URL", siteU)
	t.Setenv("SCAN_PROFILE", first)
	t.Setenv("IGNORE_SSL", "Yes")
	run(t, fakeServer{}, "", "--scan-profile", prof, "--target-url", "").check(t, exitOK, "", start)
	t.Setenv("IGNORE_SSL", "maybe")
	run(t, fakeServer{}, "").check(t, exitUsage, "")
}
