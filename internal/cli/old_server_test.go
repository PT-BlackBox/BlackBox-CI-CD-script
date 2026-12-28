package cli

import (
	"bytes"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// oldServer has the API of 2.8, or of 3.0 if v3 is set: scans have numbers instead of UUIDs.
// Release 2.8 also wraps answers into {"ok", "data"}, sends enums in upper case and has other paths.
type oldServer struct {
	v3    bool
	posts []string
}

func (f *oldServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/" {
		return
	}
	if r.Method == http.MethodPost {
		body, _ := io.ReadAll(r.Body)
		f.posts = append(f.posts, strings.TrimSpace(r.URL.Path+" "+string(body)))
	}
	paging := `"hasNextPage":%t`
	reports, profiles := "/app/reports/v1", "/authprofiles"
	if f.v3 {
		paging = `"totalCount":2`
		reports, profiles = "/app/api/v1/reports", "/auth-profiles"
	}
	const scans = "/sites/" + site + "/scans"
	siteJSON := fmt.Sprintf(`{"uuid":%q,"name":"n","url":%q,"group":{"uuid":%q},"lastScan":{"id":7,"status":"FINISHED"}}`,
		site, siteU, group)
	answers := map[string]string{
		"/groups":                      fmt.Sprintf(`[{"uuid":%q,"type":"USER"}]`, group),
		"/groups/" + group:             `{"name":"g"}`,
		"/sites":                       "[" + siteJSON + "]",
		"/sites/" + site:               siteJSON,
		"/sites/" + site + "/start":    `{"id":8,"status":"CREATED"}`,
		"/sites/" + site + "/settings": fmt.Sprintf(`{"profile":{"uuid":%q}}`, prof),
		scans + "/7":                   `{"id":7,"status":"FINISHED","score":9}`,
		scans + "/8":                   `{"id":8,"status":"FINISHED","score":5}`,
		scans + "/8/shared":            `{"uuid":"link"}`,
		scans + "/7/vulnerabilities":   `[]`,
		scans + "/8/vulnerabilities":   `[{"issueType":"issue","severity":"low","groupTitle":"t","count":2,"requestKey":"k"}]`,
		profiles:                       fmt.Sprintf(`{"uuid":%q}`, auth),
	}
	if r.URL.Path == reports+"/html/"+site+"/8" {
		_, _ = fmt.Fprint(w, "<html>")
		return
	}
	path := strings.TrimPrefix(r.URL.Path, "/app/api/v1")
	answer, ok := answers[path]
	if path == scans+"/8/vulnerabilities/issue/k/low" {
		page := r.URL.Query().Get("page")
		if !f.v3 {
			paging = fmt.Sprintf(paging, page == "1")
		}
		answer, ok = fmt.Sprintf(`{"items":[{"urlFull":"http://b/%s"}],"currentPage":%s,%s}`, page, page, paging), true
	}
	if f.v3 {
		answer = strings.NewReplacer("USER", "user", "FINISHED", "finished", "CREATED", "created").Replace(answer)
	} else {
		answer = `{"ok":true,"data":` + answer + `}`
	}
	if !ok {
		w.WriteHeader(http.StatusNotFound)
		answer = `{"ok":false,"error":{"code":"NOT_FOUND"}}`
	}
	_, _ = fmt.Fprint(w, answer)
}

func runOld(t *testing.T, v3 bool, stdin string, args ...string) result {
	t.Helper()
	f := &oldServer{v3: v3}
	srv := httptest.NewServer(f)
	defer srv.Close()
	t.Setenv("BLACKBOX_URL", srv.URL)
	t.Setenv("BLACKBOX_API_TOKEN", "token")
	var stdout, stderr bytes.Buffer
	code := Run(append([]string{"--target-url", siteU}, args...), strings.NewReader(stdin), &stdout, &stderr)
	return result{code, strings.ReplaceAll(stdout.String(), srv.URL, "SERVER"), stderr.String(), f.posts}
}

func TestOldServers(t *testing.T) {
	const (
		api     = "/app/api/v1"
		newAuth = api + settings + `{"profileUUID":"` + prof + `","authenticationUUID":"` + auth + `","apiProfileUUID":null}`
		tail    = `"groupUUID":"` + group + `","httpBasic":{"password":"p",%s"username":"u"},"name":"g","type":"HTTP_BASIC"}`
	)
	for name, c := range map[string]struct {
		v3    bool
		posts []string
	}{
		"2.8": {false, []string{
			api + "/authprofiles {" + fmt.Sprintf(tail, ""), newAuth, api + start,
			api + "/sites/" + site + "/scans/8/shared",
		}},
		"3.0": {true, []string{
			api + "/auth-profiles {" + fmt.Sprintf(tail, `"testString":null,`), newAuth, api + start,
			api + "/sites/" + site + "/scans/8/shared {}",
		}},
	} {
		t.Run(name, func(t *testing.T) {
			r := runOld(t, c.v3, "TYPE=httpBasic\nUSERNAME=u\nPASSWORD=p",
				"--auth-data", "-", "--shared-link", "--report-dir", t.TempDir())
			r.check(t, exitOK, `"url":"SERVER/sites/`+site+`/scans/8","scan_status":"finished","score":5,"sharedLink":"SERVER/shared/link"`, c.posts...)
			r.check(t, exitOK, `"vulns":[{"url":"http://b/1"},{"url":"http://b/2"}]`, c.posts...)

			runOld(t, c.v3, "", "--results-only").check(t, exitOK, `"score":9`)
			runOld(t, c.v3, "", "--scan-id", "8").check(t, exitOK, `"score":5`)
			runOld(t, c.v3, "", "--scan-id", "99").check(t, exitError, "the specified scan was not found")
			runOld(t, c.v3, "", "--scan-id", added).check(t, exitError, `this server has scan IDs like \"7\"`)
		})
	}
	run(t, fakeServer{lastScan: "finished"}, "", "--target-url", siteU, "--scan-id", "7").
		check(t, exitError, `"url":null`)
}
