package scan

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestNormalizeURL(t *testing.T) {
	for in, want := range map[string]string{
		"example.com":                     "https://example.com/",
		"HTTP://Example.com":              "http://example.com/",
		"http://example.com:80/A/b?q=1#f": "http://example.com/A/b?q=1#f",
		"https://example.com:443":         "https://example.com/",
		"https://example.com:8443/?#":     "https://example.com:8443/",
		"example.com:80":                  "http://example.com/",
		"HTTPS://example.com:443":         "https://example.com/",
		"https://example.com?q=1":         "https://example.com/?q=1",
		"example.com:81":                  "",
		"ftp://example.com":               "",
		"http://user@example.com":         "",
		"http://example.com/with space":   "",
		"":                                "",
	} {
		got, err := normalizeURL(in)
		if got != want || (err != nil) != (want == "") {
			t.Errorf("normalizeURL(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
}

func TestReportFileName(t *testing.T) {
	now := time.Date(2023, 8, 25, 21, 23, 39, 0, time.FixedZone("", 3*3600))
	for _, c := range [][4]string{
		{"html", "ru", "html", "20230825_182339_Сайт_example_com.ru.html"},
		{"owasp", "en", "html", "20230825_182339_Сайт_example_com.owasp_en.html"},
		{"sarif", "en", "sarif", "20230825_182339_Сайт_example_com.en.sarif"},
	} {
		if got := reportFileName(now, "Сайт: example.com/", c[0], c[1], c[2]); got != c[3] {
			t.Errorf("got %q, want %q", got, c[3])
		}
	}
}

func TestAuthProfileBody(t *testing.T) {
	for _, c := range []struct{ name, file, want, err string }{
		{"basic", "type = httpBasic\nUSERNAME=u\nPASSWORD=a=b\n\n",
			`{"groupUUID":"G","httpBasic":{"password":"a=b","testString":null,"username":"u"},"name":"N","type":"HTTP_BASIC"}`, ""},
		{"cookie", "TYPE=rawCookie\nCOOKIES=a=1;b=2;\nSUCCESS_URL=s\nREGEXP_OF_SUCCESS=r",
			`{"groupUUID":"G","name":"N","rawCookie":{"cookies":["a=1","b=2"],"regexpOfSuccess":"r","successUrl":"s"},"type":"RAW_COOKIE"}`, ""},
		{"no type", "TOKEN=t", "", "authentication type should be provided"},
		{"unknown type", "TYPE=Bearer", "", "unknown authentication type"},
		{"missing", "TYPE=bearer\nTOKEN=t", "", "token and success url"},
		{"extra", "TYPE=bearer\nTOKEN=t\nSUCCESS_URL=s\nPLACE=p\nNAME=n", "", "auth type: NAME, PLACE"},
		{"place", "TYPE=apiKey\nPLACE=x\nNAME=n\nVALUE=v\nSUCCESS_URL=s", "", "place can be one of"},
	} {
		t.Run(c.name, func(t *testing.T) {
			auth, err := ReadAuthData(strings.NewReader(c.file))
			if err != nil {
				t.Fatal(err)
			}
			body, err := auth.profileBody("G", "N", false)
			if c.err != "" {
				if err == nil || !strings.Contains(err.Error(), c.err) {
					t.Fatalf("got error %v, want %q", err, c.err)
				}
				return
			}
			if got, _ := json.Marshal(body); err != nil || string(got) != c.want {
				t.Fatalf("got %s, %v", got, err)
			}
		})
	}
}

func TestAuthDataEnv(t *testing.T) {
	t.Setenv("AUTH_PASSWORD", "env")
	t.Setenv("AUTH_TOKEN", "env")
	auth, err := ReadAuthData(strings.NewReader("TOKEN=file"))
	if err != nil || auth.values["PASSWORD"] != "env" || auth.values["TOKEN"] != "file" {
		t.Fatalf("got %v, %v", auth, err)
	}
}
