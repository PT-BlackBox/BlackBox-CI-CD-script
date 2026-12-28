package scan

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"slices"
	"strings"
)

// AuthData describes an authentication profile to create.
// The profile is created on first use and shared by all targets.
type AuthData struct {
	values      map[string]string
	profileUUID string
}

// ReadAuthData parses KEY=VALUE lines and takes missing secrets from the environment.
// It returns nil if there is no data at all.
func ReadAuthData(r io.Reader) (*AuthData, error) {
	values := map[string]string{}
	lines := bufio.NewScanner(r)
	for lines.Scan() {
		if line := strings.TrimSpace(lines.Text()); line != "" {
			key, value, _ := strings.Cut(line, "=")
			values[strings.ToUpper(strings.TrimSpace(key))] = strings.TrimSpace(value)
		}
	}
	if err := lines.Err(); err != nil {
		return nil, err
	}
	for key, env := range map[string]string{
		"PASSWORD": "AUTH_PASSWORD",
		"TOKEN":    "AUTH_TOKEN",
		"VALUE":    "AUTH_API_KEY_VALUE",
	} {
		if _, ok := values[key]; !ok && os.Getenv(env) != "" {
			values[key] = os.Getenv(env)
		}
	}
	if len(values) == 0 {
		return nil, nil
	}
	return &AuthData{values: values}, nil
}

type authField struct {
	key      string // key in the auth data file
	json     string // field of the API schema
	optional bool
	since3   bool // unknown to servers 2.x
}

type authType struct {
	apiType string // value of "type" in the API
	missing string // error for missing required fields
	fields  []authField
}

// Auth types by the TYPE value, which is also the API field that holds the data.
var authTypes = map[string]authType{
	"httpBasic": {"HTTP_BASIC", "username and password should be provided", []authField{
		{"USERNAME", "username", false, false},
		{"PASSWORD", "password", false, false},
		{"TEST_STRING", "testString", true, true},
	}},
	"htmlAutoForm": {"HTML_AUTO_FORM", "username, password, form url and success string should be provided", []authField{
		{"USERNAME", "username", false, false},
		{"PASSWORD", "password", false, false},
		{"FORM_URL", "formUrl", false, false},
		{"SUCCESS_STRING", "successString", false, false},
		{"SUCCESS_URL", "successUrl", true, true},
	}},
	"htmlFormBased": {"HTML_FORM_BASED", "form url, form xpath, username field, username value, password field, " +
		"password value and regexp of success string should be provided", []authField{
		{"FORM_URL", "formUrl", false, false},
		{"FORM_X_PATH", "formXPath", false, false},
		{"USERNAME_FIELD", "usernameField", false, false},
		{"USERNAME", "usernameValue", false, false},
		{"PASSWORD_FIELD", "passwordField", false, false},
		{"PASSWORD", "passwordValue", false, false},
		{"REGEXP_OF_SUCCESS", "regexpOfSuccess", false, false},
		{"SUBMIT_VALUE", "submitValue", true, false},
		{"SUCCESS_URL", "successUrl", true, true},
	}},
	"rawCookie": {"RAW_COOKIE", "cookies, success url and regexp of success should be provided", []authField{
		{"COOKIES", "cookies", false, false},
		{"SUCCESS_URL", "successUrl", false, false},
		{"REGEXP_OF_SUCCESS", "regexpOfSuccess", false, false},
	}},
	"apiKey": {"API_KEY", "place, name, value and success url should be provided", []authField{
		{"PLACE", "place", false, false},
		{"NAME", "name", false, false},
		{"VALUE", "value", false, false},
		{"SUCCESS_URL", "successUrl", false, false},
		{"SUCCESS_STRING", "successString", true, false},
	}},
	"bearer": {"BEARER", "token and success url should be provided", []authField{
		{"TOKEN", "token", false, false},
		{"SUCCESS_URL", "successUrl", false, false},
		{"SUCCESS_STRING", "successString", true, false},
	}},
}

// profileBody builds the API request that creates the profile.
func (a *AuthData) profileBody(groupUUID, name string, legacy bool) (map[string]any, error) {
	rest := maps.Clone(a.values)
	typeName := rest["TYPE"]
	delete(rest, "TYPE")
	if typeName == "" {
		return nil, errors.New("authentication type should be provided")
	}
	t, ok := authTypes[typeName]
	if !ok {
		return nil, errors.New("unknown authentication type")
	}

	data := map[string]any{}
	for _, f := range t.fields {
		value, ok := rest[f.key]
		delete(rest, f.key)
		switch {
		case !f.optional && value == "":
			return nil, errors.New(t.missing)
		case !ok && f.since3 && legacy:
			// leave it out
		case !ok:
			data[f.json] = nil
		case f.key == "COOKIES":
			data[f.json] = strings.Split(strings.TrimRight(value, ";"), ";")
		default:
			data[f.json] = value
		}
	}
	if place, ok := data["place"]; ok && place != "COOKIE" && place != "HEADER" && place != "QUERY" {
		return nil, errors.New("place can be one of: COOKIE, HEADER, QUERY")
	}
	if len(rest) > 0 {
		return nil, fmt.Errorf("following fields unsupported for this auth type: %s",
			strings.Join(slices.Sorted(maps.Keys(rest)), ", "))
	}
	return map[string]any{"groupUUID": groupUUID, "name": name, "type": t.apiType, typeName: data}, nil
}
