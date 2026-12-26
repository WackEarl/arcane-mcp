package redact

import (
	"encoding/json"
	"regexp"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
)

const canary = "canary-key-0123456789"

func TestRedactText(t *testing.T) {
	t.Parallel()

	r := New([]string{canary, "x"}, nil)
	tests := []struct {
		name, in, want string
	}{
		{"env entry", `DB_PASSWORD=hunter2`, `DB_PASSWORD=***`},
		{"harmless entry", `PATH=/bin`, `PATH=/bin`},
		{"mixed case name", `My_Api_Key=abc`, `My_Api_Key=***`},
		{"quoted value", `SECRET_KEY="a b c" next=1`, `SECRET_KEY=*** next=1`},
		{"single quoted", `TOKEN='a b'`, `TOKEN=***`},
		{"env text", "A=1\nGITHUB_TOKEN=ghp_abc\nB=2", "A=1\nGITHUB_TOKEN=***\nB=2"},
		{"yaml mapping", "services:\n  db:\n    environment:\n      DB_PASSWORD: hunter2\n      PATH: /bin\n      - API_TOKEN: abc\n", "services:\n  db:\n    environment:\n      DB_PASSWORD: ***\n      PATH: /bin\n      - API_TOKEN: ***\n"},
		{"yaml key without value", "secrets:\n  - db_password\n", "secrets:\n  - db_password\n"},
		{"bearer", `Authorization: Bearer abc.def`, `Authorization: Bearer ***`},
		{"bearer lower", `got bearer abc.def-ghi=`, `got Bearer ***`},
		{"basic", `Authorization: Basic dXNlcjpwYXNzd29yZA==`, `Authorization: Basic ***`},
		{"loaded secret", `key was ` + canary + ` ok`, `key was *** ok`},
		{"short secret is not replaced", `x marks the spot`, `x marks the spot`},
		{"plain text", `hello-arcane-log`, `hello-arcane-log`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := r.Text(tt.in); got != tt.want {
				t.Errorf("Text(%q) = %q, want %q", tt.in, got, tt.want)
			}
		})
	}
}

func TestRedactJSON(t *testing.T) {
	t.Parallel()

	r := New([]string{canary}, nil)
	in := `{"Env":["DB_PASSWORD=hunter2","PATH=/bin"],"apiKey":"abc","Nested":{"clientSecret":"s","n":12345678901234567890,"ok":true,"x":null},` +
		`"list":[{"Token":"t","note":"Authorization: Bearer abc.def"}],"count":3,"tokens":{"a":"b"},"url":"http://h/?a=<b>","leak":"` + canary + `"}`
	got := r.JSON([]byte(in))

	var gotV, wantV any
	if err := json.Unmarshal(got, &gotV); err != nil {
		t.Fatalf("output is not JSON: %v\n%s", err, got)
	}
	want := `{"Env":["DB_PASSWORD=***","PATH=/bin"],"apiKey":"***","Nested":{"clientSecret":"***","n":12345678901234567890,"ok":true,"x":null},` +
		`"list":[{"Token":"***","note":"Authorization: Bearer ***"}],"count":3,"tokens":{"a":"b"},"url":"http://h/?a=<b>","leak":"***"}`
	if err := json.Unmarshal([]byte(want), &wantV); err != nil {
		t.Fatal(err)
	}
	if diff := cmp.Diff(wantV, gotV); diff != "" {
		t.Errorf("(-want +got):\n%s", diff)
	}
	if !strings.Contains(string(got), "12345678901234567890") {
		t.Errorf("a large number lost precision: %s", got)
	}
	if strings.Contains(string(got), "hunter2") || strings.Contains(string(got), "\n") || strings.Contains(string(got), `\u003c`) {
		t.Errorf("output = %s", got)
	}
}

func TestRedactJSONNotJSON(t *testing.T) {
	t.Parallel()

	r := New(nil, nil)
	for in, want := range map[string]string{
		"PASSWORD=x\nline": "PASSWORD=***\nline",
		`{"a":1} trailing`: `{"a":1} trailing`,
		`{"a":`:            `{"a":`,
		``:                 ``,
	} {
		if got := string(r.JSON([]byte(in))); got != want {
			t.Errorf("JSON(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestRedactExtraPatterns(t *testing.T) {
	t.Parallel()

	r := New(nil, []*regexp.Regexp{regexp.MustCompile(`corp-\d+`)})
	if got, want := r.Text("id corp-4711 end"), "id *** end"; got != want {
		t.Errorf("got %q, want %q", got, want)
	}
}

func TestRedactLongestSecretFirst(t *testing.T) {
	t.Parallel()

	r := New([]string{"abcd", "abcdefgh"}, nil)
	if got, want := r.Text("abcdefgh abcd"), "*** ***"; got != want {
		t.Errorf("got %q, want %q", got, want)
	}
}

func FuzzRedact(f *testing.F) {
	for _, s := range []string{
		``, `DB_PASSWORD=hunter2`, `{"apiKey":"abc"}`, `Authorization: Bearer a.b`,
		`["A=1",{"token":"x"}]`, `"`, `{"a":{`, `PASSWORD="unterminated`,
		`DB_PASS=a JWT_KEY: b`, `redis://:pw@h`, `--requirepass hunter2 --password=x`,
		`{"Cmd":["--requirepass","x"],"x-api-key":"k"}`, `--token "`, `a://u:@h`, `=`, `- :`,
	} {
		f.Add(s)
	}
	r := New([]string{"canary-secret-xyz"}, nil)
	f.Fuzz(func(t *testing.T, s string) {
		for _, in := range []string{s, s + "canary-secret-xyz" + s, `{"k":"` + strings.NewReplacer(`\`, ``, `"`, ``).Replace(s) + `canary-secret-xyz"}`} {
			if out := r.Text(in); strings.Contains(out, "canary-secret-xyz") {
				t.Fatalf("Text leaked the secret: %q -> %q", in, out)
			}
			out := r.JSON([]byte(in))
			if strings.Contains(string(out), "canary-secret-xyz") {
				t.Fatalf("JSON leaked the secret: %q -> %q", in, out)
			}
			if json.Valid([]byte(in)) && !json.Valid(out) {
				t.Fatalf("valid JSON %q became invalid: %q", in, out)
			}
		}
	})
}
