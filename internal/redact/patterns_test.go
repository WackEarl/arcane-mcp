package redact

import (
	"encoding/json"
	"testing"

	"github.com/google/go-cmp/cmp"
)

type pair struct{ name, in, want string }

func keep(name, in string) pair { return pair{name, in, in} }

func runText(t *testing.T, pairs []pair) {
	t.Helper()
	r := New(nil, nil)
	for _, p := range pairs {
		t.Run(p.name, func(t *testing.T) {
			t.Parallel()
			if got := r.Text(p.in); got != p.want {
				t.Errorf("Text(%q) = %q, want %q", p.in, got, p.want)
			}
			// Masking twice changes nothing.
			if got := r.Text(p.want); got != p.want {
				t.Errorf("Text(%q) = %q, want it unchanged", p.want, got)
			}
		})
	}
}

func TestRedactNames(t *testing.T) {
	t.Parallel()

	runText(t, []pair{
		{"db pass", "DB_PASS=hunter2", "DB_PASS=***"},
		{"jwt key", "JWT_KEY=abc123", "JWT_KEY=***"},
		{"smtp pwd", "SMTP_PWD=xyz", "SMTP_PWD=***"},
		{"pw alone", "PW=xyz", "PW=***"},
		{"dash pass", "db-pass=xyz", "db-pass=***"},
		{"dot key", "signing.key=abc", "signing.key=***"},
		{"x-api-key yaml", "x-api-key: abcd1234", "x-api-key: ***"},
		{"yaml pass", "  DB_PASS: hunter2", "  DB_PASS: ***"},
		{"yaml list", "  - SMTP_PWD: hunter2", "  - SMTP_PWD: ***"},
		{"name after harmless assignment", "opts=DB_PASS=hunter2", "opts=DB_PASS=***"},
		{"query string", "http://h/x?a=1&password=hunter2", "http://h/x?a=1&password=***"},
		keep("path", "PATH=/bin"),
		keep("keyboard", "KEYBOARD_LAYOUT=de"),
		keep("bypass", "BYPASS=1"),
		keep("monkey", "MONKEY=1"),
		keep("compass", "COMPASS=north"),
		keep("passenger", "PASSENGER=1"),
		keep("passthrough", "PASSTHROUGH=1"),
		keep("yaml authorization is for the bearer rule", "authorization: none"),
		keep("known-limit/KEY", "KEY=abc"),
		keep("known-limit/AWS_ACCESS_KEY_ID", "AWS_ACCESS_KEY_ID=AKIA1"),
		keep("known-limit/AUTH", "AUTH=abc"),
		keep("known-limit/DB_CREDS", "DB_CREDS=abc"),
	})
}

func TestRedactURLUserinfo(t *testing.T) {
	t.Parallel()

	runText(t, []pair{
		{"database url", "DATABASE_URL=postgres://u:pw@h/db", "DATABASE_URL=postgres://u:***@h/db"},
		{"empty user", "redis://:pw@h:6379", "redis://:***@h:6379"},
		{"at sign in password", "amqp://u:p@w@h/v", "amqp://u:***@h/v"},
		{"mail address as user", "smtp://me@x.org:pw@h", "smtp://me@x.org:***@h"},
		{"two urls", "a://u:p1@h b://v:p2@i", "a://u:***@h b://v:***@i"},
		keep("user without password", "http://user@host/x"),
		keep("port only", "https://example.com:8443/a"),
		keep("at sign in path", "https://example.com:8443/a@b"),
		keep("at sign in query", "https://example.com:8443?to=a@b"),
	})
}

func TestRedactFlags(t *testing.T) {
	t.Parallel()

	runText(t, []pair{
		{"requirepass", "--requirepass hunter2", "--requirepass ***"},
		{"equals", "--password=hunter2", "--password=***"},
		{"single dash", "-password hunter2 -v", "-password *** -v"},
		{"in a command", "redis-server --requirepass hunter2 --port 1", "redis-server --requirepass *** --port 1"},
		{"quoted", `--token "a b" next`, `--token *** next`},
		{"api key", "--api-key abc", "--api-key ***"},
		{"segment", "--db-pass abc", "--db-pass ***"},
		{"bearer value", "--token Bearer abc.def", "--token *** ***"},
		keep("next is a flag", "--password -v"),
		keep("harmless flag", "--port 6379"),
		keep("harmless bypass", "--bypass x"),
		keep("dash inside a word", "the db-password is wrong"),
		keep("known-limit/short flag", "mysql -p hunter2"),
		keep("known-limit/yaml list argv", "  - --requirepass\n  - hunter2"),
	})
}

func TestRedactJSONNames(t *testing.T) {
	t.Parallel()

	r := New(nil, nil)
	for _, p := range []pair{
		{"argv", `{"Cmd":["redis-server","--requirepass","hunter2"]}`, `{"Cmd":["redis-server","--requirepass","***"]}`},
		{"keys and env", `{"x-api-key":"abcd","jwt_key":"k","Env":["DB_PASS=hunter2"]}`, `{"Env":["DB_PASS=***"],"jwt_key":"***","x-api-key":"***"}`},
		{"url under a harmless key", `{"u":"redis://:pw@h"}`, `{"u":"redis://:***@h"}`},
		{"flag then flag", `["--password","--verbose","x"]`, `["--password","--verbose","x"]`},
		{"flag then number", `["--password",1,"x"]`, `["--password",1,"x"]`},
		{"harmless flag", `["--port","6379"]`, `["--port","6379"]`},
		{"harmless keys", `{"bypass":"1","key":"k","monkey":"m"}`, `{"bypass":"1","key":"k","monkey":"m"}`},
	} {
		t.Run(p.name, func(t *testing.T) {
			t.Parallel()
			var got, want any
			if err := json.Unmarshal(r.JSON([]byte(p.in)), &got); err != nil {
				t.Fatal(err)
			}
			if err := json.Unmarshal([]byte(p.want), &want); err != nil {
				t.Fatal(err)
			}
			if diff := cmp.Diff(want, got); diff != "" {
				t.Errorf("(-want +got):\n%s", diff)
			}
		})
	}
}
