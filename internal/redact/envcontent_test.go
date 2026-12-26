package redact

import "testing"

func TestRedactEnvContent(t *testing.T) {
	t.Parallel()

	r := New(nil, nil)
	for in, want := range map[string]string{
		`{"envContent":"A=1\nSECRET=x"}`:     `{"envContent":"***"}`,
		`[{"p":{"envContent":"A=1"}}]`:       `[{"p":{"envContent":"***"}}]`,
		`{"EnvContent":"A=1"}`:               `{"EnvContent":"***"}`,
		`{"ENVCONTENT":{"a":"b"}}`:           `{"ENVCONTENT":"***"}`,
		`{"envContent":null}`:                `{"envContent":null}`,
		`{"composeContent":"image: alpine"}`: `{"composeContent":"image: alpine"}`,
	} {
		if got := string(r.JSON([]byte(in))); got != want {
			t.Errorf("JSON(%s) = %s, want %s", in, got, want)
		}
	}
}
