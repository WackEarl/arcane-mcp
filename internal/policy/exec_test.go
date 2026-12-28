package policy

import (
	"errors"
	"testing"
)

func TestWithExec(t *testing.T) {
	t.Parallel()

	for mode, want := range map[Mode]error{ReadOnly: ErrExecMode, ReadWrite: ErrExecMode, ReadWriteDelete: nil} {
		p, err := New(mode, File{Allow: []string{"tool:container_exec"}, UnsafeAllow: []string{"tool:container_exec"}})
		if err != nil {
			t.Fatal(err)
		}
		with, err := p.WithExec()
		if !errors.Is(err, want) || (want == nil) != (with != nil && with.Exec()) {
			t.Errorf("%s: %v, want %v", mode, err, want)
		}
		if p.Exec() {
			t.Errorf("%s: the policy itself changed or a rule switched exec on", mode)
		}
	}
}
