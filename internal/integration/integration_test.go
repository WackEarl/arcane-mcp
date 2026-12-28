//go:build integration

// Package integration tests arcane-mcp against a real Arcane v3.4.2 manager.
//
// It is built only with the integration tag and needs a running manager:
//
//	ARCANE_URL                 base URL of the manager, e.g. http://127.0.0.1:3552
//	ARCANE_API_KEY_FILE        file with an admin API key of the manager
//	ARCANE_TEST_CONTAINER      name of a running container whose log holds
//	                           the line hello-arcane-log
//
// It also needs the docker command for the Docker host of the manager. It
// deletes unused Docker resources there, so only run it on a throwaway host.
//
// The CI job "integration" sets all of this up.
package integration

import (
	"context"
	"encoding/json"
	"io"
	"maps"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/WackEarl/arcane-mcp/internal/app"
	"github.com/WackEarl/arcane-mcp/internal/catalog"
	"github.com/WackEarl/arcane-mcp/internal/config"
	"github.com/WackEarl/arcane-mcp/internal/policy"
)

const token = "integration-token-0123456789abcdefghij"

type bearer struct{}

func (bearer) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.Header.Set("Authorization", "Bearer "+token)
	return http.DefaultTransport.RoundTrip(r)
}

func requireEnv(t *testing.T, name string) string {
	t.Helper()
	v := os.Getenv(name)
	if v == "" {
		t.Fatalf("%s is not set", name)
	}
	return v
}

// startService runs `arcane-mcp serve` in this process against the real
// manager (the spec is fetched live, not read from the fixture) and returns
// a connected MCP client session.
func startService(t *testing.T) *mcp.ClientSession {
	t.Helper()
	return startServiceWith(t, nil)
}

// startServiceWith is startService with settings that replace the defaults.
func startServiceWith(t *testing.T, override map[string]string) *mcp.ClientSession {
	t.Helper()
	url := requireEnv(t, "ARCANE_URL")
	keyFile := requireEnv(t, "ARCANE_API_KEY_FILE")
	tokenFile := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(tokenFile, []byte(token+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	vars := map[string]string{
		"ARCANE_URL":            url,
		"ARCANE_API_KEY_FILE":   keyFile,
		"ARCANE_MCP_TOKEN_FILE": tokenFile,
		"ARCANE_MCP_LISTEN":     "127.0.0.1:0",
		"ARCANE_MCP_SPEC_WAIT":  "60s",
	}
	maps.Copy(vars, override)
	env := config.OSEnv()
	env.Lookup = func(k string) (string, bool) { v, ok := vars[k]; return v, ok }

	ctx, cancel := context.WithCancel(t.Context())
	ready := make(chan string, 1)
	done := make(chan int, 1)
	stderr := &logBuffer{}
	go func() {
		done <- app.Serve(ctx, env, "integration", stderr, func(a string) { ready <- a })
	}()
	var addr string
	select {
	case addr = <-ready:
	case code := <-done:
		cancel()
		t.Fatalf("serve exited with %d: %s", code, stderr.String())
	}
	t.Cleanup(func() {
		cancel()
		if code := <-done; code != app.ExitOK {
			t.Errorf("serve exit code %d", code)
		}
	})

	client := mcp.NewClient(&mcp.Implementation{Name: "integration", Version: "0"}, nil)
	session, err := client.Connect(ctx, &mcp.StreamableClientTransport{
		Endpoint:             "http://" + addr + "/mcp",
		HTTPClient:           &http.Client{Transport: bearer{}},
		MaxRetries:           -1,
		DisableStandaloneSSE: true,
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = session.Close() })
	return session
}

func call(t *testing.T, s *mcp.ClientSession, name string, args map[string]any) (string, bool) {
	t.Helper()
	res, err := s.CallTool(t.Context(), &mcp.CallToolParams{Name: name, Arguments: args})
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	var sb strings.Builder
	for _, c := range res.Content {
		if tc, ok := c.(*mcp.TextContent); ok {
			sb.WriteString(tc.Text)
		}
	}
	return sb.String(), res.IsError
}

// objects returns every JSON object nested anywhere in the document.
func objects(t *testing.T, text string) []map[string]any {
	t.Helper()
	var doc any
	if err := json.Unmarshal([]byte(text), &doc); err != nil {
		t.Fatalf("the answer is not JSON: %v\n%.300s", err, text)
	}
	var out []map[string]any
	var walk func(any)
	walk = func(v any) {
		switch x := v.(type) {
		case map[string]any:
			out = append(out, x)
			for _, e := range x {
				walk(e)
			}
		case []any:
			for _, e := range x {
				walk(e)
			}
		}
	}
	walk(doc)
	return out
}

func TestAgainstRealManager(t *testing.T) {
	container := requireEnv(t, "ARCANE_TEST_CONTAINER")
	s := startService(t)

	tl, err := s.ListTools(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	names := map[string]bool{}
	for _, tool := range tl.Tools {
		names[tool.Name] = true
		if tool.Annotations == nil || !tool.Annotations.ReadOnlyHint {
			t.Errorf("tool %s is not read-only", tool.Name)
		}
		if !strings.Contains(tool.Description, "Arcane GET ") {
			t.Errorf("tool %s is not bound to a GET operation: %q", tool.Name, tool.Description)
		}
	}
	for _, want := range []string{"list_containers", "download_container_logs", "container_logs_tail", "list_environments"} {
		if !names[want] {
			t.Errorf("tools/list lacks %s", want)
		}
	}
	// Tools of denied tags do not exist.
	for _, denied := range []string{"list_users", "list_roles", "list_api_keys", "get_settings", "list_container_registries", "list_webhooks"} {
		if names[denied] {
			t.Errorf("tools/list has the denied tool %s", denied)
		}
	}
	t.Logf("%d tools", len(tl.Tools))

	// list_environments returns the local environment 0.
	out, isErr := call(t, s, "list_environments", nil)
	if isErr {
		t.Fatalf("list_environments: %s", out)
	}
	found := false
	for _, o := range objects(t, out) {
		found = found || stringField(o, "id") == "0"
	}
	if !found {
		t.Errorf("environment 0 is not in the answer: %.500s", out)
	}

	// The container list of environment 0 holds the test container.
	out, isErr = call(t, s, "list_containers", map[string]any{"id": "0"})
	if isErr {
		t.Fatalf("list_containers: %s", out)
	}
	containerID := ""
	for _, o := range objects(t, out) {
		if id := stringField(o, "id"); id != "" && strings.Contains(strings.ToLower(nameFields(t, o)), container) {
			containerID = id
		}
	}
	if containerID == "" {
		t.Fatalf("the test container %q is not in the answer: %.800s", container, out)
	}

	// The log download returns the log line.
	out, isErr = call(t, s, "download_container_logs", map[string]any{"id": "0", "containerId": containerID})
	if isErr {
		t.Fatalf("download_container_logs: %s", out)
	}
	if !strings.Contains(out, "hello-arcane-log") {
		t.Errorf("the log lacks hello-arcane-log: %.500s", out)
	}

	last := ok(t, s, "container_logs_tail", map[string]any{"id": "0", "containerId": containerID, "lines": 1})
	if strings.Count(last, "\n") > 1 || strings.Count(last, "hello-arcane-log") != 1 {
		t.Errorf("container_logs_tail with one line = %q", last)
	}

	// A path value that tries to leave its segment is refused, no request.
	out, isErr = call(t, s, "list_containers", map[string]any{"id": "../users"})
	if !isErr {
		t.Errorf("id=../users was not refused: %.300s", out)
	}

	// A tool of a denied tag cannot be called.
	if _, err := s.CallTool(t.Context(), &mcp.CallToolParams{Name: "list_users"}); err == nil {
		t.Error("list_users can be called")
	}
}

// stringField returns the string value of a key, ignoring the key's case.
func stringField(o map[string]any, key string) string {
	for k, v := range o {
		if strings.EqualFold(k, key) {
			s, _ := v.(string)
			return s
		}
	}
	return ""
}

// nameFields joins the JSON of every field whose key contains "name".
func nameFields(t *testing.T, o map[string]any) string {
	t.Helper()
	var parts []string
	for k, v := range o {
		if strings.Contains(strings.ToLower(k), "name") {
			parts = append(parts, toJSON(t, v))
		}
	}
	return strings.Join(parts, " ")
}

func toJSON(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// logBuffer lets the service goroutine write while the test reads.
type logBuffer struct {
	mu sync.Mutex
	b  strings.Builder
}

func (l *logBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *logBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

// grant is one permission of an API key; without an environment it is global.
type grant struct {
	EnvironmentID string `json:"environmentId,omitempty"`
	Permission    string `json:"permission"`
}

// scopedKey creates an API key that holds the permissions of the catalog
// tools of the given classes on environment 0 (the manager adds what they require)
// and returns a file that holds it. The permissions on environments are
// global in Arcane: a grant for one environment does not count.
func scopedKey(t *testing.T, name string, classes ...policy.Class) string {
	t.Helper()
	var grants []grant
	seen := map[string]bool{}
	for _, e := range catalog.Entries() {
		if slices.Contains(classes, e.Class) && !seen[e.Permission] {
			seen[e.Permission] = true
			env := "0"
			if strings.HasPrefix(e.Permission, "environments:") {
				env = ""
			}
			grants = append(grants, grant{env, e.Permission})
		}
	}
	return keyWith(t, name, grants...)
}

// keyWith creates an API key with these grants and returns a file that holds
// it.
func keyWith(t *testing.T, name string, grants ...grant) string {
	t.Helper()
	admin, err := os.ReadFile(requireEnv(t, "ARCANE_API_KEY_FILE"))
	if err != nil {
		t.Fatal(err)
	}
	body := toJSON(t, map[string]any{"name": name, "permissions": grants})
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost,
		requireEnv(t, "ARCANE_URL")+"/api/apikeys", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-API-Key", strings.TrimSpace(string(admin)))
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	var created struct {
		Data struct {
			Key string `json:"key"`
		} `json:"data"`
	}
	if resp.StatusCode > 299 || json.Unmarshal(raw, &created) != nil || created.Data.Key == "" {
		// The body of a success holds the key, so only a refusal is printed.
		if resp.StatusCode > 299 {
			t.Fatalf("create a scoped key: HTTP %d: %.500s", resp.StatusCode, raw)
		}
		t.Fatalf("create a scoped key: HTTP %d, no key in the answer", resp.StatusCode)
	}
	file := filepath.Join(t.TempDir(), "key")
	if err := os.WriteFile(file, []byte(created.Data.Key+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return file
}

// ok calls a tool that has to succeed.
func ok(t *testing.T, s *mcp.ClientSession, name string, args map[string]any) string {
	t.Helper()
	out, isErr := call(t, s, name, args)
	if isErr {
		t.Errorf("%s: %.600s", name, out)
	}
	return out
}

// idByName returns the id of the first object whose name fields hold name.
func idByName(t *testing.T, text, name string) string {
	t.Helper()
	for _, o := range objects(t, text) {
		if id := stringField(o, "id"); id != "" && strings.Contains(nameFields(t, o)+toJSON(t, o["repoTags"])+stringField(o, "repo"), name) {
			return id
		}
	}
	t.Fatalf("%q is not in the answer: %.800s", name, text)
	return ""
}

// has reports whether the list tool holds an object with this id or name.
func has(t *testing.T, s *mcp.ClientSession, list, ref string) bool {
	t.Helper()
	for _, o := range objects(t, ok(t, s, list, env0("limit", 200))) {
		if stringField(o, "id") == ref || stringField(o, "name") == ref {
			return true
		}
	}
	return false
}

// docker runs the docker command and returns its trimmed output. It creates
// what no tool can create.
func docker(t *testing.T, args ...string) string {
	t.Helper()
	out, err := exec.CommandContext(t.Context(), "docker", args...).Output()
	if err != nil {
		t.Fatalf("docker %s: %v", strings.Join(args, " "), err)
	}
	return strings.TrimSpace(string(out))
}

// removeContainer is for a cleanup, where the context of t is done.
func removeContainer(t *testing.T, name string) {
	t.Helper()
	if out, err := exec.CommandContext(context.WithoutCancel(t.Context()), "docker", "rm", "-f", name).CombinedOutput(); err != nil {
		t.Errorf("docker rm %s: %v: %s", name, err, out)
	}
}

func env0(kv ...any) map[string]any {
	args := map[string]any{"id": "0"}
	for i := 0; i+1 < len(kv); i += 2 {
		args[kv[i].(string)] = kv[i+1]
	}
	return args
}

// TestIntegrationWriteDelete runs the write and delete tools with API keys
// that hold only the permissions the tools document. The subtests build on
// each other and run in order.
func TestIntegrationWriteDelete(t *testing.T) {
	const compose = "services:\n  web:\n    image: alpine:3.22\n    command: sleep 3600\n    stop_grace_period: 1s\n"
	mode := string(policy.ReadWriteDelete)
	admin := startServiceWith(t, map[string]string{"ARCANE_MCP_MODE": mode})
	wKey := scopedKey(t, "amcp-it-w", policy.ClassWrite)
	bothKey := scopedKey(t, "amcp-it-both", policy.ClassWrite, policy.ClassDelete)
	w := startServiceWith(t, map[string]string{"ARCANE_MCP_MODE": mode, "ARCANE_API_KEY_FILE": wKey})

	projects := map[string]string{}
	var networkID, imageID string
	// Unused resources, one for every prune tool.
	var pruneImage, pruneNetwork, pruneVolume, pruneContainer string
	// The same arguments for the refused and for the granted call.
	pruneImagesBody := map[string]any{"mode": "all"}
	pruneAllBody := map[string]any{"containers": map[string]any{"mode": "stopped"}}
	containerOf := func(t *testing.T, project string) string {
		t.Helper()
		return idByName(t, ok(t, admin, "list_containers", env0()), project+"-web")
	}

	if !t.Run("grants-w", func(t *testing.T) {
		networkID = idByName(t, ok(t, admin, "list_networks", env0()), "bridge")
		ok(t, w, "create_network", env0("body", map[string]any{"name": "amcp-it-net"}))
		networkID = idByName(t, ok(t, admin, "list_networks", env0()), "amcp-it-net")
		ok(t, w, "create_volume", env0("body", map[string]any{"name": "amcp-it-vol"}))
		for _, name := range []string{"amcp-it", "amcp-it-two"} {
			out := ok(t, w, "create_project", env0("name", name, "composeContent", compose))
			projects[name] = idByName(t, out, name)
			ok(t, w, "deploy_project", env0("projectId", projects[name], "body", map[string]any{}))
		}
		p := env0("projectId", projects["amcp-it"])
		ok(t, w, "update_project", env0("projectId", projects["amcp-it"], "body",
			map[string]any{"composeContent": compose + "    labels:\n      amcp: it\n"}))
		ok(t, w, "pull_project_images", p)
		ok(t, w, "redeploy_project", env0("projectId", projects["amcp-it"], "body", map[string]any{}))
		ok(t, w, "restart_project", p)
		ok(t, w, "update_project_services", env0("projectId", projects["amcp-it"], "services", []any{"web"}))

		for _, name := range []string{"stop_container", "start_container", "restart_container", "redeploy_container", "update_container"} {
			// Recreating a container changes its id.
			ok(t, w, name, env0("containerId", containerOf(t, "amcp-it")))
		}
		ok(t, w, "pull_image", env0("body", map[string]any{"imageName": "hello-world", "tag": "latest"}))
		ok(t, w, "check_images", env0("action", "batch", "body", map[string]any{"imageRefs": []any{"alpine:3.22"}}))
		imageID = idByName(t, ok(t, admin, "list_images", env0("limit", 200)), "hello-world")

		ok(t, w, "pull_image", env0("body", map[string]any{"imageName": "busybox", "tag": "1.37"}))
		pruneImage = idByName(t, ok(t, admin, "list_images", env0("limit", 200)), "busybox")
		ok(t, w, "create_network", env0("body", map[string]any{"name": "amcp-it-prune-net"}))
		pruneNetwork = idByName(t, ok(t, admin, "list_networks", env0("limit", 200)), "amcp-it-prune-net")
		// Only Docker makes an anonymous volume, the kind prune removes.
		pruneVolume = docker(t, "volume", "create")
		pruneContainer = docker(t, "create", "--name", "amcp-it-prune-ctr", "alpine:3.22", "true")
		docker(t, "start", "--attach", pruneContainer)
		// A sync pushes registries and repositories to a remote environment.
		// The CI manager only has the local one, so the tool is not tested
		// against a real remote. The known behaviour: the call passes the
		// permission check (no 403) and Arcane answers 500 for environment 0.
		out, isErr := call(t, w, "sync_environment", env0())
		if !isErr || !strings.Contains(out, "Arcane HTTP 500: Failed to sync") {
			t.Errorf("sync_environment: error=%v, want HTTP 500 for environment 0: %.600s", isErr, out)
		}
		t.Logf("sync_environment on the local environment: error=%v %.200s", isErr, out)
	}) {
		t.FailNow()
	}

	t.Run("d-denied-without-d-grants", func(t *testing.T) {
		two := containerOf(t, "amcp-it-two")
		one := containerOf(t, "amcp-it")
		// list and ref name what has to be there after the refused call.
		targets := map[string]struct {
			args      map[string]any
			list, ref string
		}{
			"delete_container":          {env0("containerId", two, "force", true), "list_containers", two},
			"delete_image":              {env0("imageId", imageID, "force", true), "list_images", imageID},
			"delete_volume":             {env0("volumeName", "amcp-it-vol"), "list_volumes", "amcp-it-vol"},
			"delete_network":            {env0("networkId", networkID), "list_networks", networkID},
			"delete_project":            {env0("projectId", projects["amcp-it"], "body", map[string]any{"removeFiles": true}), "list_projects", projects["amcp-it"]},
			"delete_project_deployment": {env0("projectId", projects["amcp-it"]), "list_containers", one},
			"delete_unused_images":      {env0("body", pruneImagesBody), "list_images", pruneImage},
			"delete_unused_networks":    {env0(), "list_networks", pruneNetwork},
			"delete_unused_volumes":     {env0(), "list_volumes", pruneVolume},
			"delete_unused_resources":   {env0("body", pruneAllBody), "list_containers", pruneContainer},
		}
		for _, e := range catalog.Entries() {
			if e.Class != policy.ClassDelete {
				continue
			}
			target := targets[e.Name]
			out, isErr := call(t, w, e.Name, target.args)
			if !isErr || !strings.Contains(out, "Arcane HTTP 403") {
				t.Errorf("%s without the grant: error=%v %.400s", e.Name, isErr, out)
			}
			if !has(t, admin, target.list, target.ref) {
				t.Errorf("%s without the grant: %s no longer holds %s", e.Name, target.list, target.ref)
			}
		}
	})

	t.Run("grants-d", func(t *testing.T) {
		d := startServiceWith(t, map[string]string{"ARCANE_MCP_MODE": mode, "ARCANE_API_KEY_FILE": bothKey})
		ok(t, d, "delete_container", env0("containerId", containerOf(t, "amcp-it-two"), "force", true))
		ok(t, d, "delete_project_deployment", env0("projectId", projects["amcp-it"]))
		for _, name := range []string{"amcp-it", "amcp-it-two"} {
			ok(t, d, "delete_project", env0("projectId", projects[name], "body", map[string]any{"removeFiles": true}))
		}
		ok(t, d, "delete_network", env0("networkId", networkID))
		ok(t, d, "delete_volume", env0("volumeName", "amcp-it-vol"))
		ok(t, d, "delete_image", env0("imageId", imageID, "force", true))
		ok(t, d, "delete_unused_images", env0("body", pruneImagesBody))
		ok(t, d, "delete_unused_networks", env0())
		ok(t, d, "delete_unused_volumes", env0())
		ok(t, d, "delete_unused_resources", env0("body", pruneAllBody))
		// The granted prune removes what the refused one left, so the check
		// after the 403 means something. prune-all works in the background.
		for deadline := time.Now().Add(60 * time.Second); has(t, admin, "list_containers", pruneContainer) && time.Now().Before(deadline); {
			time.Sleep(2 * time.Second)
		}
		for list, ref := range map[string]string{"list_images": pruneImage, "list_networks": pruneNetwork, "list_volumes": pruneVolume, "list_containers": pruneContainer} {
			if has(t, admin, list, ref) {
				t.Errorf("%s still holds %s after the prune", list, ref)
			}
		}
	})

	t.Run("stream-continues", func(t *testing.T) {
		short := startServiceWith(t, map[string]string{
			"ARCANE_MCP_MODE": mode, "ARCANE_API_KEY_FILE": wKey, "ARCANE_MCP_WRITE_TIMEOUT": "1s",
		})
		// A large image that the runner does not have yet.
		out := ok(t, short, "pull_image", env0("body", map[string]any{"imageName": "python", "tag": "3.13-bookworm"}))
		var res struct{ Status, ActivityID string }
		if err := json.Unmarshal([]byte(out), &res); err != nil || res.Status != "running" || res.ActivityID == "" {
			t.Fatalf("want a running operation with an activityId: %.600s", out)
		}
		deadline := time.Now().Add(120 * time.Second)
		status := ""
		for {
			for _, o := range objects(t, ok(t, admin, "get_activity", env0("activityId", res.ActivityID))) {
				if stringField(o, "id") == res.ActivityID {
					status = stringField(o, "status")
				}
			}
			if (status != "" && status != "running" && status != "queued") || time.Now().After(deadline) {
				break
			}
			time.Sleep(3 * time.Second)
		}
		if status != "success" {
			t.Errorf("status of the activity = %q, want success", status)
		}
		// Recorded for the documentation: who Arcane names as the actor.
		// list_events is not bound to an environment.
		for name, args := range map[string]map[string]any{"list_activities": env0(), "list_events": nil} {
			t.Logf("%s names the key amcp-it-w: %v", name, strings.Contains(ok(t, admin, name, args), "amcp-it-w"))
		}
	})

	// Only what this test created; alpine:3.22 is left, the test container
	// uses it.
	t.Run("test-resources-are-gone", func(t *testing.T) {
		python := idByName(t, ok(t, admin, "list_images", env0("limit", 200)), "python")
		ok(t, admin, "delete_image", env0("imageId", python, "force", true))
		for list, names := range map[string][]string{
			"list_containers": {"amcp-it"},
			"list_networks":   {"amcp-it"},
			"list_volumes":    {"amcp-it", pruneVolume},
			"list_projects":   {"amcp-it"},
			"list_images":     {"hello-world", "busybox", "python"},
		} {
			for _, o := range objects(t, ok(t, admin, list, env0("limit", 200))) {
				text := nameFields(t, o) + toJSON(t, o["repoTags"]) + stringField(o, "repo")
				for _, name := range names {
					if stringField(o, "id") != "" && strings.Contains(text, name) {
						t.Errorf("%s still holds %s: %.300s", list, name, text)
					}
				}
			}
		}
	})
}
