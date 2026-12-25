package upstream

import (
	"bytes"
	"encoding/json"
	"mime/multipart"
)

// emptyManifest is the manifest of a project that is created without files.
const emptyManifest = `{"fileChanges":[]}`

// newProject is the "project" part of create_project.
type newProject struct {
	Name           string   `json:"name"`
	ComposeContent string   `json:"composeContent"`
	EnvContent     *string  `json:"envContent,omitempty"`
	Tags           []string `json:"tags,omitempty"`
}

// projectBody builds the multipart body of create_project from the flat
// arguments name, composeContent, envContent and tags.
func projectBody(args map[string]any) (body []byte, contentType string, err error) {
	var p newProject
	for _, f := range []struct {
		name string
		dst  *string
	}{{"name", &p.Name}, {"composeContent", &p.ComposeContent}} {
		v, present := args[f.name]
		if !present || v == nil {
			return nil, "", argErr("missing required argument %q", f.name)
		}
		s, ok := v.(string)
		if !ok {
			return nil, "", argErr("argument %q must be a string", f.name)
		}
		*f.dst = s
	}
	if v := args["envContent"]; v != nil {
		s, ok := v.(string)
		if !ok {
			return nil, "", argErr("argument \"envContent\" must be a string")
		}
		p.EnvContent = &s
	}
	if v := args["tags"]; v != nil {
		list, ok := v.([]any)
		if !ok {
			return nil, "", argErr("argument \"tags\" must be an array of strings")
		}
		for _, e := range list {
			s, ok := e.(string)
			if !ok {
				return nil, "", argErr("argument \"tags\" must be an array of strings")
			}
			p.Tags = append(p.Tags, s)
		}
	}

	project, err := json.Marshal(p)
	if err != nil {
		return nil, "", argErr("the project is not valid JSON")
	}
	var buf bytes.Buffer
	w := multipart.NewWriter(&buf)
	if err := w.WriteField("project", string(project)); err != nil {
		return nil, "", callErr("cannot build the request")
	}
	if err := w.WriteField("manifest", emptyManifest); err != nil {
		return nil, "", callErr("cannot build the request")
	}
	if err := w.Close(); err != nil {
		return nil, "", callErr("cannot build the request")
	}
	if buf.Len() > MaxBodyBytes {
		return nil, "", argErr("the project is larger than %d bytes", MaxBodyBytes)
	}
	return buf.Bytes(), w.FormDataContentType(), nil
}
