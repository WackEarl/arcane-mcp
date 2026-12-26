// Package catalog is the fixed list of writing and deleting tools. An
// operation with another method than GET is a tool only if it is listed here:
// no policy rule can add one.
//
// Delete tools (less resources or data than before) are exactly the ones
// whose name starts with "delete_": MCPortal locks them by that prefix.
package catalog

import (
	"slices"

	"github.com/WackEarl/arcane-mcp/internal/policy"
)

// Entry is one writing or deleting tool.
type Entry struct {
	// Name is the tool name; MCPortal locks refer to it.
	Name  string
	Class policy.Class
	// OperationID names the operation of the spec.
	OperationID string
	// Action is the fixed value of the "action" query parameter, or "" if
	// the operation has none or the caller chooses it.
	Action string
	// Forbidden are body fields that are not in the schema and that a call
	// may not carry.
	Forbidden []string
	// NonBlank are string fields of the body that a call may leave out but
	// not send empty, because Arcane deletes something then.
	NonBlank []string
	// NoBody drops the request body of the operation.
	NoBody bool
	// Stream marks an operation that answers with application/x-json-stream.
	Stream bool
	// Multipart marks create_project, whose multipart body is built from
	// the arguments.
	Multipart bool
	// Permission is the Arcane permission the API key needs.
	Permission string
	// Effect says in one sentence what the tool does.
	Effect string
}

var (
	deployForbidden = []string{"recreateVolumes", "removeOrphans", "build"}
	pullForbidden   = []string{"auth", "credentials"}
	checkForbidden  = []string{"credentials"}

	// An update with removeOverride, or with a blank overrideContent,
	// deletes the override file of the project.
	updateForbidden = []string{"removeOverride"}
	updateNonBlank  = []string{"overrideContent"}
)

const (
	w = policy.ClassWrite
	d = policy.ClassDelete
)

var entries = []Entry{
	{Name: "start_container", Class: w, OperationID: "container-action", Action: "start", Permission: "containers:start", Effect: "Start a container."},
	{Name: "stop_container", Class: w, OperationID: "container-action", Action: "stop", Permission: "containers:stop", Effect: "Stop a container."},
	{Name: "restart_container", Class: w, OperationID: "container-action", Action: "restart", Permission: "containers:restart", Effect: "Restart a container."},
	{Name: "redeploy_container", Class: w, OperationID: "redeploy-container", Permission: "containers:redeploy", Effect: "Pull the image and recreate the container with the same configuration."},
	{Name: "update_container", Class: w, OperationID: "update-container", Permission: "image-updates:apply", Effect: "Apply the update strategy of the container: pull the image and recreate it."},
	{Name: "pull_image", Class: w, OperationID: "pull-image", Forbidden: pullForbidden, Stream: true, Permission: "images:pull", Effect: "Pull an image from a registry, using the registries stored in Arcane."},
	{Name: "check_images", Class: w, OperationID: "check-images", Forbidden: checkForbidden, Permission: "image-updates:check", Effect: "Check images for updates."},
	{Name: "sync_environment", Class: w, OperationID: "syncEnvironment", Permission: "environments:sync", Effect: "Synchronize and refresh the environment."},
	{Name: "deploy_project", Class: w, OperationID: "deploy-project", Action: "up", Forbidden: deployForbidden, Stream: true, Permission: "projects:deploy", Effect: "Run compose up on the stored compose file of a project."},
	{Name: "redeploy_project", Class: w, OperationID: "deploy-project", Action: "redeploy", Forbidden: deployForbidden, Stream: true, Permission: "projects:deploy", Effect: "Pull the images of a project, take it down and bring it up again."},
	{Name: "pull_project_images", Class: w, OperationID: "deploy-project", Action: "pull", NoBody: true, Stream: true, Permission: "projects:deploy", Effect: "Pull the images of a project."},
	{Name: "restart_project", Class: w, OperationID: "project-action", Action: "restart", Permission: "projects:restart", Effect: "Restart a project or the named services."},
	{Name: "update_project_services", Class: w, OperationID: "project-action", Action: "updateservices", Permission: "projects:update", Effect: "Recreate services of a project with new images."},
	{Name: "update_project", Class: w, OperationID: "update-project", Forbidden: updateForbidden, NonBlank: updateNonBlank, Permission: "projects:update", Effect: "Change the compose file, env file or name of a project. Arbitrary compose content amounts to root on the Docker host."},
	{Name: "create_project", Class: w, OperationID: "create-project", Multipart: true, Permission: "projects:create", Effect: "Create a compose project. Arbitrary compose content amounts to root on the Docker host."},
	{Name: "create_network", Class: w, OperationID: "create-network", Permission: "networks:create", Effect: "Create a network."},
	{Name: "create_volume", Class: w, OperationID: "create-volume", Permission: "volumes:create", Effect: "Create a volume."},

	{Name: "delete_container", Class: d, OperationID: "delete-container", Permission: "containers:delete", Effect: "Delete a container."},
	{Name: "delete_image", Class: d, OperationID: "remove-image", Permission: "images:delete", Effect: "Delete an image."},
	{Name: "delete_volume", Class: d, OperationID: "remove-volume", Permission: "volumes:delete", Effect: "Delete a volume and its data."},
	{Name: "delete_network", Class: d, OperationID: "delete-network", Permission: "networks:delete", Effect: "Delete a network."},
	{Name: "delete_project", Class: d, OperationID: "destroy-project", Permission: "projects:delete", Effect: "Delete a project."},
	{Name: "delete_project_deployment", Class: d, OperationID: "project-action", Action: "down", Permission: "projects:down", Effect: "Run compose down: remove the containers and networks of a project; volumes stay."},
	{Name: "delete_unused_images", Class: d, OperationID: "prune-images", Permission: "images:prune", Effect: "Delete unused images."},
	{Name: "delete_unused_networks", Class: d, OperationID: "prune-networks", Permission: "networks:prune", Effect: "Delete unused networks."},
	{Name: "delete_unused_volumes", Class: d, OperationID: "prune-volumes", Permission: "volumes:prune", Effect: "Delete unused volumes and their data."},
	{Name: "delete_unused_resources", Class: d, OperationID: "prune-all", Permission: "system:prune", Effect: "Delete unused containers, images, volumes, networks and build cache."},
}

// Entries returns the catalog. The slice and its fields are copies.
func Entries() []Entry {
	out := slices.Clone(entries)
	for i := range out {
		out[i].Forbidden = slices.Clone(out[i].Forbidden)
		out[i].NonBlank = slices.Clone(out[i].NonBlank)
	}
	return out
}
