// Package openapi reads an OpenAPI 3.x document (JSON, optionally gzip) into a
// flat list of operations with their parameters and request-body schemas.
//
// It is deliberately small: it understands only what arcane-mcp needs and
// resolves every local $ref inline with hard limits, so a broken or hostile
// document can neither panic the reader nor blow up the schemas.
package openapi
