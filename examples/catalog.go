// Package examples shares the shipped tool catalog with the stdio MCP server.
package examples

import _ "embed"

//go:embed tools.yaml
var Tools []byte
