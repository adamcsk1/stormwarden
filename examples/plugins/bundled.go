// Package plugins contains the shipped examples for standalone Stormwarden builds.
package plugins

import "embed"

// Teltonika holds the same Python files installed by the Docker image.
//
//go:embed teltonika/*.py
var Teltonika embed.FS
