// Package plugins contains the device plugins shipped with Stormwarden.
package plugins

import "embed"

// Teltonika holds the same Python files installed by the Docker image.
//
//go:embed teltonika/*.py teltonika/devices.json
var Teltonika embed.FS
