// Package plugins contains the device plugins shipped with Stormwarden.
package plugins

import "embed"

// Files holds the same plugin manifests and scripts installed by the Docker image.
//
//go:embed teltonika/*.py teltonika/devices.json pihole/*.py pihole/devices.json
var Files embed.FS
