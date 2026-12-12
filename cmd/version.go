package cmd

import "runtime/debug"

// version is set at build time via
// -ldflags "-X github.com/olohmann/akv-to-op/cmd.version=<version>".
var version string

// Version returns the build version: the ldflags value, else the module
// version recorded by "go install …@vX.Y.Z", else "dev".
func Version() string {
	if version != "" {
		return version
	}
	if bi, ok := debug.ReadBuildInfo(); ok && bi.Main.Version != "" && bi.Main.Version != "(devel)" {
		return bi.Main.Version
	}
	return "dev"
}
