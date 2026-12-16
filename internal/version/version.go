// Package version holds build identity for the ProofGate CLI.
package version

import "proofgate/internal/model"

// These values are overridden with -ldflags at release/build time, for example:
//
//	-X proofgate/internal/version.Version=0.1.0 -X proofgate/internal/version.Commit=$(git rev-parse --short HEAD)
var (
	Version = "0.1.0-dev"
	Commit  = "local"
)

// Generator returns the generator block recorded in evidence bundles.
func Generator() model.Generator {
	g := model.Generator{Name: "proofgate", Version: Version}
	if Commit != "" && Commit != "local" {
		g.Commit = Commit
	}
	return g
}

// String returns a one-line human-readable version string.
func String() string {
	if Commit == "" || Commit == "local" {
		return "proofgate " + Version
	}
	return "proofgate " + Version + " (commit " + Commit + ")"
}
