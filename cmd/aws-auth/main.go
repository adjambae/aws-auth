package main

import (
	"context"
	"os"
	"runtime/debug"

	"github.com/adjambae/aws-auth/internal/cli"
)

const devVersion = "dev"

var version = devVersion

func main() {
	os.Exit(cli.Execute(context.Background(), cli.DefaultDeps(resolveVersion(version, debug.ReadBuildInfo)), os.Args[1:]))
}

func resolveVersion(injected string, readBuildInfo func() (*debug.BuildInfo, bool)) string {
	if injected != devVersion {
		return injected
	}
	info, ok := readBuildInfo()
	if !ok || info.Main.Version == "" || info.Main.Version == "(devel)" {
		return devVersion
	}
	return info.Main.Version
}
