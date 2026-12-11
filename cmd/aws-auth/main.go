package main

import (
	"context"
	"os"

	"github.com/adjambae/aws-auth/internal/cli"
)

var version = "dev"

func main() {
	os.Exit(cli.Execute(context.Background(), cli.DefaultDeps(version), os.Args[1:]))
}
