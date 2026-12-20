package main

import (
	"os"

	"github.com/WillBeebe/nexum/v3/scripts/release"
)

func main() {
	os.Exit(release.RunReleaseClaimsCLI(os.Args[1:], os.Stderr))
}
