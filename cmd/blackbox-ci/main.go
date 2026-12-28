// Command blackbox-ci is a command-line client for the BlackBox API.
package main

import (
	"os"

	"github.com/PT-BlackBox/BlackBox-CI-CD-script/internal/cli"
)

func main() {
	os.Exit(cli.Run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}
