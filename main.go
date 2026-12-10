package main

import (
	"os"

	"github.com/smartcard-go/fido2/internal/cli"
)

func main() {
	os.Exit(cli.Main(os.Args[1:]))
}
