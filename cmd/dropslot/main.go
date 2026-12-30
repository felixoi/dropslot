// Dropslot is a small upload-only drop box: people with the password can put
// files in, and only a separate token per destination can take them out. Its
// second part, for the home network, lets people manage their own access.
package main

import (
	"errors"
	"fmt"
	"os"

	"dropslot/internal/app"
)

func main() {
	cmd := "serve"
	if len(os.Args) > 1 {
		cmd = os.Args[1]
	}
	var err error
	switch cmd {
	case "serve":
		err = app.Serve()
	case "manage":
		err = app.Manage()
	case "health":
		err = app.Health()
	case "fetch":
		err = app.Fetch()
	case "hash-password":
		err = app.HashPassword(os.Stdin, os.Stdout)
	case "new-token":
		err = app.NewToken(os.Stdout)
	case "new-key":
		err = app.NewKey(os.Stdout)
	default:
		err = errors.New("usage: dropslot [serve | manage | health | fetch | hash-password | new-token | new-key]")
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
