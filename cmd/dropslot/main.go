// Dropslot is a small upload-only drop box: people with the password can put
// files in, and only a separate token per destination can take them out.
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
	case "health":
		err = app.Health()
	case "hash-password":
		err = app.HashPassword(os.Stdin, os.Stdout)
	case "new-token":
		err = app.NewToken(os.Stdout)
	default:
		err = errors.New("usage: dropslot [serve | health | hash-password | new-token]")
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
