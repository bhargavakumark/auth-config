package main

import (
	"fmt"
	"os"

	"github.com/bhargavakumark/auth-config/cmd"
)

func main() {
	if err := cmd.Execute(); err != nil {
		fmt.Fprintln(os.Stderr, "Error:", err)
		os.Exit(1)
	}
}
