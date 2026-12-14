//go:build !windows

package main

import (
	"fmt"
	"os"
)

func notWindows() {
	fmt.Println("This command only works on Windows. Use `steadfast dev` to try the filter here.")
	os.Exit(1)
}

func runService(string) { notWindows() }
func repair()           { notWindows() }
func install()          { notWindows() }
func openOrInstall()    { usage() }
