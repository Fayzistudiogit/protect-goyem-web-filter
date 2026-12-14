// Steadfast is a tamper-resistant web filter for Windows.
//
//	steadfast install     install and start the filter (run as administrator)
//	steadfast             open the dashboard (offers to install if needed)
//	steadfast status      print the current status
//	steadfast uninstall   remove the filter (only while unlocked)
//	steadfast dev         run in the foreground without changing the system (testing)
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"time"

	"steadfast/internal/enforce"
	"steadfast/internal/service"
)

const dashboard = "http://" + enforce.DashboardAddr + "/"

func main() {
	log.SetFlags(log.LstdFlags)
	args := os.Args[1:]
	cmd := ""
	if len(args) > 0 {
		cmd = strings.ToLower(strings.TrimLeft(args[0], "-/"))
	}
	switch cmd {
	case "service":
		role := "filter"
		if len(args) > 1 {
			role = args[1]
		}
		runService(role)
	case "repair":
		repair()
	case "install":
		install()
	case "uninstall":
		uninstall()
	case "status":
		status()
	case "dev":
		dev(args[1:])
	case "version":
		fmt.Println("Steadfast", service.Version)
	case "help", "h", "?":
		usage()
	case "", "open":
		openOrInstall()
	default:
		usage()
		os.Exit(2)
	}
}

func usage() {
	fmt.Print(`Steadfast web filter ` + service.Version + `

  steadfast install     install and start the filter (as administrator)
  steadfast             open the dashboard
  steadfast status      show status
  steadfast uninstall   remove the filter (unlock it in the dashboard first)
  steadfast dev         run in the foreground without changing the system
`)
}

// apiCall talks to the running filter's dashboard API.
func apiCall(method, path string, body any) (map[string]any, error) {
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, _ := http.NewRequest(method, "http://"+enforce.DashboardAddr+path, rd)
	req.Header.Set("X-Steadfast", "1")
	req.Header.Set("Content-Type", "application/json")
	c := &http.Client{Timeout: 60 * time.Second, Transport: &http.Transport{Proxy: nil}}
	resp, err := c.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	var out map[string]any
	json.NewDecoder(resp.Body).Decode(&out)
	if resp.StatusCode != 200 {
		if e, ok := out["error"].(string); ok {
			return out, fmt.Errorf("%s", e)
		}
		return out, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return out, nil
}

func running() bool {
	_, err := apiCall("GET", "/api/health", nil)
	return err == nil
}

func status() {
	st, err := apiCall("GET", "/api/status", nil)
	if err != nil {
		fmt.Println("Steadfast is not running:", err)
		os.Exit(1)
	}
	b, _ := json.MarshalIndent(st, "", "  ")
	fmt.Println(string(b))
}

func uninstall() {
	if !running() {
		fmt.Println("Steadfast is not running.")
		os.Exit(1)
	}
	if _, err := apiCall("POST", "/api/uninstall", nil); err != nil {
		fmt.Println("Uninstall refused:", err)
		fmt.Println("Unlock first in the dashboard:", dashboard)
		os.Exit(1)
	}
	fmt.Println("Steadfast has been removed. Your DNS settings are back to automatic.")
}

// dev runs the whole filter in the foreground with no system changes.
func dev(args []string) {
	fs := flag.NewFlagSet("dev", flag.ExitOnError)
	dir := fs.String("data", "devdata", "data directory")
	dns := fs.String("dns", "127.0.0.1:5353", "DNS listen address")
	web := fs.String("web", enforce.DashboardAddr, "dashboard address")
	fs.Parse(args)
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt)
	defer cancel()
	app := &service.App{DataDir: *dir, Platform: enforce.Noop{Listen: []string{*dns}}, WebAddr: *web}
	if err := app.Start(ctx); err != nil {
		log.Fatal(err)
	}
	log.Printf("dev mode: DNS on %s, dashboard on http://%s", *dns, *web)
	app.Run(ctx)
}
