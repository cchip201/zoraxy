//go:build !windows

package main

import (
	"os"
	"os/signal"
	"syscall"
)

/*
SIGHUP reloads the proxy rules from disk (see reload.go).

`systemctl kill -s HUP --kill-whom=main zoraxy` is the call a deployment makes.
The result is one "reload from disk:" line in the system log. Without a handler the
default action of SIGHUP is to end the process, so the handler is installed early in
start up, and a signal that arrives while the rules are still loading is answered with a
log line and otherwise ignored.
*/
func SetupReloadHandler() {
	c := make(chan os.Signal, 1)
	signal.Notify(c, syscall.SIGHUP)
	go func() {
		for range c {
			runProxyReload("SIGHUP")
		}
	}()
}
