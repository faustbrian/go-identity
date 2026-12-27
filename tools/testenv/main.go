// Command testenv starts disposable service fixtures in Docker, runs one
// command with their connection settings in its environment, then removes
// the fixtures and exits with the command's status:
//
//	testenv -services=valkey-tls -- scripts/check.sh test
//
// It exists for fixtures that a CI service container cannot express, such as
// valkey-tls: a TLS-only, password-protected Valkey primary with a replica
// and a per-run CA. valkey-tls-cluster is the same pair as a single-shard
// cluster: an all-slot primary and an empty primary peer,
// valkey-tls-cluster3 is three such primaries sharing the slot space,
// valkey-tls-cluster3-replicas adds one replica per primary, and
// valkey-tls-standalone is one such primary with no replica. Supported
// services: postgresql, valkey, valkey-tls, valkey-tls-cluster,
// valkey-tls-cluster3, valkey-tls-cluster3-replicas, valkey-tls-standalone,
// redis, nats, nsq and rabbitmq.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/faustbrian/go-identity/tools/testenv/services"
)

func main() {
	os.Exit(run())
}

func run() int {
	flags := flag.NewFlagSet("testenv", flag.ContinueOnError)
	selection := flags.String("services", "", "comma-separated services to start")
	flags.Usage = func() {
		fmt.Fprintln(flags.Output(), "usage: testenv -services=a,b -- command [args...]")
		flags.PrintDefaults()
	}
	if err := flags.Parse(os.Args[1:]); err != nil {
		return 2
	}
	command := flags.Args()
	if *selection == "" || len(command) == 0 {
		flags.Usage()
		return 2
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	workspace, err := os.MkdirTemp("", "testenv-")
	if err != nil {
		fmt.Fprintln(os.Stderr, "testenv: create workspace:", err)
		return 1
	}
	defer os.RemoveAll(workspace)

	manager := services.Manager{Process: process, Workspace: workspace}
	lease, err := manager.Start(ctx, strings.Split(*selection, ","))
	if err != nil {
		fmt.Fprintln(os.Stderr, "testenv: start services:", err)
		return 1
	}
	status := execute(ctx, command, lease.Environment())

	cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
	defer cancel()
	if err := lease.Close(cleanup); err != nil {
		fmt.Fprintln(os.Stderr, "testenv: remove services:", err)
		if status == 0 {
			status = 1
		}
	}
	return status
}

// execute runs the command with the fixture environment added to this
// process's environment and returns its exit status.
func execute(ctx context.Context, command []string, environment map[string]string) int {
	cmd := exec.CommandContext(ctx, command[0], command[1:]...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	cmd.Env = withEnvironment(environment)
	cmd.Cancel = func() error { return cmd.Process.Signal(syscall.SIGTERM) }
	cmd.WaitDelay = 30 * time.Second
	err := cmd.Run()
	var exit *exec.ExitError
	switch {
	case err == nil:
		return 0
	case errors.As(err, &exit) && exit.ExitCode() > 0:
		return exit.ExitCode()
	default:
		fmt.Fprintln(os.Stderr, "testenv: run command:", err)
		return 1
	}
}

// process runs one docker command for the services package.
func process(ctx context.Context, name string, args []string, environment map[string]string, stdout, stderr io.Writer) error {
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Stdout, cmd.Stderr = stdout, stderr
	cmd.Env = withEnvironment(environment)
	return cmd.Run()
}

func withEnvironment(extra map[string]string) []string {
	environment := os.Environ()
	for key, value := range extra {
		environment = append(environment, key+"="+value)
	}
	return environment
}
