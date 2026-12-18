package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/urfave/cli/v3"

	"github.com/keycardai/egress-proxy/internal/config"
)

// delegationName is the subcommand that controls device delegation.
const delegationName = "delegation"

// delegationTimeout bounds one action. authorize and revoke call the zone,
// and the proxy bounds that call with limits.exchange_timeout. This timeout
// must stay above that limit, so the action reads the zone's answer.
const delegationTimeout = time.Minute

// errDelegation is every refusal of the delegation subcommand: a socket
// that does not answer, or a status outside 2xx.
var errDelegation = errors.New("delegation")

// delegationAction is one action of the subcommand and the admin route it
// calls.
type delegationAction struct {
	name   string
	method string
	route  string
	usage  string
}

// delegationActions are the actions in help order.
func delegationActions() []delegationAction {
	return []delegationAction{
		{
			name: "status", method: http.MethodGet, route: "delegation",
			usage: "print the state and the device authorization that waits, with its user code",
		},
		{
			name: "authorize", method: http.MethodPost, route: "delegation/authorize",
			usage: "start a device authorization and print the user code the owner enters",
		},
		{
			name: "revoke", method: http.MethodPost, route: "delegation/revoke",
			usage: "drop the grant in the proxy and revoke it at the zone",
		},
	}
}

// delegationCommand calls the delegation routes of the admin Unix socket,
// prints each answer and exits non-zero on a status outside 2xx. It resolves
// the socket as probe does.
//
// The answer of status and authorize holds the user code. NEVER run this
// subcommand where the workload reads its output.
func delegationCommand(opts *flags, stdout io.Writer) *cli.Command {
	command := &cli.Command{
		Name:  delegationName,
		Usage: "read and control device delegation on the admin socket",
		Description: "Reads the socket named by --admin or " + config.EnvPrefix + "ADMIN, as probe does.\n" +
			"Each action prints the answer and exits non-zero on a status outside 2xx.\n" +
			"The routes exist when identity.delegation is device_code, and answer 404 otherwise.",
		HideHelpCommand: true,
	}
	for _, action := range delegationActions() {
		command.Commands = append(command.Commands, &cli.Command{
			Name:            action.name,
			Usage:           action.usage,
			HideHelpCommand: true,
			Action: func(ctx context.Context, _ *cli.Command) error {
				return runDelegation(ctx, action, adminSocket(opts), stdout)
			},
		})
	}
	return command
}

// runDelegation writes the answer to stdout and returns an error unless the
// status is 2xx.
func runDelegation(ctx context.Context, action delegationAction, socket string, stdout io.Writer) error {
	status, err := callAdmin(ctx, action.method, action.route, socket, delegationTimeout, stdout)
	if err != nil {
		return fmt.Errorf("%w: %w", errDelegation, err)
	}
	if status < http.StatusOK || status >= http.StatusMultipleChoices {
		return fmt.Errorf("%w: %s on %s answered %d", errDelegation, action.name, socket, status)
	}
	return nil
}
