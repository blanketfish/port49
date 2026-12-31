package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"

	"github.com/blanketfish/port49/internal/agent"
	"github.com/blanketfish/port49/internal/broker/api"
	"github.com/blanketfish/port49/internal/inventory"
	"github.com/blanketfish/port49/internal/printsafe"
)

// brokerSync is the inventory service as `port49 inventory sync` reaches it: every ask goes through your agent to a broker, which
// asks port49-inventory in your name. A sync needs no touch, and an approval needs one, which the agent asks for and shows.
type brokerSync struct {
	name   string
	stderr io.Writer
	// started is whether a run was started: a broker that goes away after that leaves a sync running.
	started bool
}

func (s *brokerSync) Start(ctx context.Context, req inventory.RunRequest) (inventory.RunState, error) {
	var call agent.AdminRequest
	if a := req.Approve; a != nil {
		body, _ := json.Marshal(api.InventoryApproveRequest{ID: a.ID, Count: a.Count, Devices: a.Devices})
		call = agent.AdminRequest{Method: http.MethodPost, Path: api.InventoryApprovePath, Body: body}
	} else {
		body, _ := json.Marshal(api.InventorySyncRequest{DryRun: req.DryRun})
		call = agent.AdminRequest{Method: http.MethodPost, Path: api.InventorySyncPath, Body: body}
	}
	var st inventory.RunState
	if err := s.ask(ctx, call, http.StatusAccepted, &st); err != nil {
		return inventory.RunState{}, err
	}
	s.started = true
	return st, nil
}

func (s *brokerSync) State(ctx context.Context, run string) (inventory.RunState, error) {
	var st inventory.RunState
	err := s.ask(ctx, agent.AdminRequest{Method: http.MethodGet, Path: api.InventoryRunsPath + run}, http.StatusOK, &st)
	return st, err
}

func (s *brokerSync) Waiting(ctx context.Context, id string) (inventory.Waiting, error) {
	path := api.InventoryWaitingPath
	if id != "" {
		path += "?id=" + id
	}
	var wt inventory.Waiting
	err := s.ask(ctx, agent.AdminRequest{Method: http.MethodGet, Path: path}, http.StatusOK, &wt)
	return wt, err
}

// ask makes one call through the agent and reads the answer into out. The touch's prompt goes to stderr as it arrives, so that
// standard output has the list and the result only.
func (s *brokerSync) ask(ctx context.Context, req agent.AdminRequest, want int, out any) error {
	resp, err := agent.NewClient(agent.SocketPath()).Admin(ctx, req, func(line string) { fmt.Fprintln(s.stderr, safeLine(line)) })
	if err != nil {
		return &said{s.agentFailed(err)}
	}
	if resp.Status != want {
		return &said{s.refused(req, resp)}
	}
	if err := json.Unmarshal(resp.Body, out); err != nil {
		return &said{"the broker's answer can't be read. Run the command again to see the result"}
	}
	return nil
}

// said is an error that is the text for the person.
type said struct{ text string }

func (e *said) Error() string { return e.text }

var brokerURL = regexp.MustCompile(`the broker at (\S+) is unreachable`)

// agentFailed is what the agent could not do, in words. Nothing was sent unless the answer says the sync may be running.
func (s *brokerSync) agentFailed(err error) string {
	var down *agent.BrokerUnavailableError
	var lost *agent.UnansweredAdminError
	switch {
	case errors.As(err, &down) && !s.started:
		at := "the broker"
		if m := brokerURL.FindStringSubmatch(err.Error()); m != nil {
			at = "the broker at " + printsafe.Line(m[1], 200)
		}
		return at + " is unreachable. No sync was asked for. Root can do the same on the port49-inventory server: sudo port49-inventory sync"
	case errors.As(err, &down), errors.As(err, &lost):
		if s.started {
			return "the broker stopped answering. The sync goes on at port49-inventory. Run the command again to see the result"
		}
		return "the broker did not answer, and the sync may have started. Run the command again to see the result"
	}
	var b bytes.Buffer
	adminFailed(s.name, err, "", &b)
	return strings.TrimSuffix(strings.TrimPrefix(b.String(), s.name+": "), "\n")
}

// refused is the broker's answer that is not the one asked for, in words. The texts the broker writes for these are the person's words
// already, and a touch was asked for only if the call was an approval that got past them.
func (s *brokerSync) refused(req agent.AdminRequest, resp agent.AdminResponse) string {
	var e api.Error
	_ = json.Unmarshal(resp.Body, &e)
	detail := printsafe.Line(e.Detail, 600)
	switch {
	case s.started && resp.Status == 403 && e.Error == "api_right_missing":
		return "your right sync_inventory was taken away while this ran. The sync goes on at port49-inventory, and its result can't be read now: " +
			"look in port49-inventory's log, or run the command again when you have the right"
	case resp.Status == 403 && e.Error == "api_right_missing":
		return "refused: you need the right sync_inventory. Ask whoever owns the policy to add it under your subject's api:. No touch was asked for"
	case resp.Status == 503 && e.Error == "directory_unavailable":
		return "the directory can't be reached, so the broker can't check your groups. An admin named by principal: can run this, or root on " +
			"the port49-inventory server"
	case resp.Status == 404 && e.Error == "unknown_run":
		return "port49-inventory restarted during this sync. What was published stays; an approval may not have been carried out. " +
			"Run the command again"
	case e.Error == "no_inventory_service", e.Error == "broker_not_listed", e.Error == "busy", e.Error == "unknown_list",
		e.Error == "not_on_list", e.Error == "wrong_count", e.Error == "too_many_devices", e.Error == "inventory_unreachable",
		e.Error == "inventory_unanswered", e.Error == "inventory_reply_too_large", e.Error == "inventory_too_old", e.Error == "inventory_stopping", e.Error == "inventory_refused":
		return detail
	}
	var b bytes.Buffer
	adminRefused(s.name, req.Path, resp, req.Path == api.InventoryApprovePath, &b)
	return strings.TrimSuffix(strings.TrimPrefix(b.String(), s.name+": "), "\n")
}
