package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sync"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/apiclient"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
)

// Daemon forwards the operations the control plane does not own over the
// link (api/forward.go): state.target first, then the request with
// the account and the grant.
type Daemon struct {
	Link Link

	mu   sync.Mutex
	host *api.StateHostResult // the host agent's fixed layout (state.host: fixed while it runs; never the roots)
}

func acting(c module.Caller, g api.Grant) *api.Acting {
	return &api.Acting{Account: c.User, UID: c.UID, Host: c.Host, Via: c.Via, Grant: g}
}

// Describe asks the host agent for the facts of op's target.
// Authorization metadata comes exclusively from api.Spec.Meta.
func (d *Daemon) Describe(_ context.Context, c module.Caller, op api.Op, params json.RawMessage) (module.Resource, error) {
	cl, err := d.Link.Dial()
	if err != nil {
		return module.Resource{}, unavailable(err)
	}
	defer cl.Close()
	var out api.Described
	if err := cl.CallAs(apiclient.Envelope{Acting: acting(c, api.Grant{})}, api.OpStateTarget, api.DescribeParams{Op: op, Params: params}, &out); err != nil {
		return module.Resource{}, unavailable(err)
	}
	return resourceOf(out.Resource), nil
}

func resourceOf(r api.Resource) module.Resource {
	res := module.NamedResource(r.Kind, r.Name)
	if r.Owner != "" {
		res = module.OwnedResource(r.Kind, r.Name, r.Owner)
	}
	res.Revision = r.Revision
	return res
}

// Forward sends the request for c under the grant; streamed responses go
// to send, the final one is returned.
func (d *Daemon) Forward(ctx context.Context, c module.Caller, dec module.Decision, revision int64, req api.Request, send func(api.Response) bool) (api.Response, error) {
	cl, err := d.Link.Dial()
	if err != nil {
		return api.Response{}, unavailable(err)
	}
	defer cl.Close()
	g := api.Grant{Rule: dec.Rule, ReasonCode: dec.ReasonCode, Detail: dec.Detail, Fields: dec.Fields, Revision: revision}
	params := req.Params
	if len(params) == 0 {
		params = json.RawMessage("{}")
	}
	var last api.Response
	err = cl.StreamAsContext(ctx, apiclient.Envelope{Acting: acting(c, g)}, req.Op, params, func(raw json.RawMessage, more bool) error {
		r := api.Response{OK: true, Result: append(json.RawMessage(nil), raw...), More: more}
		if more {
			if !send(r) {
				return errors.New("client gone")
			}
			return nil
		}
		last = r
		return nil
	})
	if err != nil {
		var ae *api.Error
		if errors.As(err, &ae) {
			return api.Response{Error: ae}, nil
		}
		return api.Response{}, unavailable(err)
	}
	return last, nil
}

// unavailable turns a failure to reach the host agent into AIR-UNAVAILABLE
// (the web answers 503, the CLI exits 6); other errors pass unchanged.
func unavailable(err error) error {
	var un *apiclient.UnavailableError
	if errors.As(err, &un) {
		return api.ErrorText(api.CodeUnavailable, api.Detail("err.detail.http.host_unavailable"), fmt.Sprintf("the host agent is unavailable: %v", un.Err))
	}
	return err
}

// Apply sends a plan as the control service itself (plan.apply is
// internal: no acting account).
func (d *Daemon) Apply(_ context.Context, p api.Plan) (api.PlanStatus, error) {
	if p.CarriesPlaintext() && !d.Link.Private() {
		return api.PlanStatus{}, api.ErrorText(api.CodeSafetyCheck, api.Detail("err.detail.secret.tcp_plan"), "the plan carries secret plaintext: it is sent only on the unix link, not over TCP")
	}
	return d.self(api.OpPlanApply, p)
}

// Query asks what became of the plan sent under key.
func (d *Daemon) Query(_ context.Context, key string) (api.PlanStatus, error) {
	return d.self(api.OpPlanQuery, api.PlanQueryParams{Key: key})
}

func (d *Daemon) self(op api.Op, params any) (api.PlanStatus, error) {
	var out api.PlanStatus
	cl, err := d.Link.Dial()
	if err != nil {
		return out, unavailable(err)
	}
	defer cl.Close()
	if err := cl.CallAs(apiclient.Envelope{}, op, params, &out); err != nil {
		return out, unavailable(err)
	}
	return out, nil
}

// SshdState reads the machine's sshd state as the control service itself.
func (d *Daemon) SshdState(_ context.Context) (api.SshdResult, error) {
	var out api.SshdResult
	cl, err := d.Link.Dial()
	if err != nil {
		return out, unavailable(err)
	}
	defer cl.Close()
	if err := cl.CallAs(apiclient.Envelope{}, api.OpStateSshd, api.Empty{}, &out); err != nil {
		return out, unavailable(err)
	}
	return out, nil
}

// own calls op as the control service itself.
func (d *Daemon) own(op api.Op, params, out any) error {
	cl, err := d.Link.Dial()
	if err != nil {
		return unavailable(err)
	}
	defer cl.Close()
	if err := cl.CallAs(apiclient.Envelope{}, op, params, out); err != nil {
		return unavailable(err)
	}
	return nil
}

// Exec runs an exec session on a link connection of its own (session.exec
// as this service): the input recv gives goes out as session.input
// frames and each streamed frame to emit; it answers the final frame.
// When recv fails (the client hung up or sent another request) the
// connection closes, the host agent ends the session, and the final
// frame says the client ended it.
func (d *Daemon) Exec(_ context.Context, call api.ExecCall, recv func() (api.SessionInput, error), emit func(api.ExecFrame) error) (api.ExecFrame, error) {
	var fin api.ExecFrame
	cl, err := d.Link.Dial()
	if err != nil {
		return fin, unavailable(err)
	}
	defer cl.Close()
	var mu sync.Mutex
	gone := false
	source := func() (api.SessionInput, error) {
		in, err := recv()
		if err != nil {
			mu.Lock()
			gone = true
			mu.Unlock()
		}
		return in, err
	}
	err = cl.SessionAs(apiclient.Envelope{}, api.OpSessionExec, call, source, func(raw json.RawMessage, more bool) error {
		var f api.ExecFrame
		if err := json.Unmarshal(raw, &f); err != nil {
			return err
		}
		if more {
			return emit(f)
		}
		fin = f
		return nil
	})
	mu.Lock()
	defer mu.Unlock()
	if err != nil && gone {
		return api.ExecFrame{Ended: api.SessionClient}, nil
	}
	if err != nil {
		return fin, unavailable(err)
	}
	return fin, nil
}

// PromoteMasterKey asks the host agent to make the next master key current
// (system.control.rekey.promote); the host agent restarts this service after the
// receipt.
func (d *Daemon) PromoteMasterKey(_ context.Context) (api.Receipt, error) {
	var out api.Receipt
	return out, d.own(api.OpSystemControlRekeyPromote, api.Empty{}, &out)
}

// StateService reads the machine facts of services (state.service).
func (d *Daemon) StateService(_ context.Context, names []string) (api.StateServiceResult, error) {
	var out api.StateServiceResult
	return out, d.own(api.OpStateService, api.StateServiceParams{Names: names}, &out)
}

// Settings reads the host agent's part of the System section as the control
// service itself (no acting account).
func (d *Daemon) Settings(_ context.Context) (api.AgentSettingsResult, error) {
	var out api.AgentSettingsResult
	cl, err := d.Link.Dial()
	if err != nil {
		return out, unavailable(err)
	}
	defer cl.Close()
	if err := cl.CallAs(apiclient.Envelope{}, api.OpSystemAgentSettings, api.Empty{}, &out); err != nil {
		return out, unavailable(err)
	}
	return out, nil
}

// Events reads the host agent's event log after since as the control service
// itself (control/app/feed). Cancelled ctx aborts a long poll (see AfterFunc).
func (d *Daemon) Events(ctx context.Context, since int64, limit int, wait time.Duration) ([]api.Event, error) {
	var out []api.Event
	cl, err := d.Link.Dial()
	if err != nil {
		return nil, unavailable(err)
	}
	defer cl.Close()
	// Close the link when ctx ends so a long poll cannot outlive SIGTERM:
	// otherwise Feed holds bg.Wait for WaitMs and promote's restart sticks
	// in deactivating/stop-sigterm.
	stop := context.AfterFunc(ctx, func() { _ = cl.Close() })
	defer stop()
	if err := cl.CallAs(apiclient.Envelope{}, api.OpEventsFetch, api.EventsFetchParams{Since: since, Limit: limit, WaitMs: int(wait / time.Millisecond)}, &out); err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, unavailable(err)
	}
	return out, nil
}

// Ack tells the host agent the events through seq are saved (events.ack).
func (d *Daemon) Ack(_ context.Context, through int64) error {
	cl, err := d.Link.Dial()
	if err != nil {
		return unavailable(err)
	}
	defer cl.Close()
	if err := cl.CallAs(apiclient.Envelope{}, api.OpEventsAck, api.EventsAckParams{Through: through}, nil); err != nil {
		return unavailable(err)
	}
	return nil
}

// ServiceState reads the machine facts of registered services
// (state.service), with airctl's artifact text when asked for.
func (d *Daemon) ServiceState(_ context.Context, p api.StateServiceParams) (api.StateServiceResult, error) {
	var out api.StateServiceResult
	return out, d.own(api.OpStateService, p, &out)
}

// UnitState reads units by name, or every .service unit (state.units).
func (d *Daemon) UnitState(_ context.Context, p api.StateUnitsParams) (api.StateUnitsResult, error) {
	var out api.StateUnitsResult
	return out, d.own(api.OpStateUnits, p, &out)
}

// Logs reads a registered service's logs by cursor (state.logs).
func (d *Daemon) Logs(_ context.Context, p api.StateLogsParams) (api.LogsResult, error) {
	var out api.LogsResult
	return out, d.own(api.OpStateLogs, p, &out)
}

// Stats samples a registered service's resources (state.stats).
func (d *Daemon) Stats(_ context.Context, p api.StateStatsParams) (api.Sample, error) {
	var out api.Sample
	return out, d.own(api.OpStateStats, p, &out)
}

// Collect reads services through the collection layer (state.collect).
func (d *Daemon) Collect(_ context.Context, p api.StateCollectParams) (api.StateCollectResult, error) {
	var out api.StateCollectResult
	return out, d.own(api.OpStateCollect, p, &out)
}

// Candidates lists what the runtimes have (state.candidates).
func (d *Daemon) Candidates(context.Context) (api.CandidatesResult, error) {
	var out api.CandidatesResult
	return out, d.own(api.OpStateCandidates, api.Empty{}, &out)
}

// Object observes one runtime object (state.object).
func (d *Daemon) Object(_ context.Context, p api.StateObjectParams) (api.StateObjectResult, error) {
	var out api.StateObjectResult
	return out, d.own(api.OpStateObject, p, &out)
}

// Process reads one live process (state.process).
func (d *Daemon) Process(_ context.Context, p api.StateProcessParams) (api.ProcessSnapshot, error) {
	var out api.ProcessSnapshot
	return out, d.own(api.OpStateProcess, p, &out)
}

// Ext answers an extension read (state.ext).
func (d *Daemon) Ext(_ context.Context, p api.ExtCall) (api.ExtAnswer, error) {
	var out api.ExtAnswer
	return out, d.own(api.OpStateExt, p, &out)
}

// ExtStart starts a long extension task, receipt first (ext.start).
func (d *Daemon) ExtStart(_ context.Context, p api.ExtCall) (api.OpResult, error) {
	var out api.OpResult
	return out, d.own(api.OpExtStart, p, &out)
}

// ExtTask reads a long task (state.ext.task).
func (d *Daemon) ExtTask(_ context.Context, p api.ExtTaskParams) (api.ExtTaskResult, error) {
	var out api.ExtTaskResult
	return out, d.own(api.OpStateExtTask, p, &out)
}

// Runtimes probes every runtime's availability (state.runtimes).
func (d *Daemon) Runtimes(context.Context) (api.RuntimeListResult, error) {
	var out api.RuntimeListResult
	return out, d.own(api.OpStateRuntimes, api.Empty{}, &out)
}

// DockerInventory lists the Docker engine's images, networks and
// volumes (state.docker.inventory).
func (d *Daemon) DockerInventory(context.Context) (api.DockerInventory, error) {
	var out api.DockerInventory
	return out, d.own(api.OpStateDockerInventory, api.Empty{}, &out)
}

// StreamBackup streams a deterministic tar from the host agent via state.backup.stream.
func (d *Daemon) StreamBackup(ctx context.Context, req port.HostBackupStreamRequest) (io.ReadCloser, error) {
	cl, err := d.Link.Dial()
	if err != nil {
		return nil, unavailable(err)
	}
	pr, pw := io.Pipe()
	go func() {
		defer cl.Close()
		stop := context.AfterFunc(ctx, func() { _ = cl.Close() })
		defer stop()
		params := api.StateBackupStreamParams{
			SourceKind:  req.SourceKind,
			ServiceName: req.ServiceName,
			Mounts:      req.Mounts,
			Paths:       req.Paths,
		}
		err := cl.StreamAs(apiclient.Envelope{}, api.OpStateBackupStream, params, func(raw json.RawMessage, more bool) error {
			var f api.StateBackupStreamFrame
			if err := json.Unmarshal(raw, &f); err != nil {
				return err
			}
			if more && len(f.Data) > 0 {
				if _, werr := pw.Write(f.Data); werr != nil {
					return werr
				}
			}
			return nil
		})
		_ = pw.CloseWithError(err)
	}()
	return pr, nil
}

// StreamRestore streams a decrypted tar into the host agent via state.restore.stream.
func (d *Daemon) StreamRestore(ctx context.Context, req port.HostRestoreStreamRequest, r io.Reader) (string, error) {
	cl, err := d.Link.Dial()
	if err != nil {
		return "", unavailable(err)
	}
	defer cl.Close()
	stop := context.AfterFunc(ctx, func() { _ = cl.Close() })
	defer stop()

	params := api.StateRestoreStreamParams{
		SourceKind:  req.SourceKind,
		ServiceName: req.ServiceName,
		Mounts:      req.Mounts,
	}
	if len(req.CreateJSON) > 0 {
		var create api.DockerCreate
		if err := json.Unmarshal(req.CreateJSON, &create); err != nil {
			return "", err
		}
		params.Create = &create
	}

	buf := make([]byte, 64*1024)
	eofSent := false
	done := make(chan struct{})
	defer close(done)
	recv := func() (api.SessionInput, error) {
		if eofSent {
			select {
			case <-done:
			case <-ctx.Done():
			}
			return api.SessionInput{}, io.EOF
		}
		n, rerr := r.Read(buf)
		if n > 0 {
			chunk := append([]byte(nil), buf[:n]...)
			if errors.Is(rerr, io.EOF) {
				eofSent = true
				return api.SessionInput{Data: chunk, EOF: true}, nil
			}
			return api.SessionInput{Data: chunk}, nil
		}
		if errors.Is(rerr, io.EOF) {
			eofSent = true
			return api.SessionInput{EOF: true}, nil
		}
		return api.SessionInput{}, rerr
	}

	var out api.StateRestoreStreamResult
	err = cl.SessionAs(apiclient.Envelope{}, api.OpStateRestoreStream, params, recv, func(raw json.RawMessage, more bool) error {
		if !more {
			return json.Unmarshal(raw, &out)
		}
		return nil
	})
	if err != nil {
		return "", unavailable(err)
	}
	return out.NewContainerID, nil
}

// Host reads the host agent's fixed layout once (state.host) and keeps
// it: nothing in it changes while the host agent runs. What an admin
// changes (the service roots) is not part of it: Roots reads them live.
func (d *Daemon) Host(_ context.Context) (api.StateHostResult, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.host != nil {
		return *d.host, nil
	}
	var out api.StateHostResult
	if err := d.own(api.OpStateHost, api.Empty{}, &out); err != nil {
		return out, err
	}
	d.host = &out
	return out, nil
}

// Roots reads the service roots as configured now (state.roots). Never
// kept: an admin changes them at any time (service.discovery.config.set),
// and the next read sees the change.
func (d *Daemon) Roots(_ context.Context) (api.StateRootsResult, error) {
	var out api.StateRootsResult
	return out, d.own(api.OpStateRoots, api.Empty{}, &out)
}

// Accounts reads the host's users and groups (state.accounts).
func (d *Daemon) Accounts(_ context.Context) (api.StateAccountsResult, error) {
	var out api.StateAccountsResult
	return out, d.own(api.OpStateAccounts, api.Empty{}, &out)
}

// AuthKeys reads a user's authorized_keys and generated key pairs
// (state.authkeys).
func (d *Daemon) AuthKeys(_ context.Context, user string) (api.StateAuthKeysResult, error) {
	var out api.StateAuthKeysResult
	return out, d.own(api.OpStateAuthKeys, api.UserParams{User: user}, &out)
}

// CertKeygen has the host agent make an ACME order's key and returns its
// certificate request (system.cert.keygen).
func (d *Daemon) CertKeygen(_ context.Context, name string, domains []string) (api.CertKeygenResult, error) {
	var out api.CertKeygenResult
	return out, d.own(api.OpSystemCertKeygen, api.CertKeygenParams{Name: name, Domains: domains}, &out)
}

// CertPlace has the host agent place a site certificate's chain and its
// sealed key under its placement root (system.cert.place).
func (d *Daemon) CertPlace(_ context.Context, p api.CertPlaceParams) (api.CertPlaceResult, error) {
	var out api.CertPlaceResult
	return out, d.own(api.OpSystemCertPlace, p, &out)
}

// CertPrune has the host agent remove every placed file but keep's
// (system.cert.prune).
func (d *Daemon) CertPrune(_ context.Context, keep []string) (api.CertPruneResult, error) {
	var out api.CertPruneResult
	return out, d.own(api.OpSystemCertPrune, api.CertPruneParams{Keep: keep}, &out)
}

// ChannelCerts reads every link CA certificate (system.channel.certs).
func (d *Daemon) ChannelCerts(_ context.Context) (api.ChannelCertsResult, error) {
	var out api.ChannelCertsResult
	return out, d.own(api.OpSystemChannelCerts, api.Empty{}, &out)
}

// VerifyRemote asks the link CA whether a presented remote CLI
// certificate is current (system.remote.verify); it returns its name.
func (d *Daemon) VerifyRemote(_ context.Context, serial, commonName string) (string, error) {
	var out api.RemoteVerifyResult
	return out.Name, d.own(api.OpSystemRemoteVerify, api.RemoteVerifyParams{Serial: serial, CommonName: commonName}, &out)
}

// StreamHostTelemetry subscribes to the host agent's live metrics stream
// (state.host.telemetry), reconnecting with bounded backoff until ctx is done.
func (d *Daemon) StreamHostTelemetry(ctx context.Context, interval time.Duration, emit func(raw []byte) error) error {
	params := api.StateHostTelemetryParams{IntervalMs: int(interval / time.Millisecond)}
	backoff := time.Second
	for {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		cl, err := d.Link.Dial()
		if err == nil {
			stop := context.AfterFunc(ctx, func() { _ = cl.Close() })
			err = cl.StreamAs(apiclient.Envelope{}, api.OpStateHostTelemetry, params, func(raw json.RawMessage, more bool) error {
				if !more || len(raw) == 0 || string(raw) == "{}" {
					return nil
				}
				return emit(raw)
			})
			stop()
			_ = cl.Close()
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err == nil {
			backoff = time.Second
		}
		t := time.NewTimer(backoff)
		select {
		case <-ctx.Done():
			t.Stop()
			return ctx.Err()
		case <-t.C:
		}
		if backoff < 15*time.Second {
			backoff *= 2
		}
	}
}

// TopProcesses requests an on-demand Top N process snapshot from the host
// agent (state.host.top) so the control plane never reads /proc directly.
func (d *Daemon) TopProcesses(_ context.Context, limit int) (api.NodeTelemetryTopResult, error) {
	var out api.NodeTelemetryTopResult
	return out, d.own(api.OpStateHostTop, api.StateHostTopParams{Limit: limit}, &out)
}
