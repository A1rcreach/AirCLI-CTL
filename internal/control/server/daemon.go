package server

import (
	"fmt"
	"context"
	"encoding/json"
	"errors"
	"sync"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/apiclient"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/domain/policy"
)

// Daemon forwards the operations the control plane does not own over the
// link (api/forward.go): state.target first, then the request with
// the account and the grant.
type Daemon struct {
	Link Link

	mu    sync.Mutex
	metas map[string]policy.OpMeta
	host  *api.StateHostResult // the host agent's fixed layout (state.host: fixed while it runs; never the roots)
}

func acting(c module.Caller, g api.Grant) *api.Acting {
	return &api.Acting{Account: c.User, UID: c.UID, Host: c.Host, Via: c.Via, Grant: g}
}

// Describe asks the host agent for the OpMeta of op and the facts of its target.
func (d *Daemon) Describe(_ context.Context, c module.Caller, op api.Op, params json.RawMessage) (policy.OpMeta, policy.Resource, error) {
	cl, err := d.Link.Dial()
	if err != nil {
		return policy.OpMeta{}, policy.Resource{}, unavailable(err)
	}
	defer cl.Close()
	var out api.Described
	if err := cl.CallAs(apiclient.Envelope{Acting: acting(c, api.Grant{})}, api.OpStateTarget, api.DescribeParams{Op: op, Params: params}, &out); err != nil {
		return policy.OpMeta{}, policy.Resource{}, unavailable(err)
	}
	meta, ok := policyMetaFromAPI(out.Meta)
	if !ok {
		return policy.OpMeta{}, policy.Resource{}, api.ErrorText(api.CodeInternal, api.Detail("err.detail.ctl.the_host_agent_described_s_with_mode_q", "value", fmt.Sprint(op), "value2", fmt.Sprint(out.Meta.Mode)), fmt.Sprintf("the host agent described %s with mode %q", op, out.Meta.Mode))
	}
	return meta, resourceOf(out.Resource), nil
}

func policyMetaFromAPI(m api.OpMeta) (policy.OpMeta, bool) {
	mode, ok := policy.ParseAuthMode(m.Mode)
	if !ok {
		return policy.OpMeta{}, false
	}
	return policy.OpMeta{Mode: mode, OwnerRelation: m.OwnerRelation, ExplicitOnly: m.ExplicitOnly}, true
}

func resourceOf(r api.Resource) policy.Resource {
	res := policy.NamedResource(r.Kind, r.Name)
	if r.Owner != "" {
		res = policy.OwnedResource(r.Kind, r.Name, r.Owner)
	}
	if r.HostOwner != "" {
		res = policy.HostOwnedResource(r.Kind, r.Name, r.HostOwner)
		if r.Owner != "" {
			res.Owner = r.Owner
			if len(res.AttrSets) > 0 {
				res.AttrSets[0]["owner"] = r.Owner
			}
		}
	}
	res.Revision = r.Revision
	return res
}

// Forward sends the request for c under the grant; streamed responses go
// to send, the final one is returned.
func (d *Daemon) Forward(_ context.Context, c module.Caller, dec policy.Decision, revision int64, req api.Request, send func(api.Response) bool) (api.Response, error) {
	cl, err := d.Link.Dial()
	if err != nil {
		return api.Response{}, unavailable(err)
	}
	defer cl.Close()
	g := api.Grant{Rule: dec.Rule, ReasonCode: dec.ReasonCode, Detail: dec.Detail, Fields: dec.Fields.Slice(), Revision: revision}
	params := req.Params
	if len(params) == 0 {
		params = json.RawMessage("{}")
	}
	var last api.Response
	err = cl.StreamAs(apiclient.Envelope{Acting: acting(c, g)}, req.Op, params, func(raw json.RawMessage, more bool) error {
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

// OpMetas lists the orthogonal OpMeta of every daemon operation, asked as the
// control service itself once and kept (the table is fixed per daemon build;
// a failed ask is retried next time).
func (d *Daemon) OpMetas(_ context.Context) (map[string]policy.OpMeta, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.metas != nil {
		return d.metas, nil
	}
	cl, err := d.Link.Dial()
	if err != nil {
		return nil, unavailable(err)
	}
	defer cl.Close()
	var out api.ClassesResult
	if err := cl.CallAs(apiclient.Envelope{}, api.OpStateClasses, api.Empty{}, &out); err != nil {
		return nil, unavailable(err)
	}
	m := map[string]policy.OpMeta{}
	for op, wire := range out.Classes {
		meta, ok := policyMetaFromAPI(wire)
		if !ok {
			return nil, api.ErrorText(api.CodeInternal, api.Detail("err.detail.ctl.the_host_agent_listed_s_with_mode_q", "value", fmt.Sprint(op), "value2", fmt.Sprint(wire.Mode)), fmt.Sprintf("the host agent listed %s with mode %q", op, wire.Mode))
		}
		m[op] = meta
	}
	d.metas = m
	return m, nil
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

// BackupReadRange reads one range of a service archive under the host's service backups directory.
func (d *Daemon) BackupReadRange(_ context.Context, service, archive string, offset, limit int64) ([]byte, int64, error) {
	var out api.StateBackupReadResult
	if err := d.own(api.OpStateBackupRead, api.StateBackupReadParams{Service: service, Archive: archive, Offset: offset, Limit: limit}, &out); err != nil {
		return nil, 0, err
	}
	return out.Data, out.Size, nil
}

// BackupStageChunk writes one archive chunk under the service backups directory (scan-style index/total).
func (d *Daemon) BackupStageChunk(_ context.Context, service, archive string, index, total int, data []byte, contentSHA256 string, remapsJSON []byte) error {
	return d.own(api.OpStateBackupStageChunk, api.StateBackupStageChunkParams{
		Service: service, Archive: archive, Index: index, Total: total, Data: data,
		ContentSHA256: contentSHA256, RemapsJSON: remapsJSON,
	}, &api.OpResult{})
}

// BackupRemove deletes a staged archive and remaps sidecar under the service backups directory.
func (d *Daemon) BackupRemove(_ context.Context, service, archive string) error {
	return d.own(api.OpStateBackupRemove, api.StateBackupRemoveParams{Service: service, Archive: archive}, &api.OpResult{})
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
