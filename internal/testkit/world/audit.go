package world

import "github.com/A1rcreach/AirCLI-CTL/internal/api"

// AuthzAudit is one page of the authorization audit as user reads it.
func (w *World) AuthzAudit(user string, q api.AuditQuery) []api.DecisionRecord {
	w.T.Helper()
	var r api.AuditAuthzListResult
	w.Must(user, api.OpAuditAuthzList, q, &r)
	return r.Records
}

// ExecAudit is one page of the execution audit as user reads it.
func (w *World) ExecAudit(user string, q api.AuditQuery) []api.AuditRecord {
	w.T.Helper()
	var r api.AuditExecListResult
	w.Must(user, api.OpAuditExecList, q, &r)
	return r.Records
}
