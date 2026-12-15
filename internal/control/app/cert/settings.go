package cert

import ds "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/setting"

// NoticeDays is how many days before a site certificate expires the
// administrators are told (once per expiry date).
const NoticeDays ds.Key = "cert.notice_days"

// Settings declares the certificate items: the list's columns and the
// expiry notice.
func (m *Module) Settings() ds.Set {
	return ds.Set{Owner: "cert", Items: []ds.Desc{
		{Key: "cert.columns", Scope: ds.Account, Kind: ds.List, Values: []string{"name", "kind", "domains", "issuer", "not_after", "source"}, MaxItems: 6,
			Default: `["name","kind","domains","issuer","not_after","source"]`, Category: ds.Lists, Order: 70},
		// under a day leaves no time to act, over 90 days warns about every
		// certificate of the usual 90-day ACME lifetime all the time
		{Key: NoticeDays, Scope: ds.System, Kind: ds.Int, Min: 1, Max: 90, Step: 1, Default: "21", Category: ds.Operations, Order: 20},
	}}
}
