package backup

import "testing"

func strPtr(s string) *string { return &s }

func TestIsHubLocalPolicy(t *testing.T) {
	cases := []struct {
		name      string
		pol       Policy
		hubNodeID string
		want      bool
	}{
		{"hub_control always hub-local", Policy{SourceKind: SourceHubControl, NodeID: strPtr("spoke-1")}, "hub-1", true},
		{"nil node_id is hub-local", Policy{SourceKind: SourceHostPaths, NodeID: nil}, "hub-1", true},
		{"empty node_id is hub-local", Policy{SourceKind: SourceHostPaths, NodeID: strPtr("")}, "hub-1", true},
		{"local alias is hub-local", Policy{SourceKind: SourceHostPaths, NodeID: strPtr("local")}, "hub-1", true},
		{"matching hubNodeID is hub-local", Policy{SourceKind: SourceServiceDocker, NodeID: strPtr("hub-1")}, "hub-1", true},
		{"remote spoke node is not hub-local", Policy{SourceKind: SourceServiceDocker, NodeID: strPtr("spoke-2")}, "hub-1", false},
		{"remote spoke when hubNodeID empty", Policy{SourceKind: SourceHostPaths, NodeID: strPtr("spoke-2")}, "", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := IsHubLocalPolicy(tc.pol, tc.hubNodeID); got != tc.want {
				t.Fatalf("IsHubLocalPolicy() = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestResolveTargetLocality(t *testing.T) {
	hubPol := &Policy{SourceKind: SourceServiceDocker, NodeID: strPtr("hub-1")}
	localPol := &Policy{SourceKind: SourceHostPaths, NodeID: strPtr("local")}
	spokePol := &Policy{SourceKind: SourceHostPaths, NodeID: strPtr("spoke-2")}

	cases := []struct {
		name string
		tg   Target
		pol  *Policy
		want TargetLocality
	}{
		{
			name: "s3 is remote_shared",
			tg:   Target{Kind: TargetS3, TransferMode: TransferDirect},
			pol:  spokePol,
			want: LocalityRemoteShared,
		},
		{
			name: "sftp is remote_shared",
			tg:   Target{Kind: TargetSFTP, TransferMode: TransferHubRelay},
			pol:  nil,
			want: LocalityRemoteShared,
		},
		{
			name: "filesystem hub_relay is hub_local",
			tg:   Target{Kind: TargetFilesystem, TransferMode: TransferHubRelay},
			pol:  spokePol,
			want: LocalityHubLocal,
		},
		{
			name: "filesystem direct with remote target node_id is spoke_local",
			tg:   Target{Kind: TargetFilesystem, TransferMode: TransferDirect, NodeID: strPtr("spoke-2")},
			pol:  hubPol,
			want: LocalitySpokeLocal,
		},
		{
			name: "filesystem direct with hub target node_id and hub policy is hub_local",
			tg:   Target{Kind: TargetFilesystem, TransferMode: TransferDirect, NodeID: strPtr("hub-1")},
			pol:  hubPol,
			want: LocalityHubLocal,
		},
		{
			name: "filesystem direct with local alias target node_id and local policy is hub_local",
			tg:   Target{Kind: TargetFilesystem, TransferMode: TransferDirect, NodeID: strPtr("local")},
			pol:  localPol,
			want: LocalityHubLocal,
		},
		{
			name: "filesystem direct with hub target node_id but remote policy fails closed",
			tg:   Target{Kind: TargetFilesystem, TransferMode: TransferDirect, NodeID: strPtr("hub-1")},
			pol:  spokePol,
			want: LocalitySpokeLocal,
		},
		{
			name: "filesystem direct without target node_id and nil policy fails closed",
			tg:   Target{Kind: TargetFilesystem, TransferMode: TransferDirect},
			pol:  nil,
			want: LocalitySpokeLocal,
		},
		{
			name: "filesystem direct without target node_id and hub policy is hub_local",
			tg:   Target{Kind: TargetFilesystem, TransferMode: TransferDirect},
			pol:  hubPol,
			want: LocalityHubLocal,
		},
		{
			name: "filesystem direct without target node_id and remote policy is spoke_local",
			tg:   Target{Kind: TargetFilesystem, TransferMode: TransferDirect},
			pol:  spokePol,
			want: LocalitySpokeLocal,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := ResolveTargetLocality(tc.tg, tc.pol, "hub-1"); got != tc.want {
				t.Fatalf("ResolveTargetLocality() = %q, want %q", got, tc.want)
			}
		})
	}
}
