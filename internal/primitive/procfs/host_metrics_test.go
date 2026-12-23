package procfs

import "testing"

func TestParseHostMetricsPrimitives(t *testing.T) {
	mounts := ParseProcMounts(
		"/dev/sda1 / ext4 rw,relatime 0 0\n" +
			"tmpfs /run tmpfs rw 0 0\n" +
			"overlay /var/lib/docker/overlay2/abc/merged overlay rw 0 0\n" +
			"/dev/nvme0n1p1 /data xfs rw 0 0\n" +
			"/dev/sda1 /var/lib/kubelet/pods/xyz ext4 rw 0 0\n",
	)
	if len(mounts) != 2 || mounts[0].Mount != "/" || mounts[1].Mount != "/data" {
		t.Fatalf("unexpected mounts: %+v", mounts)
	}

	disks := ParseDiskStats(
		"   8       0 sda 100 0 2000 50 300 0 4000 80 0 120 130\n" +
			"   8       1 sda1 100 0 2000 50 300 0 4000 80 0 120 130\n" +
			" 259       0 nvme0n1 500 0 8000 10 600 0 9000 20 0 45 30\n" +
			" 259       1 nvme0n1p1 500 0 8000 10 600 0 9000 20 0 45 30\n" +
			"   7       0 loop0 1 0 2 0 0 0 0 0 0 0 0\n",
	)
	if len(disks) != 2 || disks[0].Device != "sda" || disks[1].Device != "nvme0n1" {
		t.Fatalf("unexpected disks: %+v", disks)
	}
	if disks[0].IOTimeMS != 120 || disks[1].SectorsWritten != 9000 {
		t.Fatalf("unexpected disk counters: %+v", disks)
	}

	ss, err := ParseSockStat(
		"sockets: used 410\nTCP: inuse 18 orphan 0 tw 5 alloc 25 mem 4\nUDP: inuse 7 mem 2\n",
		"TCP6: inuse 4\nUDP6: inuse 3\n",
	)
	if err != nil {
		t.Fatal(err)
	}
	if ss.TCPInUse != 22 || ss.TCPAlloc != 25 || ss.TCPTimeWait != 5 || ss.UDPInUse != 10 {
		t.Fatalf("unexpected sockstat: %+v", ss)
	}

	fnr, err := ParseFileNR("1024\t0\t1048576\n")
	if err != nil || fnr.Allocated != 1024 || fnr.Max != 1048576 {
		t.Fatalf("unexpected file-nr: %+v err=%v", fnr, err)
	}

	psi, err := ParsePressureSomeAvg10("some avg10=1.25 avg60=0.80 avg300=0.40 total=12345\nfull avg10=0.00 avg60=0.00 avg300=0.00 total=0\n")
	if err != nil || psi == nil || *psi != 1.25 {
		t.Fatalf("unexpected psi: %v err=%v", psi, err)
	}

	devs := ParseNetDevs("Inter-|   Receive\n face |bytes packets errs drop fifo frame compressed multicast|bytes packets errs drop fifo colls carrier compressed\n  eth0: 1000 10 2 3 0 0 0 0 2000 20 4 5 0 0 0 0\n  veth0: 999 1 0 0 0 0 0 0 999 1 0 0 0 0 0 0\n")
	if len(devs) != 1 || devs[0].Name != "eth0" || devs[0].RxErrs != 2 || devs[0].RxDrop != 3 || devs[0].TxErrs != 4 || devs[0].TxDrop != 5 {
		t.Fatalf("unexpected net devs: %+v", devs)
	}

	model, logical, physical := ParseCPUInfo(
		"processor\t: 0\nmodel name\t: AMD EPYC\nphysical id\t: 0\ncore id\t\t: 0\n\n" +
			"processor\t: 1\nmodel name\t: AMD EPYC\nphysical id\t: 0\ncore id\t\t: 0\n\n" +
			"processor\t: 2\nmodel name\t: AMD EPYC\nphysical id\t: 0\ncore id\t\t: 1\n\n",
	)
	if model != "AMD EPYC" || logical != 3 || physical != 2 {
		t.Fatalf("unexpected cpuinfo: %q %d %d", model, logical, physical)
	}

	if bt := ParseBootTime("cpu 1 2 3\nbtime 1700000000\n"); bt != 1700000000 {
		t.Fatalf("unexpected btime: %d", bt)
	}
	if osName := ParseOSRelease("ID=debian\nPRETTY_NAME=\"Debian GNU/Linux 12 (bookworm)\"\n"); osName != "Debian GNU/Linux 12 (bookworm)" {
		t.Fatalf("unexpected os-release: %q", osName)
	}
}
