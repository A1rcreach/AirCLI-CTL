package sysfs

import (
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

const (
	defaultProcRoot     = "/proc"
	defaultSysBlockRoot = "/sys/block"
	maxMDStatBytes      = 256 << 10
)

// MDArray holds the observed state of one Linux software RAID (mdraid) array.
type MDArray struct {
	Name       string
	Level      string
	State      string
	Degraded   bool
	Failed     int
	SyncAction string
}

func isValidMDName(name string) bool {
	if !strings.HasPrefix(name, "md") || len(name) < 3 {
		return false
	}
	if strings.ContainsAny(name, "/\\") || strings.Contains(name, "..") {
		return false
	}
	for i := 2; i < len(name); i++ {
		c := name[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_' || c == '-') {
			return false
		}
	}
	return true
}

// ReadMDRAID reads Linux mdraid arrays from procRoot/mdstat and enriches them
// with sysBlockRoot/md*/md/{array_state,degraded,level,sync_action}.
// No external processes are spawned. Returns nil when no arrays exist.
func ReadMDRAID(procRoot, sysBlockRoot string) []MDArray {
	if procRoot == "" {
		procRoot = defaultProcRoot
	}
	if sysBlockRoot == "" {
		sysBlockRoot = defaultSysBlockRoot
	}

	byName := make(map[string]*MDArray)

	// 1. Parse /proc/mdstat (bounded read)
	if b, err := readBounded(filepath.Join(procRoot, "mdstat"), maxMDStatBytes); err == nil {
		for _, a := range parseMDStat(string(b)) {
			cp := a
			byName[cp.Name] = &cp
		}
	}

	// 2. Read /sys/block/md*/md/* (authoritative for array_state, degraded, level, sync_action)
	entries, err := os.ReadDir(sysBlockRoot)
	if err == nil {
		for _, e := range entries {
			name := e.Name()
			if !isValidMDName(name) {
				continue
			}
			mdDir := filepath.Join(sysBlockRoot, name, "md")
			st, err := os.Stat(mdDir)
			if err != nil || !st.IsDir() {
				continue
			}
			arrayState, hasState := readTrim(filepath.Join(mdDir, "array_state"))
			if hasState && arrayState == "clear" {
				// Unconfigured md slot with no active array.
				continue
			}
			a, ok := byName[name]
			if !ok {
				a = &MDArray{Name: name}
				byName[name] = a
			}
			if hasState && arrayState != "" {
				a.State = arrayState
			}
			if lvl, ok := readTrim(filepath.Join(mdDir, "level")); ok && lvl != "" {
				a.Level = lvl
			}
			if deg, ok := readInt64(filepath.Join(mdDir, "degraded")); ok && deg >= 0 {
				if deg > 0 {
					a.Degraded = true
					a.Failed = int(deg)
				} else if a.State != "inactive" && a.State != "broken" {
					a.Degraded = false
					a.Failed = 0
				}
			}
			if act, ok := readTrim(filepath.Join(mdDir, "sync_action")); ok && act != "" {
				a.SyncAction = act
			}
			if a.State == "inactive" || a.State == "broken" {
				a.Degraded = true
			}
		}
	}

	if len(byName) == 0 {
		return nil
	}
	out := make([]MDArray, 0, len(byName))
	for _, a := range byName {
		if a.State == "" {
			a.State = "unknown"
		}
		out = append(out, *a)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

func parseMDStat(raw string) []MDArray {
	var out []MDArray
	var cur *MDArray

	flush := func() {
		if cur != nil {
			out = append(out, *cur)
			cur = nil
		}
	}

	for _, line := range strings.Split(raw, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "Personalities") || strings.HasPrefix(trimmed, "unused devices") {
			flush()
			continue
		}
		// Array header line starts at column 0: "md0 : active raid1 sdb1[1] sda1[0]"
		if line[0] != ' ' && line[0] != '\t' {
			flush()
			colon := strings.IndexByte(line, ':')
			if colon <= 0 {
				continue
			}
			name := strings.TrimSpace(line[:colon])
			if !isValidMDName(name) {
				continue
			}
			fields := strings.Fields(line[colon+1:])
			if len(fields) == 0 {
				continue
			}
			a := &MDArray{Name: name, State: fields[0]}
			if a.State == "inactive" {
				a.Degraded = true
			}
			idx := 1
			// Optional parenthesized modifier like "(auto-read-only)" or "(read-only)"
			if idx < len(fields) && strings.HasPrefix(fields[idx], "(") {
				idx++
			}
			if idx < len(fields) {
				tok := fields[idx]
				if strings.HasPrefix(tok, "raid") || tok == "linear" || tok == "multipath" || tok == "faulty" {
					a.Level = tok
				}
			}
			cur = a
			continue
		}
		if cur == nil {
			continue
		}
		// Status line: "... [2/1] [U_]"
		for _, tok := range strings.Fields(trimmed) {
			if len(tok) >= 5 && tok[0] == '[' && tok[len(tok)-1] == ']' {
				inner := tok[1 : len(tok)-1]
				if slash := strings.IndexByte(inner, '/'); slash > 0 {
					total, err1 := strconv.Atoi(inner[:slash])
					up, err2 := strconv.Atoi(inner[slash+1:])
					if err1 == nil && err2 == nil && total > 0 && up >= 0 && up < total {
						cur.Degraded = true
						cur.Failed = total - up
					}
				} else if isSlotMask(inner) {
					if missing := strings.Count(inner, "_"); missing > 0 {
						cur.Degraded = true
						if missing > cur.Failed {
							cur.Failed = missing
						}
					}
				}
			}
		}
		// Sync progress line: "[=>...]  recovery = 12.3% ..."
		for _, action := range []string{"recovery", "resync", "check", "reshape", "repair"} {
			if strings.Contains(trimmed, action+" =") || strings.Contains(trimmed, action+"=") {
				cur.SyncAction = action
				break
			}
		}
	}
	flush()
	return out
}

func isSlotMask(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] != 'U' && s[i] != '_' {
			return false
		}
	}
	return true
}
