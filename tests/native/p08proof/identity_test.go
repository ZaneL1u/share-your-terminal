package p08proof

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/ZaneL1u/share-your-terminal/internal/release/candidate"
	model "github.com/ZaneL1u/share-your-terminal/tools/checktests/result"
)

func identityFixture() (HostProof, ProcessReceipt, AVEvidence, string, string) {
	base := time.Date(2026, 10, 16, 1, 0, 0, 0, time.UTC)
	at := func(d time.Duration) string { return base.Add(d).Format(time.RFC3339Nano) }
	hash, input := candidate.Digest([]byte("synthetic native")), candidate.Digest([]byte("protected synthetic input"))
	proc := ProcessReceipt{PID: 42, Birth: at(time.Millisecond), Started: at(0), Finished: at(22 * time.Second), Exit: new(int), Complete: true, CWD: `C:\synthetic stage`, Executable: `C:\synthetic stage\native.exe`, Arguments: strings.Join(HostCommand(), " "), NativeSHA256: hash, InputSHA256: input}
	p := HostProof{NativeIdentitySource: "external-prelaunch", NativePID: 42, NativeSHA256: hash, Input: HostInput{NativeSHA256: hash, CandidateDirectory: proc.CWD + `\candidate`}, Observation: model.P08NativeObservation{OS: "windows"}, Started: at(2 * time.Millisecond), Finished: at(21 * time.Second), PostRead: PostRead{Status: "blocked-av", Error: 225, Observed: at(20 * time.Second)}, SecurityAfter: Security{DefenderEngine: "synthetic-engine", DefenderDefinitions: "synthetic-defs"}}
	av := AVEvidence{Schema: 1, Machine: "windows-vmdows", Executable: proc.Executable, Captured: at(45 * time.Second), Realtime: true, Antivirus: true, Engine: "synthetic-engine", Definitions: "synthetic-defs"}
	for _, id := range []int{1116, 1117} {
		when := at(20 * time.Second)
		if id == 1117 {
			when = at(36 * time.Second)
		}
		xml := fmt.Sprintf(`<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><Provider Name="Microsoft-Windows-Windows Defender"/><Channel>Microsoft-Windows-Windows Defender/Operational</Channel><EventID>%d</EventID><TimeCreated SystemTime="%s"/></System><EventData><Data Name="Path">file:_%s</Data><Data Name="Process Name">%s</Data><Data Name="Threat ID">12345</Data><Data Name="Threat Name">synthetic</Data><Data Name="Action ID">2</Data><Data Name="Error Code">0x00000000</Data></EventData></Event>`, id, when, proc.Executable, proc.Executable)
		av.Events = append(av.Events, AVEvent{ID: id, Time: when, XML: xml})
	}
	return p, proc, av, hash, input
}

func TestWindowsExternalIdentityAVClosure(t *testing.T) {
	p, proc, av, hash, input := identityFixture()
	if ValidateWindowsIdentity(p, proc, av, hash, input) != nil {
		t.Fatal("synthetic measured AV closure rejected")
	}
	p.PostRead.Error = 226
	if ValidateWindowsIdentity(p, proc, av, hash, input) != nil {
		t.Fatal("typed deleted refusal rejected")
	}
	p.PostRead.Error = 225
	type fixture struct {
		P    HostProof
		Proc ProcessReceipt
		AV   AVEvidence
	}
	mutations := map[string]func(*fixture){
		"wrong-root": func(f *fixture) { f.AV.Events[0].XML = strings.ReplaceAll(f.AV.Events[0].XML, "<Event ", "<Other ") },
		"wrong-namespace": func(f *fixture) {
			f.AV.Events[0].XML = strings.Replace(f.AV.Events[0].XML, "http://schemas.microsoft.com/win/2004/08/events/event", "http://synthetic.invalid", 1)
		},
		"wrong-provider": func(f *fixture) {
			f.AV.Events[0].XML = strings.Replace(f.AV.Events[0].XML, `Provider Name="Microsoft-Windows-Windows Defender"`, `Provider Name="Other"`, 1)
		},
		"wrong-channel": func(f *fixture) {
			f.AV.Events[0].XML = strings.Replace(f.AV.Events[0].XML, ">Microsoft-Windows-Windows Defender/Operational<", ">Other<", 1)
		},
		"null-exit":         func(f *fixture) { f.Proc.Exit = nil },
		"missing-event":     func(f *fixture) { f.AV.Events = f.AV.Events[:1] },
		"unknown-event":     func(f *fixture) { f.AV.Events[0].ID = 999 },
		"mismatched-xml-id": func(f *fixture) { f.AV.Events[0].XML = strings.Replace(f.AV.Events[0].XML, "1116", "1117", 1) },
		"wrong-resource":    func(f *fixture) { f.AV.Events[0].XML = strings.Replace(f.AV.Events[0].XML, "file:_C:", "file:_D:", 1) },
		"wrong-event-process": func(f *fixture) {
			f.AV.Events[0].XML = strings.Replace(f.AV.Events[0].XML, `Name="Process Name">C:`, `Name="Process Name">D:`, 1)
		},
		"stale-time": func(f *fixture) {
			f.AV.Events[0].XML = strings.ReplaceAll(f.AV.Events[0].XML, "01:00:20", "00:59:20")
			f.AV.Events[0].Time = strings.ReplaceAll(f.AV.Events[0].Time, "01:00:20", "00:59:20")
		},
		"declared-time-lie": func(f *fixture) { f.AV.Events[0].Time = f.AV.Events[1].Time },
		"wrong-threat":      func(f *fixture) { f.AV.Events[0].XML = strings.Replace(f.AV.Events[0].XML, "12345", "99999", 1) },
		"wrong-name": func(f *fixture) {
			f.AV.Events[0].XML = strings.Replace(f.AV.Events[0].XML, ">synthetic<", ">other<", 1)
		},
		"remediation-error": func(f *fixture) {
			f.AV.Events[1].XML = strings.Replace(f.AV.Events[1].XML, "0x00000000", "0x00000005", 1)
		},
		"wrong-action": func(f *fixture) {
			f.AV.Events[1].XML = strings.Replace(f.AV.Events[1].XML, `Name="Action ID">2`, `Name="Action ID">9`, 1)
		},
		"wrong-pid":            func(f *fixture) { f.Proc.PID++ },
		"wrong-birth":          func(f *fixture) { f.Proc.Birth = f.Proc.Finished },
		"wrong-executable":     func(f *fixture) { f.Proc.Executable = `C:\other\native.exe` },
		"wrong-argv":           func(f *fixture) { f.Proc.Arguments = "arbitrary" },
		"wrong-input":          func(f *fixture) { f.Proc.InputSHA256 = candidate.Digest([]byte("other")) },
		"wrong-prelaunch-hash": func(f *fixture) { f.Proc.NativeSHA256 = candidate.Digest([]byte("other")) },
		"wrong-native-hash":    func(f *fixture) { f.P.NativeSHA256 = candidate.Digest([]byte("other")) },
		"wrong-expected-hash":  func(f *fixture) { f.P.Input.NativeSHA256 = candidate.Digest([]byte("other")) },
		"self-attested":        func(f *fixture) { f.P.NativeIdentitySource = "self-measured" },
		"non-av-errno":         func(f *fixture) { f.P.PostRead.Error = 5 },
		"missing-errno":        func(f *fixture) { f.P.PostRead.Error = 0 },
		"tampered-status":      func(f *fixture) { f.P.PostRead.Status = "verified" },
		"forged-post-hash":     func(f *fixture) { f.P.PostRead.SHA256 = hash },
		"realtime-off":         func(f *fixture) { f.AV.Realtime = false },
		"wrong-engine":         func(f *fixture) { f.AV.Engine = "other" },
		"wrong-capture":        func(f *fixture) { f.AV.Captured = f.Proc.Started },
		"duplicate":            func(f *fixture) { f.AV.Events = append(f.AV.Events, f.AV.Events[0]) },
		"malformed":            func(f *fixture) { f.AV.Events[0].XML = "garbage" },
	}
	for name, mutate := range mutations {
		t.Run(name, func(t *testing.T) {
			raw, _ := json.Marshal(fixture{p, proc, av})
			var f fixture
			if json.Unmarshal(raw, &f) != nil {
				t.Fatal("fixture")
			}
			mutate(&f)
			if ValidateWindowsIdentity(f.P, f.Proc, f.AV, hash, input) == nil {
				t.Fatal("invalid AV/identity closure accepted")
			}
		})
	}
	// A successful read cannot erase an actual matching quarantine record.
	p.PostRead = PostRead{Status: "verified", SHA256: hash, Observed: p.PostRead.Observed}
	if ValidateWindowsIdentity(p, proc, av, hash, input) == nil {
		t.Fatal("verified read hid actual AV events")
	}
	raw, _ := json.Marshal(proc)
	var fields map[string]json.RawMessage
	json.Unmarshal(raw, &fields)
	delete(fields, "exit")
	missing, _ := json.Marshal(fields)
	var decoded ProcessReceipt
	if DecodeProcessForTest(missing, &decoded) == nil {
		t.Fatal("missing process exit accepted")
	}
	fields["exit"] = json.RawMessage("null")
	nullRaw, _ := json.Marshal(fields)
	if json.Unmarshal(nullRaw, &decoded) != nil || decoded.Exit != nil {
		t.Fatal("null exit did not stay absent")
	}
	if ValidateWindowsIdentity(p, decoded, av, hash, input) == nil {
		t.Fatal("null process exit accepted")
	}
	av.Events = nil
	if ValidateWindowsIdentity(p, proc, av, hash, input) != nil {
		t.Fatal("actual successful post-read fixture rejected")
	}
}

func DecodeProcessForTest(b []byte, p *ProcessReceipt) error { return model.DecodeP08Evidence(b, p) }
