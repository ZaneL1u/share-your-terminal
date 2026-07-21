package p08proof

import (
	"encoding/xml"
	"errors"
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// PostRead records an actual final read, including a narrowly classified OS
// antivirus refusal. External identity is not relabeled as self-measurement.
type PostRead struct {
	Status   string `json:"status"`
	SHA256   string `json:"sha256"`
	Error    uint32 `json:"windows_errno"`
	Observed string `json:"observed"`
}
type ProcessReceipt struct {
	PID          int    `json:"pid"`
	Birth        string `json:"birth"`
	Started      string `json:"started"`
	Finished     string `json:"finished"`
	Exit         *int   `json:"exit"`
	Complete     bool   `json:"complete"`
	Executable   string `json:"executable"`
	Arguments    string `json:"arguments"`
	CWD          string `json:"cwd"`
	NativeSHA256 string `json:"native_sha256_before"`
	InputSHA256  string `json:"input_sha256_before"`
}
type AVEvent struct {
	ID   int    `json:"id"`
	Time string `json:"time"`
	XML  string `json:"xml"`
}
type AVEvidence struct {
	Schema      int       `json:"schema_version"`
	Machine     string    `json:"machine"`
	Executable  string    `json:"executable"`
	Captured    string    `json:"captured"`
	Realtime    bool      `json:"realtime"`
	Antivirus   bool      `json:"antivirus"`
	Engine      string    `json:"engine"`
	Definitions string    `json:"definitions"`
	Events      []AVEvent `json:"events"`
}

type defenderXML struct {
	XMLName xml.Name `xml:"Event"`
	System  struct {
		Provider struct {
			Name string `xml:"Name,attr"`
		} `xml:"Provider"`
		Channel string `xml:"Channel"`
		ID      int    `xml:"EventID"`
		Time    struct {
			Value string `xml:"SystemTime,attr"`
		} `xml:"TimeCreated"`
	} `xml:"System"`
	Data struct {
		Items []struct {
			Name  string `xml:"Name,attr"`
			Value string `xml:",chardata"`
		} `xml:"Data"`
	} `xml:"EventData"`
}

func windowsPath(s string) string { return strings.ToLower(strings.ReplaceAll(s, "/", `\`)) }

// ValidateWindowsIdentity independently compares local compiled bytes, actual
// launch metadata, protected input bytes and native observations. Only matching
// real Defender XML records can explain a typed antivirus post-read failure.
func ValidateWindowsIdentity(p HostProof, proc ProcessReceipt, av AVEvidence, localHash, inputHash string) error {
	bad := errors.New("native external identity or antivirus closure invalid")
	if !regexp.MustCompile(`^[0-9a-f]{64}$`).MatchString(localHash) || !regexp.MustCompile(`^[0-9a-f]{64}$`).MatchString(inputHash) {
		return bad
	}
	start, e1 := time.Parse(time.RFC3339Nano, proc.Started)
	birth, e2 := time.Parse(time.RFC3339Nano, proc.Birth)
	end, e3 := time.Parse(time.RFC3339Nano, proc.Finished)
	ps, e4 := time.Parse(time.RFC3339Nano, p.Started)
	pe, e5 := time.Parse(time.RFC3339Nano, p.Finished)
	observed, e6 := time.Parse(time.RFC3339Nano, p.PostRead.Observed)
	captured, e7 := time.Parse(time.RFC3339Nano, av.Captured)
	if e1 != nil || e2 != nil || e3 != nil || e4 != nil || e5 != nil || e6 != nil || e7 != nil || !end.After(start) || birth.Before(start) || birth.After(ps) || ps.Before(start) || pe.After(end) || !pe.After(ps) || observed.Before(ps) || observed.After(pe) || captured.Before(end) || captured.Sub(end) > 3*time.Minute {
		return bad
	}
	if p.Observation.OS != "windows" || p.NativeIdentitySource != "external-prelaunch" || proc.PID <= 0 || p.NativePID != proc.PID || !proc.Complete || (proc.Exit == nil || *proc.Exit != 0) || proc.Arguments != strings.Join(HostCommand(), " ") || windowsPath(proc.Executable) != windowsPath(proc.CWD+`\native.exe`) || windowsPath(proc.CWD) != windowsPath(strings.TrimSuffix(p.Input.CandidateDirectory, `\candidate`)) || proc.NativeSHA256 != localHash || p.NativeSHA256 != localHash || p.Input.NativeSHA256 != localHash || proc.InputSHA256 != inputHash {
		return bad
	}
	if av.Schema != 1 || av.Machine != "windows-vmdows" || windowsPath(av.Executable) != windowsPath(proc.Executable) || !av.Realtime || !av.Antivirus || av.Engine == "" || av.Definitions == "" || av.Engine != p.SecurityAfter.DefenderEngine || av.Definitions != p.SecurityAfter.DefenderDefinitions || len(av.Events) > 16 {
		return bad
	}
	if p.PostRead.Status == "verified" {
		if len(av.Events) != 0 || p.PostRead.Error != 0 || p.PostRead.SHA256 != localHash {
			return bad
		}
		return nil
	}
	if p.PostRead.Status != "blocked-av" || p.PostRead.SHA256 != "" || (p.PostRead.Error != 225 && p.PostRead.Error != 226) {
		return bad
	}
	seen := map[int]bool{}
	threat := ""
	threatName := ""
	for _, event := range av.Events {
		var raw defenderXML
		if len(event.XML) > 64<<10 || xml.Unmarshal([]byte(event.XML), &raw) != nil || raw.XMLName.Local != "Event" || raw.XMLName.Space != "http://schemas.microsoft.com/win/2004/08/events/event" || raw.System.Provider.Name != "Microsoft-Windows-Windows Defender" || raw.System.Channel != "Microsoft-Windows-Windows Defender/Operational" || raw.System.ID != event.ID || (event.ID != 1116 && event.ID != 1117) || seen[event.ID] {
			return bad
		}
		when, e := time.Parse(time.RFC3339Nano, raw.System.Time.Value)
		declared, e2 := time.Parse(time.RFC3339Nano, event.Time)
		if e != nil || e2 != nil || !when.Equal(declared) || when.Before(ps) || when.After(captured) || when.Before(observed.Add(-5*time.Second)) || when.After(pe.Add(2*time.Minute)) {
			return bad
		}
		data := map[string]string{}
		for _, item := range raw.Data.Items {
			if _, exists := data[item.Name]; exists {
				return bad
			}
			data[item.Name] = item.Value
		}
		if windowsPath(data["Path"]) != windowsPath("file:_"+proc.Executable) || windowsPath(data["Process Name"]) != windowsPath(proc.Executable) || data["Threat Name"] == "" || data["Threat ID"] == "" {
			return bad
		}
		if _, e := strconv.ParseUint(data["Threat ID"], 10, 64); e != nil {
			return bad
		}
		if threat != "" && threat != data["Threat ID"] {
			return bad
		}
		threat = data["Threat ID"]
		if threatName != "" && threatName != data["Threat Name"] {
			return bad
		}
		threatName = data["Threat Name"]
		if event.ID == 1117 && (data["Error Code"] != "0x00000000" || data["Action ID"] != "2") {
			return bad
		}
		seen[event.ID] = true
	}
	if !reflect.DeepEqual(seen, map[int]bool{1116: true, 1117: true}) {
		return bad
	}
	return nil
}
