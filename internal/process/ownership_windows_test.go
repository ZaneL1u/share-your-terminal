package process

import (
	"bytes"
	"context"
	"fmt"
	"golang.org/x/sys/windows"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"testing"
)

func TestWindowsManagedChild(t *testing.T) {
	if os.Getenv("SYT_PROCESS_HELPER") != "1" {
		return
	}
	handle, err := strconv.ParseUint(os.Getenv("SYT_UNRELATED_HANDLE"), 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	var info windows.ByHandleFileInformation
	if windows.GetFileInformationByHandle(windows.Handle(handle), &info) == nil {
		expected := fmt.Sprintf("%d:%d:%d", info.VolumeSerialNumber, info.FileIndexHigh, info.FileIndexLow)
		if expected == os.Getenv("SYT_UNRELATED_FILE_ID") {
			t.Fatal("unrelated original file handle inherited")
		}
	}
	cmd := exec.Command(os.Getenv("SystemRoot")+"\\System32\\cmd.exe", "/c", "exit", "0")
	cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: windows.CREATE_BREAKAWAY_FROM_JOB}
	if e := cmd.Run(); e == nil {
		t.Fatal("job breakaway allowed")
	}
	fmt.Print("job-breakaway-and-handle-denied")
}
func TestWindowsJobAndNarrowHandles(t *testing.T) {
	f, e := os.CreateTemp(t.TempDir(), "unrelated")
	if e != nil {
		t.Fatal(e)
	}
	defer f.Close()
	event := windows.Handle(f.Fd())
	if e = windows.SetHandleInformation(event, windows.HANDLE_FLAG_INHERIT, windows.HANDLE_FLAG_INHERIT); e != nil {
		t.Fatal(e)
	}
	var info windows.ByHandleFileInformation
	if e = windows.GetFileInformationByHandle(event, &info); e != nil {
		t.Fatal(e)
	}
	fileID := fmt.Sprintf("%d:%d:%d", info.VolumeSerialNumber, info.FileIndexHigh, info.FileIndexLow)
	exe, e := os.Executable()
	if e != nil {
		t.Fatal(e)
	}
	for _, terminal := range []*Terminal{nil, {Name: "xterm", Columns: 80, Rows: 24}} {
		o := testOptions(t, nil)
		o.Environment = append(os.Environ(), "SYT_PROCESS_HELPER=1", "SYT_UNRELATED_FILE_ID="+fileID, "SYT_UNRELATED_HANDLE="+strconv.FormatUint(uint64(event), 10))
		r, e := New(o)
		if e != nil {
			t.Fatal(e)
		}
		h, e := r.Start(context.Background(), Request{Command: "& '" + strings.ReplaceAll(exe, "'", "''") + "' '-test.run=^TestWindowsManagedChild$'", Terminal: terminal})
		if e != nil {
			t.Fatal(e)
		}
		var out, err bytes.Buffer
		result := h.RunStreams(strings.NewReader(""), &out, &err, func() {}, func(Result) {})
		if !result.HasExit || result.Exit != 0 || !bytes.Contains(out.Bytes(), []byte("job-breakaway-and-handle-denied")) {
			t.Fatalf("owned job/handle policy: %#v stdout=%q stderr=%q", result, out.Bytes(), err.Bytes())
		}
	}
}
func TestWindowsExecutionEnvironment(t *testing.T) {
	v := windows.RtlGetVersion()
	t.Logf("windows version=%d.%d build=%d elevated=%t", v.MajorVersion, v.MinorVersion, v.BuildNumber, windows.GetCurrentProcessToken().IsElevated())
}
