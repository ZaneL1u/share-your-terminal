package transfer

import (
	"context"
	"encoding/binary"
	"errors"
	"github.com/ZaneL1u/share-your-terminal/internal/activity"
	"github.com/pkg/sftp"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"time"
)

// Options is local immutable policy. Paths/events never enter a management API.
type Options struct {
	Budget                  *Budget
	Sink                    activity.Sink
	ConnectionID, ChannelID string
	Directory               string
}

func Serve(ctx context.Context, c io.ReadWriteCloser, o Options) error {
	if o.Budget == nil {
		return ErrBudget
	}
	if o.Directory == "" {
		var e error
		o.Directory, e = os.Getwd()
		if e != nil {
			return e
		}
	}
	h := &handler{o: o, ctx: ctx, files: make(map[string]*file)}
	b := newBoundary(c)
	b.inspect = h.inspect
	b.response = h.response
	b.fault = h.fault
	rs := sftp.NewRequestServer(b, sftp.Handlers{FileGet: h, FilePut: h, FileCmd: h, FileList: h}, sftp.WithStartDirectory(filepath.ToSlash(o.Directory)), sftp.WithRSMaxTxPacket(ChunkSize))
	closed := make(chan struct{})
	stop := context.AfterFunc(ctx, func() { defer close(closed); b.Close() })
	e := rs.Serve()
	if e != io.EOF {
		b.Close()
	}
	if !stop() {
		<-closed
	}
	return e
}

type handler struct {
	o       Options
	ctx     context.Context
	mu      sync.Mutex
	handles int
	seq     uint64
	attrs   *sftp.Request
	files   map[string]*file
	pending *file
	current *file
}

func (h *handler) begin(method, path, direction string) *operation {
	h.mu.Lock()
	h.seq++
	id := strconv.FormatUint(h.seq, 10)
	h.mu.Unlock()
	o := &operation{h: h, id: h.o.ConnectionID + "/" + h.o.ChannelID + "/" + id, path: path, method: method, direction: direction, start: time.Now(), result: "pending"}
	o.publish(activity.FileOperation)
	return o
}
func (h *handler) reserve(transfer bool) (func(), error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.ctx.Err() != nil {
		return nil, h.ctx.Err()
	}
	if h.handles >= MaxHandles {
		return nil, ErrBudget
	}
	release := func() {}
	if transfer {
		var e error
		release, e = h.o.Budget.acquire()
		if e != nil {
			return nil, e
		}
	}
	h.handles++
	var once sync.Once
	return func() { once.Do(func() { release(); h.mu.Lock(); h.handles--; h.mu.Unlock() }) }, nil
}

type operation struct {
	h                                   *handler
	id, path, method, direction, result string
	code                                string
	start                               time.Time
	bytes                               uint64
	last                                uint64
	mu                                  sync.Mutex
	finished                            bool
}

func (o *operation) publish(k activity.Kind) {
	if o.h.o.Sink != nil {
		o.h.o.Sink.TryPublish(activity.Event{OperationID: o.id, ConnectionID: o.h.o.ConnectionID, ChannelID: o.h.o.ChannelID, Kind: k, Path: o.path, Operation: o.method, Direction: o.direction, Bytes: o.bytes, Result: o.result, Code: o.code, At: time.Now(), Duration: time.Since(o.start)})
	}
}
func (o *operation) progress(n int, e error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.bytes += uint64(n)
	if e != nil && e != io.EOF {
		o.result = "failed"
		o.code = errorCode(e)
	}
	if o.bytes-o.last >= 1<<20 {
		o.last = o.bytes
		o.publish(activity.FileProgress)
	}
}
func (o *operation) finish(e error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.finished {
		return
	}
	o.finished = true
	if o.result == "pending" {
		o.result = "completed"
	}
	if e != nil {
		o.result = "failed"
		o.code = errorCode(e)
	}
	o.publish(activity.FileResult)
}
func (h *handler) open(r *sftp.Request) (*file, error) {
	flags := r.Pflags()
	direction := "download"
	if flags.Write {
		direction = "upload"
	}
	op := h.begin("open", r.Filepath, direction)
	release, e := h.reserve(true)
	if e != nil {
		op.finish(e)
		return nil, e
	}
	fail := func(e error) (*file, error) { release(); op.finish(e); return nil, e }
	if !flags.Write && (flags.Creat || flags.Trunc || flags.Excl) || flags.Append || !flags.Read && !flags.Write || r.Flags & ^uint32(63) != 0 {
		return fail(sftp.ErrSSHFxOpUnsupported)
	}
	fflags := os.O_RDONLY
	if flags.Write {
		fflags = os.O_WRONLY
		if flags.Read {
			fflags = os.O_RDWR
		}
	}
	if flags.Creat {
		fflags |= os.O_CREATE
	}
	if flags.Trunc {
		fflags |= os.O_TRUNC
	}
	if flags.Excl {
		fflags |= os.O_EXCL
	}
	mode := os.FileMode(0666)
	attrs := h.attrs
	if attrs != nil {
		if attrs.Flags & ^uint32(4) != 0 {
			return fail(sftp.ErrSSHFxOpUnsupported)
		}
		if attrs.AttrFlags().Permissions {
			mode = os.FileMode(attrs.Attributes().Mode).Perm()
		}
		if attrs.AttrFlags().Size || attrs.AttrFlags().UidGid || attrs.AttrFlags().Acmodtime {
			return fail(sftp.ErrSSHFxOpUnsupported)
		}
	}
	f, e := openTransferFile(nativePath(r.Filepath), fflags, mode)
	if e != nil {
		return fail(e)
	}
	st, e := f.Stat()
	if e != nil {
		f.Close()
		return fail(e)
	}
	if !st.Mode().IsRegular() {
		f.Close()
		return fail(sftp.ErrSSHFxOpUnsupported)
	}
	v := &file{File: f, release: release, op: op, source: st, checkSource: !flags.Write}
	h.pending = v
	return v, nil
}
func (h *handler) Fileread(r *sftp.Request) (io.ReaderAt, error)           { return h.open(r) }
func (h *handler) Filewrite(r *sftp.Request) (io.WriterAt, error)          { return h.open(r) }
func (h *handler) OpenFile(r *sftp.Request) (sftp.WriterAtReaderAt, error) { return h.open(r) }

type file struct {
	*os.File
	release     func()
	op          *operation
	source      os.FileInfo
	checkSource bool
	once        sync.Once
	err         error
	writer      io.WriterAt
}

func (f *file) ReadAt(p []byte, off int64) (int, error) {
	if len(p) > ChunkSize || off < 0 {
		return 0, ErrBoundary
	}
	if f.checkSource {
		st, e := f.File.Stat()
		if e != nil {
			return 0, e
		}
		if st.Size() != f.source.Size() || !st.ModTime().Equal(f.source.ModTime()) {
			e = io.ErrUnexpectedEOF
			f.op.progress(0, e)
			return 0, e
		}
	}
	n, e := f.File.ReadAt(p, off)
	f.op.progress(n, e)
	return n, e
}
func (f *file) WriteAt(p []byte, off int64) (int, error) {
	if len(p) > ChunkSize || off < 0 {
		return 0, ErrBoundary
	}
	writer := io.WriterAt(f.File)
	if f.writer != nil {
		writer = f.writer
	}
	n, e := writer.WriteAt(p, off)
	if n != len(p) && e == nil {
		e = io.ErrShortWrite
	}
	f.op.progress(n, e)
	return n, e
}
func (f *file) TransferError(e error) {
	f.op.mu.Lock()
	f.op.result = "interrupted"
	f.op.code = "interrupted"
	f.op.mu.Unlock()
}
func (f *file) Close() error {
	f.once.Do(func() { f.err = f.File.Close(); f.release(); f.op.finish(f.err) })
	return f.err
}
func (h *handler) Filecmd(r *sftp.Request) (e error) {
	op := h.begin(r.Method, r.Filepath, "")
	defer func() { op.finish(e) }()
	p := nativePath(r.Filepath)
	switch r.Method {
	case "Rename":
		return os.Rename(p, nativePath(r.Target))
	case "Remove", "Rmdir":
		st, e := os.Lstat(p)
		if e != nil {
			return e
		}
		if (r.Method == "Rmdir") != st.IsDir() {
			return sftp.ErrSSHFxFailure
		}
		return os.Remove(p)
	case "Setstat":
		if r.Flags & ^uint32(15) != 0 {
			return sftp.ErrSSHFxOpUnsupported
		}
		a := r.Attributes()
		flags := r.AttrFlags()
		if flags.Size && a.Size > uint64(^uint64(0)>>1) {
			return ErrBoundary
		}
		if flags.UidGid {
			if h.current != nil {
				e = h.current.Chown(int(a.UID), int(a.GID))
			} else {
				e = os.Chown(p, int(a.UID), int(a.GID))
			}
			if e != nil {
				return e
			}
		}
		if flags.Size {
			if h.current != nil {
				e = h.current.Truncate(int64(a.Size))
			} else {
				e = os.Truncate(p, int64(a.Size))
			}
			if e != nil {
				return e
			}
		}
		if flags.Permissions {
			if h.current != nil {
				e = h.current.Chmod(os.FileMode(a.Mode).Perm())
			} else {
				e = os.Chmod(p, os.FileMode(a.Mode).Perm())
			}
			if e != nil {
				return e
			}
		}
		if flags.Acmodtime {
			if h.current != nil {
				return sftp.ErrSSHFxOpUnsupported
			}
			return os.Chtimes(p, time.Unix(int64(a.Atime), 0), time.Unix(int64(a.Mtime), 0))
		}
		return nil
	case "Mkdir":
		if h.attrs != nil && h.attrs.Flags & ^uint32(4) != 0 {
			return sftp.ErrSSHFxOpUnsupported
		}
		mode := os.FileMode(0777)
		if h.attrs != nil && h.attrs.AttrFlags().Permissions {
			mode = os.FileMode(h.attrs.Attributes().Mode).Perm()
		}
		return os.Mkdir(p, mode)
	default:
		return sftp.ErrSSHFxOpUnsupported
	}
}
func (h *handler) PosixRename(r *sftp.Request) error { return sftp.ErrSSHFxOpUnsupported }
func (h *handler) Filelist(r *sftp.Request) (l sftp.ListerAt, e error) {
	op := h.begin(r.Method, r.Filepath, "")
	defer func() {
		if r.Method != "List" || e != nil {
			op.finish(e)
		}
	}()
	switch r.Method {
	case "Stat":
		var st os.FileInfo
		var e error
		if h.current != nil {
			st, e = h.current.Stat()
		} else {
			st, e = os.Stat(nativePath(r.Filepath))
		}
		if e != nil {
			return nil, e
		}
		return infos{st}, nil
	case "List":
		release, e := h.reserve(false)
		if e != nil {
			return nil, e
		}
		f, e := os.Open(nativePath(r.Filepath))
		if e != nil {
			release()
			return nil, e
		}
		st, e := f.Stat()
		if e != nil || !st.IsDir() {
			f.Close()
			release()
			return nil, sftp.ErrSSHFxFailure
		}
		h.pending = &file{File: f, op: op}
		return &listing{f: f, release: release, op: op}, nil
	default:
		return nil, sftp.ErrSSHFxOpUnsupported
	}
}
func (h *handler) Lstat(r *sftp.Request) (sftp.ListerAt, error) {
	op := h.begin("Lstat", r.Filepath, "")
	st, e := os.Lstat(nativePath(r.Filepath))
	op.finish(e)
	if e != nil {
		return nil, e
	}
	return infos{st}, nil
}

type infos []os.FileInfo

func (i infos) ListAt(p []os.FileInfo, off int64) (int, error) {
	if off < 0 || off >= int64(len(i)) {
		return 0, io.EOF
	}
	n := copy(p, i[off:])
	if n < len(p) {
		return n, io.EOF
	}
	return n, nil
}

// Directory enumeration is streaming, never a whole-directory allocation.
type listing struct {
	f       *os.File
	release func()
	op      *operation
	offset  int64
	once    sync.Once
	err     error
}

func (l *listing) ListAt(p []os.FileInfo, off int64) (int, error) {
	if off != l.offset {
		return 0, sftp.ErrSSHFxFailure
	}
	count := len(p)
	if count > 16 {
		count = 16
	}
	v, e := l.f.Readdir(count)
	n := copy(p, v)
	l.offset += int64(n)
	return n, e
}
func (l *listing) TransferError(e error) { l.op.result = "interrupted" }
func (l *listing) Close() error {
	l.once.Do(func() { l.err = l.f.Close(); l.release(); l.op.finish(l.err) })
	return l.err
}

// The upstream Request abstraction omits OPEN/MKDIR attribute flags. Capture
// those bounded fields at the owned boundary rather than infer them from pflags.
func (h *handler) inspect(p []byte) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.attrs = nil
	h.pending = nil
	h.current = nil
	if p[0] == 4 || p[0] == 8 || p[0] == 10 {
		if len(p) < 9 {
			return ErrBoundary
		}
		n := binary.BigEndian.Uint32(p[5:9])
		if n > 64 || uint64(n)+9 > uint64(len(p)) {
			return ErrBoundary
		}
		key := string(p[9 : 9+int(n)])
		h.current = h.files[key]
		if p[0] == 4 {
			delete(h.files, key)
		}
	}
	if p[0] != 3 && p[0] != 14 {
		return nil
	}
	if len(p) < 9 {
		return ErrBoundary
	}
	n := binary.BigEndian.Uint32(p[5:9])
	if n > 4096 || uint64(n)+13 > uint64(len(p)) {
		return ErrBoundary
	}
	pos := 9 + int(n)
	if p[0] == 3 {
		pos += 4
	}
	if pos+4 > len(p) {
		return ErrBoundary
	}
	flags := binary.BigEndian.Uint32(p[pos : pos+4])
	pos += 4
	h.attrs = &sftp.Request{Flags: flags, Attrs: p[pos:]}
	return nil
}
func (h *handler) response(p []byte) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.pending != nil && len(p) >= 13 && p[4] == 102 {
		n := binary.BigEndian.Uint32(p[9:13])
		if n <= 64 && uint64(n)+13 <= uint64(len(p)) {
			h.files[string(p[13:13+int(n)])] = h.pending
		}
	}
}

func errorCode(e error) string {
	switch {
	case errors.Is(e, os.ErrPermission):
		return "permission_denied"
	case errors.Is(e, os.ErrNotExist):
		return "not_found"
	case errors.Is(e, os.ErrExist):
		return "exists"
	case errors.Is(e, sftp.ErrSSHFxOpUnsupported):
		return "unsupported"
	case errors.Is(e, ErrBudget):
		return "resource_limit"
	case errors.Is(e, ErrBoundary):
		return "invalid_request"
	case errors.Is(e, io.ErrUnexpectedEOF):
		return "source_changed"
	default:
		return "io_failure"
	}
}

func (h *handler) fault(e error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for _, f := range h.files {
		f.TransferError(e)
	}
}
