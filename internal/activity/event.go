// Package activity defines transient target-local execution observations.
package activity

import "time"

// Kind identifies a real process transition; observations never grant authority.
type Kind string

const (
	Started       Kind = "started"
	Chunk         Kind = "chunk"
	Exited        Kind = "exited"
	Cancelled     Kind = "cancelled"
	FileOperation Kind = "file.operation"
	FileProgress  Kind = "file.progress"
	FileResult    Kind = "file.result"
)
const MaxChunk = 4096

// Event is immutable by value. Data is a copied, bounded string of raw bytes,
// including binary bytes, never a slice sharing a transport buffer.
type Event struct {
	Observation                        Observation
	Cancelled                          bool
	Code                               string
	Seq                                uint64
	OperationID                        string
	Path, Operation, Direction, Result string
	Bytes                              uint64
	Duration                           time.Duration
	Truncated                          bool
	ExecutionID                        string
	ConnectionID, ChannelID            string
	Command                            string
	Kind                               Kind
	PTY                                bool
	Stream                             string
	Data                               string
	At                                 time.Time
	Exit                               uint32
	HasExit                            bool
	Signal                             string
}

// Sink must return immediately; false denotes a dropped observation. It must
// never store unbounded history or block execution on a slow consumer.
type Sink interface{ TryPublish(Event) bool }

// Queue is a bounded, nonblocking observation boundary. The consumer owns reads;
// producers must not close the channel while a process is active.
type Queue struct{ events chan Event }

func NewQueue(capacity int) *Queue {
	if capacity < 1 || capacity > 4096 {
		panic("invalid activity capacity")
	}
	return &Queue{make(chan Event, capacity)}
}
func (q *Queue) TryPublish(e Event) bool {
	if len(e.Data) > MaxChunk || len(e.Command) > 32768 || len(e.ConnectionID) > 64 || len(e.ChannelID) > 64 || size(e) > MaxEntry {
		return false
	}
	select {
	case q.events <- e:
		return true
	default:
		return false
	}
}
func (q *Queue) Events() <-chan Event { return q.events }

// Observation classifies execution displays without changing legacy Sink kinds.
type Observation string

const (
	ExecStarted   Observation = "exec.started"
	ExecStdout    Observation = "exec.stdout"
	ExecStderr    Observation = "exec.stderr"
	ExecExited    Observation = "exec.exited"
	ExecCancelled Observation = "exec.cancelled"
	PTYStarted    Observation = "pty.started"
	PTYChunk      Observation = "pty.chunk"
	PTYClosed     Observation = "pty.closed"
	PTYCancelled  Observation = "pty.cancelled"
)

// ExecutionObservation maps actual producer fields to a closed display vocabulary.
func ExecutionObservation(kind Kind, pty bool, stream string) Observation {
	if pty {
		switch kind {
		case Started:
			return PTYStarted
		case Chunk:
			return PTYChunk
		case Exited:
			return PTYClosed
		case Cancelled:
			return PTYCancelled
		}
	}
	switch kind {
	case Started:
		return ExecStarted
	case Chunk:
		if stream == "stderr" {
			return ExecStderr
		}
		return ExecStdout
	case Exited:
		return ExecExited
	case Cancelled:
		return ExecCancelled
	}
	return ""
}
