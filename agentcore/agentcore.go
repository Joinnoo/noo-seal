//go:build nooagent

// Package agentcore runs noo-engine, the core the phones run, inside noo-seal (option C, Condor 174): private circles
// (join by door, sealed reads and writes with no session, the mailbox, names from sealed profiles) with no Go copy of
// the protocol. It links core/noo-agent's static library (`noo_agent.h`): JSON commands in, JSON answers out. The core
// asks this side to move bytes (through net/http and api.CheckServer) and to use the device keys (from the keychain).
//
// Build: cargo build -p noo-agent --release in core/, then go build -tags nooagent (agentcore/build.sh).
package agentcore

/*
#cgo CFLAGS: -I${SRCDIR}/../../../core/noo-agent/include
#cgo LDFLAGS: -L${SRCDIR}/../../../core/target/release -lnoo_agent -lm
#cgo darwin LDFLAGS: -framework Security -framework CoreFoundation -framework SystemConfiguration
#include <stdlib.h>
#include "noo_agent.h"

extern int32_t goHostCall(uintptr_t ctx, uint32_t op, uint8_t *input, size_t len, uint8_t **out, size_t *out_len);

static int32_t host_call(uintptr_t ctx, uint32_t op, const uint8_t *input, size_t len, uint8_t **out, size_t *out_len) {
	return goHostCall(ctx, op, (uint8_t *)input, len, out, out_len);
}

static int32_t open_agent(const uint8_t *config, size_t len, uintptr_t ctx, void **handle, uint8_t **error, size_t *error_len) {
	noo_agent_host host = { ctx, host_call };
	return noo_agent_open(config, len, host, handle, error, error_len);
}
*/
import "C"

import (
	"encoding/json"
	"errors"
	"fmt"
	"runtime/cgo"
	"unsafe"
)

// Host is what noo-seal does for the core.
type Host interface {
	Send(r Request) (Response, error)
	// Sign is P-256 ECDSA over SHA-256, 64 bytes r|s.
	Sign(message []byte) ([]byte, error)
	DH(theirPublic []byte) ([]byte, error)
	StoreKey() ([]byte, error)
}

// Request is the core's request (noo-agent's WireRequest): []byte travels as base64, as Rust writes it.
type Request struct {
	Method     string      `json:"method"`
	Path       string      `json:"path"`
	Headers    [][2]string `json:"headers"`
	Body       []byte      `json:"body"`
	DeadlineMs uint32      `json:"deadline_ms"`
	// Connection: "" for the session's; "private/<circle>" or "sealed" for one of its own, never shared with a request
	// that carries the session.
	Connection *string `json:"connection"`
}

type Response struct {
	Status  int         `json:"status"`
	Headers [][2]string `json:"headers"`
	Body    []byte      `json:"body"`
}

// Config opens one agent's core.
type Config struct {
	Dir        string  `json:"dir"`
	Account    string  `json:"account"`
	DeviceCard []byte  `json:"device_card"`
	Session    *string `json:"session"`
	// BaseURL: the core lets only a loopback or .local server go unpinned; any other needs setup's pins.
	BaseURL string `json:"base_url,omitempty"`
}

// Agent is one open core.
type Agent struct {
	handle unsafe.Pointer
	host   cgo.Handle
}

func Open(c Config, h Host) (*Agent, error) {
	b, err := json.Marshal(c)
	if err != nil {
		return nil, err
	}
	hh := cgo.NewHandle(h)
	cb := C.CBytes(b)
	defer C.free(cb)
	var (
		handle unsafe.Pointer
		e      *C.uint8_t
		elen   C.size_t
	)
	code := C.open_agent((*C.uint8_t)(cb), C.size_t(len(b)), C.uintptr_t(hh), &handle, &e, &elen)
	if code != C.NOO_AGENT_OK {
		hh.Delete()
		if e != nil {
			msg := C.GoBytes(unsafe.Pointer(e), C.int(elen))
			C.noo_agent_free(e, elen)
			return nil, errors.New(string(msg))
		}
		return nil, fmt.Errorf("noo-agent: open failed (%d)", int(code))
	}
	return &Agent{handle: handle, host: hh}, nil
}

// Call sends one command ({"cmd": ...}); the answer's "ok", or its "error" as an error.
func (a *Agent) Call(command any) (json.RawMessage, error) {
	b, err := json.Marshal(command)
	if err != nil {
		return nil, err
	}
	cb := C.CBytes(b)
	defer C.free(cb)
	var (
		out  *C.uint8_t
		olen C.size_t
	)
	if code := C.noo_agent_call(a.handle, (*C.uint8_t)(cb), C.size_t(len(b)), &out, &olen); code != C.NOO_AGENT_OK {
		return nil, fmt.Errorf("noo-agent: call failed (%d)", int(code))
	}
	answer := C.GoBytes(unsafe.Pointer(out), C.int(olen))
	C.noo_agent_free(out, olen)
	var v struct {
		OK    json.RawMessage `json:"ok"`
		Error *string         `json:"error"`
	}
	if err := json.Unmarshal(answer, &v); err != nil {
		return nil, err
	}
	if v.Error != nil {
		return nil, errors.New(*v.Error)
	}
	return v.OK, nil
}

// Pure runs a command that needs no agent open (D26: an invitation link read, its 4 words): the answer's "ok".
func Pure(command any) (json.RawMessage, error) {
	b, err := json.Marshal(command)
	if err != nil {
		return nil, err
	}
	cb := C.CBytes(b)
	defer C.free(cb)
	var (
		out  *C.uint8_t
		olen C.size_t
	)
	if code := C.noo_agent_pure((*C.uint8_t)(cb), C.size_t(len(b)), &out, &olen); code != C.NOO_AGENT_OK {
		return nil, fmt.Errorf("noo-agent: pure failed (%d)", int(code))
	}
	answer := C.GoBytes(unsafe.Pointer(out), C.int(olen))
	C.noo_agent_free(out, olen)
	var v struct {
		OK    json.RawMessage `json:"ok"`
		Error *string         `json:"error"`
	}
	if err := json.Unmarshal(answer, &v); err != nil {
		return nil, err
	}
	if v.Error != nil {
		return nil, errors.New(*v.Error)
	}
	return v.OK, nil
}

// Close lets go of the store; the Agent is not used again.
func (a *Agent) Close() {
	if a.handle != nil {
		C.noo_agent_close(a.handle)
		a.handle = nil
		a.host.Delete()
	}
}

const (
	opSend     = 1
	opSign     = 2
	opDH       = 3
	opStoreKey = 4
)

//export goHostCall
func goHostCall(ctx C.uintptr_t, op C.uint32_t, input *C.uint8_t, n C.size_t, out **C.uint8_t, outLen *C.size_t) C.int32_t {
	h := cgo.Handle(ctx).Value().(Host)
	in := C.GoBytes(unsafe.Pointer(input), C.int(n))
	var (
		answer []byte
		err    error
	)
	switch op {
	case opSend:
		var r Request
		if err = json.Unmarshal(in, &r); err == nil {
			var resp Response
			if resp, err = h.Send(r); err == nil {
				answer, err = json.Marshal(resp)
			}
		}
	case opSign:
		answer, err = h.Sign(in)
	case opDH:
		answer, err = h.DH(in)
	case opStoreKey:
		answer, err = h.StoreKey()
	default:
		return C.NOO_AGENT_BAD_ARGUMENT
	}
	if err != nil {
		return C.NOO_AGENT_FAILED
	}
	p := C.noo_agent_alloc(C.size_t(len(answer)))
	if len(answer) > 0 {
		copy(unsafe.Slice((*byte)(unsafe.Pointer(p)), len(answer)), answer)
	}
	*out, *outLen = p, C.size_t(len(answer))
	return C.NOO_AGENT_OK
}
