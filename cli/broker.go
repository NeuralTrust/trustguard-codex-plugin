package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"runtime"
)

// The TrustSensor endpoint agent runs a local broker (TrustSensor's docs/broker.md). When it serves this hook on the device,
// the hook evaluates through it: the agent authenticates the device to TrustGuard and states who ran the hook (the MDM email
// of the OS account), so the device needs no API key. A broker that does not serve this hook here answers not_configured, and
// the hook evaluates with its own key as before.

const brokerProtocol = 1

// errNoBroker is a broker that is absent or does not serve this hook here: evaluate with the API key.
var errNoBroker = errors.New("no TrustSensor broker for this hook")

// errNoKey is no API key and no broker: nothing can evaluate.
var errNoKey = errors.New("no API key and no TrustSensor broker")

type brokerRequest struct {
	V    int             `json:"v"`
	Op   string          `json:"op"`
	Hook string          `json:"hook"`
	Body json.RawMessage `json:"body"`
}

type brokerAnswer struct {
	V       int             `json:"v"`
	OK      bool            `json:"ok"`
	Status  int             `json:"status"`
	Body    json.RawMessage `json:"body"`
	Error   string          `json:"error"`
	Message string          `json:"message"`
}

// defaultBrokerEndpoint is where the agent listens on this OS.
func defaultBrokerEndpoint() string {
	switch runtime.GOOS {
	case "windows":
		return `\\.\pipe\TrustSensor.Broker`
	case "linux":
		return "/run/trustsensor/broker.sock"
	default:
		return "/var/run/trustsensor/broker.sock"
	}
}

// viaBroker evaluates body through the broker at endpoint. errNoBroker means evaluate directly; any other error is the
// broker's or TrustGuard's failure, for the fail mode.
func viaBroker(ctx context.Context, endpoint string, body []byte) (*EvaluateResponse, error) {
	conn, err := dialBroker(ctx, endpoint)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", errNoBroker, err)
	}
	defer conn.Close()
	// Closing the connection ends a read or write the deadline overtakes, on every OS.
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()

	line, err := json.Marshal(brokerRequest{V: brokerProtocol, Op: "evaluate", Hook: brokerHook, Body: body})
	if err != nil {
		return nil, fmt.Errorf("encode broker request: %w", err)
	}
	if _, err := conn.Write(append(line, '\n')); err != nil {
		return nil, fmt.Errorf("call the TrustSensor broker: %w", err)
	}
	raw, err := bufio.NewReader(io.LimitReader(conn, maxResponseBytes+64<<10)).ReadBytes('\n')
	if err != nil && !(errors.Is(err, io.EOF) && len(raw) > 0) {
		if ctx.Err() != nil {
			return nil, fmt.Errorf("call the TrustSensor broker: %w", ctx.Err())
		}
		return nil, fmt.Errorf("read the TrustSensor broker's answer: %w", err)
	}
	var ans brokerAnswer
	if err := json.Unmarshal(raw, &ans); err != nil {
		return nil, fmt.Errorf("decode the TrustSensor broker's answer: %w", err)
	}
	if !ans.OK {
		switch ans.Error {
		case "not_configured", "unsupported":
			return nil, fmt.Errorf("%w: %s", errNoBroker, ans.Message)
		default:
			return nil, fmt.Errorf("TrustSensor broker %s: %s", ans.Error, ans.Message)
		}
	}
	if ans.Status != 200 {
		return nil, fmt.Errorf("trustguard HTTP %d", ans.Status)
	}
	var parsed EvaluateResponse
	if err := json.Unmarshal(ans.Body, &parsed); err != nil {
		return nil, fmt.Errorf("decode evaluate response: %w", err)
	}
	return &parsed, nil
}
