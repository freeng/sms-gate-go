package smsgate

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

var ErrClosed = errors.New("SMS session closed")

// Handler returns the acknowledgement for the peer's message. An error sends a
// protocol-specific failure status. A session invokes its handlers serially.
type Handler func(context.Context, *Session, Message) (Result, error)

// PDUHandler handles additional requests such as CMPP_QUERY and SMPP data_sm.
// Return nil to leave the request unanswered (or send generic_nack for SMPP).
type PDUHandler func(context.Context, *Session, PDU) *PDU

type SessionConfig struct {
	Handler         Handler
	HandlePDU       PDUHandler
	Window          int
	ReceiveQueue    int
	KeepAlive       time.Duration // Zero uses 30 seconds. A negative value disables heartbeats.
	Timeout         time.Duration
	OverloadRetries int // Explicit peer throttling responses only.
	RetryDelay      time.Duration
	OnError         func(error) // May be called concurrently.
}

func (cfg SessionConfig) defaults() SessionConfig {
	if cfg.Window <= 0 {
		cfg.Window = 16
	}
	if cfg.ReceiveQueue <= 0 {
		cfg.ReceiveQueue = 64
	}
	if cfg.KeepAlive == 0 {
		cfg.KeepAlive = 30 * time.Second
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = 10 * time.Second
	}
	if cfg.RetryDelay <= 0 {
		cfg.RetryDelay = time.Second
	}
	return cfg
}

type Session struct {
	conn      net.Conn
	protocol  Protocol
	user      string
	mode      Mode
	server    bool
	node      uint32
	namespace string
	cfg       SessionConfig
	ctx       context.Context
	cancel    context.CancelCauseFunc

	next      atomic.Uint32
	concatRef atomic.Uint32
	lastRead  atomic.Int64
	writeSlot chan struct{}
	window    chan struct{}
	batchSlot chan struct{}
	inbound   chan PDU

	pendingMu sync.Mutex
	pending   map[Sequence]pendingRequest
}

type pendingRequest struct {
	command uint32
	reply   chan PDU
}

func newSession(ctx context.Context, conn net.Conn, p Protocol, user string, mode Mode, server bool, node uint32, first uint32, cfg SessionConfig) *Session {
	ctx, cancel := context.WithCancelCause(ctx)
	s := &Session{
		conn: conn, protocol: p, user: user, mode: mode, server: server, node: node, cfg: cfg, ctx: ctx, cancel: cancel,
		window: make(chan struct{}, cfg.Window), writeSlot: make(chan struct{}, 1), batchSlot: make(chan struct{}, 1),
		inbound: make(chan PDU, cfg.ReceiveQueue), pending: make(map[Sequence]pendingRequest),
	}
	s.namespace = newNamespace()
	s.next.Store(first)
	s.lastRead.Store(time.Now().UnixNano())
	context.AfterFunc(ctx, func() { conn.Close() })
	go s.readLoop()
	go s.handleLoop()
	c, _ := p.commands()
	if c.ping != 0 && cfg.KeepAlive > 0 {
		go s.keepAlive(c.ping)
	}
	return s
}

func (s *Session) Protocol() Protocol    { return s.protocol }
func (s *Session) User() string          { return s.user }
func (s *Session) RemoteAddr() net.Addr  { return s.conn.RemoteAddr() }
func (s *Session) Done() <-chan struct{} { return s.ctx.Done() }
func (s *Session) Err() error            { return context.Cause(s.ctx) }

func (s *Session) Close() error {
	s.cancel(ErrClosed)
	return nil
}

// Unbind sends the protocol's close command and then closes the connection.
func (s *Session) Unbind(ctx context.Context) error {
	c, _ := s.protocol.commands()
	response, err := s.Request(ctx, PDU{Command: c.close})
	s.Close()
	if err == nil && response.Status != 0 {
		err = &StatusError{Protocol: s.protocol, Command: response.Command, Code: response.Status}
	}
	return err
}

func (s *Session) sequence() Sequence {
	// Keep SMPP sequences in the positive 31-bit range.
	for {
		n := s.next.Add(1)
		if s.protocol == SMPP34 {
			n &= 0x7fffffff
		}
		if n != 0 {
			return makeSequence(s.protocol, s.node, n)
		}
	}
}

func makeSequence(p Protocol, node, n uint32) Sequence {
	seq := Sequence{Number: n}
	if p == SGIP12 {
		t := time.Now()
		seq.Node = node
		seq.Timestamp = uint32(t.Month())*100000000 + uint32(t.Day())*1000000 +
			uint32(t.Hour())*10000 + uint32(t.Minute())*100 + uint32(t.Second())
	}
	return seq
}

// Request allocates a sequence and waits for the corresponding response.
func (s *Session) Request(ctx context.Context, req PDU) (PDU, error) {
	return s.request(ctx, req, true)
}

func (s *Session) request(ctx context.Context, req PDU, useWindow bool) (PDU, error) {
	if req.Command == 0 || req.Command&ResponseFlag != 0 {
		return PDU{}, errors.New("expected request command")
	}
	ctx, cancel := context.WithTimeout(ctx, s.cfg.Timeout)
	defer cancel()
	if useWindow {
		if err := s.reserveWindow(ctx, 1); err != nil {
			return PDU{}, err
		}
		defer s.releaseWindow(1)
	}

	sequence, entry, err := s.startRequest(ctx, req)
	if err != nil {
		return PDU{}, err
	}
	defer s.removePending(sequence)
	return s.awaitReply(ctx, entry)
}

func (s *Session) reserveWindow(ctx context.Context, slots int) error {
	if slots > 1 {
		// Only one batch can hold a partial reservation.
		select {
		case s.batchSlot <- struct{}{}:
			defer func() { <-s.batchSlot }()
		case <-ctx.Done():
			return ctx.Err()
		case <-s.Done():
			return s.Err()
		}
	}
	for i := range slots {
		select {
		case s.window <- struct{}{}:
		case <-ctx.Done():
			s.releaseWindow(i)
			return ctx.Err()
		case <-s.Done():
			s.releaseWindow(i)
			return s.Err()
		}
	}
	return nil
}

func (s *Session) releaseWindow(slots int) {
	for range slots {
		<-s.window
	}
}

func (s *Session) startRequest(ctx context.Context, req PDU) (Sequence, pendingRequest, error) {
	req.Sequence = s.sequence()
	entry := pendingRequest{command: req.Command | ResponseFlag, reply: make(chan PDU, 1)}
	s.pendingMu.Lock()
	s.pending[req.Sequence] = entry
	s.pendingMu.Unlock()
	if err := s.write(ctx, req); err != nil {
		s.removePending(req.Sequence)
		return Sequence{}, pendingRequest{}, err
	}
	return req.Sequence, entry, nil
}

func (s *Session) removePending(sequence Sequence) {
	s.pendingMu.Lock()
	delete(s.pending, sequence)
	s.pendingMu.Unlock()
}

func (s *Session) awaitReply(ctx context.Context, entry pendingRequest) (PDU, error) {
	// Keep already received acknowledgements when a batch times out.
	select {
	case resp := <-entry.reply:
		return s.checkReply(resp)
	default:
	}
	select {
	case resp := <-entry.reply:
		return s.checkReply(resp)
	case <-ctx.Done():
		return PDU{}, ctx.Err()
	case <-s.Done():
		// A peer may send unbind_resp and close the socket immediately.
		select {
		case resp := <-entry.reply:
			return s.checkReply(resp)
		default:
			return PDU{}, s.Err()
		}
	}
}

func (s *Session) checkReply(resp PDU) (PDU, error) {
	if s.protocol == SMPP34 && resp.Command == ResponseFlag {
		return PDU{}, &StatusError{Protocol: s.protocol, Command: resp.Command, Code: resp.Status}
	}
	return resp, nil
}

func (s *Session) write(ctx context.Context, packet PDU) error {
	header, _ := s.protocol.headerSize()
	if len(packet.Body) > MaxPDUSize-header {
		return errors.New("PDU body is too large")
	}
	select {
	case s.writeSlot <- struct{}{}:
		defer func() { <-s.writeSlot }()
	case <-ctx.Done():
		return ctx.Err()
	case <-s.Done():
		return s.Err()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := s.Err(); err != nil {
		return err
	}
	deadline := time.Now().Add(s.cfg.Timeout)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	if err := s.conn.SetWriteDeadline(deadline); err != nil {
		s.cancel(err)
		return err
	}
	if err := s.protocol.WritePDU(s.conn, packet); err != nil {
		s.cancel(err)
		return err
	}
	return nil
}

func (s *Session) readLoop() {
	c, _ := s.protocol.commands()
	for {
		packet, err := s.protocol.ReadPDU(s.conn)
		if err != nil {
			s.cancel(err)
			return
		}
		s.lastRead.Store(time.Now().UnixNano())
		if packet.Command&ResponseFlag != 0 {
			s.pendingMu.Lock()
			req, ok := s.pending[packet.Sequence]
			if !ok && s.protocol == SGIP12 {
				for sequence, candidate := range s.pending {
					if sequence.Node == packet.Sequence.Node && sequence.Number == packet.Sequence.Number {
						req, ok = candidate, true
						break
					}
				}
			}
			s.pendingMu.Unlock()
			if ok && (packet.Command == req.command || (s.protocol == SMPP34 && packet.Command == ResponseFlag)) {
				select {
				case req.reply <- packet:
				default:
				}
			}
			continue
		}

		if packet.Command == c.close || (c.ping != 0 && packet.Command == c.ping) {
			reply := PDU{Command: packet.Command | ResponseFlag, Sequence: packet.Sequence}
			if s.protocol == CMPP20 || s.protocol == CMPP30 {
				if packet.Command == c.ping {
					reply.Body = []byte{0}
				}
			}
			if err := s.write(s.ctx, reply); err != nil {
				return
			}
			if packet.Command == c.close {
				s.cancel(ErrClosed)
				return
			}
			continue
		}

		select {
		case s.inbound <- packet:
		case <-s.Done():
			return
		default:
			if err := s.reject(packet, s.overloadCode()); err != nil {
				s.cancel(err)
				return
			}
		}
	}
}

func (s *Session) handleLoop() {
	for {
		select {
		case <-s.Done():
			return
		case packet := <-s.inbound:
			if s.ctx.Err() != nil {
				return
			}
			if err := s.handle(packet); err != nil && s.cfg.OnError != nil {
				s.cfg.OnError(err)
			}
		}
	}
}

func (s *Session) keepAlive(command uint32) {
	ticker := time.NewTicker(s.cfg.KeepAlive)
	defer ticker.Stop()
	for {
		select {
		case <-s.Done():
			return
		case t := <-ticker.C:
			if t.Sub(time.Unix(0, s.lastRead.Load())) < s.cfg.KeepAlive {
				continue
			}
			resp, err := s.request(s.ctx, PDU{Command: command}, false)
			if err == nil && resp.Status != 0 {
				err = &StatusError{Protocol: s.protocol, Command: resp.Command, Code: resp.Status}
			}
			if err != nil {
				s.cancel(fmt.Errorf("heartbeat: %w", err))
				return
			}
		}
	}
}

func (s *Session) allows(kind Kind, outbound bool) bool {
	if s.mode == DefaultMode || s.mode == Transceiver {
		return true
	}
	// The bind direction describes the client. SMPP and SMGP deliver in the
	// other direction, while SGIP uses a second connection initiated by the SMG.
	fromClient := outbound != s.server
	if s.protocol == SGIP12 {
		return fromClient && ((s.mode == Transmitter) == (kind == Submit))
	}
	return (fromClient == (kind == Submit)) && ((s.mode == Transmitter) == (kind == Submit))
}

func (s *Session) isMessage(command uint32) bool {
	c, _ := s.protocol.commands()
	return command == c.submit || command == c.deliver || (c.report != 0 && command == c.report)
}

func (s *Session) handle(packet PDU) error {
	if !s.isMessage(packet.Command) {
		if s.cfg.HandlePDU != nil {
			if reply := s.cfg.HandlePDU(s.ctx, s, packet); reply != nil {
				reply.Sequence = packet.Sequence
				return s.write(s.ctx, *reply)
			}
		}
		return s.reject(packet, 3)
	}
	m, err := s.protocol.DecodeMessage(packet)
	if err != nil {
		return errors.Join(err, s.reject(packet, s.invalidCode()))
	}
	if !s.allows(m.Kind, false) {
		return errors.Join(errors.New("message direction is incompatible with bind mode"), s.reject(packet, s.invalidCode()))
	}
	if s.cfg.Handler == nil {
		return s.reject(packet, s.failureCode())
	}
	result, handlerErr := s.cfg.Handler(s.ctx, s, m)
	if handlerErr != nil && result.Code == 0 {
		result.Code = s.failureCode()
	}
	if m.Kind != Submit && result.ID == "" && s.protocol != SMPP34 {
		result.ID = m.ID
	}
	if m.Kind == Submit && result.Code == 0 && s.protocol != SGIP12 && result.ID == "" {
		return errors.Join(errors.New("successful submit requires a message ID"), s.reject(packet, s.failureCode()))
	}
	reply, err := s.protocol.EncodeResult(packet, result)
	if err != nil {
		return errors.Join(handlerErr, err, s.reject(packet, s.failureCode()))
	}
	return errors.Join(handlerErr, s.write(s.ctx, reply))
}

func (s *Session) reject(packet PDU, status uint32) error {
	if s.isMessage(packet.Command) {
		if s.protocol == CMPP20 || s.protocol == CMPP30 || s.protocol == SMGP30 {
			c, _ := s.protocol.commands()
			if packet.Command == c.deliver {
				width := 8
				if s.protocol == SMGP30 {
					width = 10
				}
				if len(packet.Body) >= width {
					r := decoder{data: packet.Body}
					reply, err := s.protocol.EncodeResult(packet, Result{ID: readID(&r, width), Code: status})
					if err != nil {
						return err
					}
					return s.write(s.ctx, reply)
				}
			}
		}
		reply, err := s.protocol.EncodeResult(packet, Result{Code: status})
		if err != nil {
			return err
		}
		return s.write(s.ctx, reply)
	}
	if s.protocol == SMPP34 {
		return s.write(s.ctx, PDU{Command: ResponseFlag, Sequence: packet.Sequence, Status: status})
	}
	return nil
}

func (s *Session) overloadCode() uint32 {
	switch s.protocol {
	case CMPP20, CMPP30:
		return 8
	case SGIP12, SMPP34:
		return 88
	default:
		return 101
	}
}

func (s *Session) invalidCode() uint32 {
	switch s.protocol {
	case SMPP34:
		return 2
	case SMGP30:
		return 102
	default:
		return 1
	}
}

func (s *Session) failureCode() uint32 {
	switch s.protocol {
	case SMPP34:
		return 8
	case SMGP30:
		return 999
	default:
		return 9
	}
}

// Send transmits one wire message and returns the acknowledgement. It retries
// only explicit throttle responses, since a timeout can mean the peer accepted
// the message and its acknowledgement was lost.
func (s *Session) Send(ctx context.Context, message Message) (Result, error) {
	if !s.allows(message.Kind, true) {
		return Result{}, errors.New("message direction is incompatible with bind mode")
	}
	pdu, err := s.protocol.EncodeMessage(message)
	if err != nil {
		return Result{}, err
	}
	return s.sendPDU(ctx, pdu)
}

func (s *Session) sendPDU(ctx context.Context, pdu PDU) (Result, error) {
	return s.sendPDUWithRetries(ctx, pdu, s.cfg.OverloadRetries)
}

func (s *Session) sendPDUWithRetries(ctx context.Context, pdu PDU, retries int) (Result, error) {
	for attempt := 0; ; attempt++ {
		resp, err := s.Request(ctx, pdu)
		if err != nil {
			return Result{}, err
		}
		result, err := s.protocol.DecodeResult(resp)
		if err != nil || result.Code == 0 {
			return result, err
		}
		if !s.retryable(result) || attempt >= retries {
			return result, &StatusError{Protocol: s.protocol, Command: resp.Command, Code: result.Code}
		}
		if err := waitDelay(ctx, s.Done(), s.cfg.RetryDelay); err != nil {
			return result, err
		}
	}
}

func (s *Session) retryable(result Result) bool {
	return s.protocol != SMGP30 && result.Code == s.overloadCode()
}

// SendText encodes and splits the message, returning acknowledgements in
// segment order. On error, only segments with decoded acknowledgements are returned.
func (s *Session) SendText(ctx context.Context, template Message, value string, options TextOptions) ([]Result, error) {
	parts, err := s.protocol.SplitText(template, value, options, byte(s.concatRef.Add(1)))
	if err != nil {
		return nil, err
	}
	return s.sendParts(ctx, parts)
}

// SendBinary sends an SMS binary payload and preserves any application UDH.
func (s *Session) SendBinary(ctx context.Context, message Message) ([]Result, error) {
	parts, err := SplitBinary(message, byte(s.concatRef.Add(1)))
	if err != nil {
		return nil, err
	}
	return s.sendParts(ctx, parts)
}

func (s *Session) sendParts(ctx context.Context, parts []Message) ([]Result, error) {
	if !s.allows(parts[0].Kind, true) {
		return nil, errors.New("message direction is incompatible with bind mode")
	}
	packets := make([]PDU, len(parts))
	for i, part := range parts {
		packet, err := s.protocol.EncodeMessage(part)
		if err != nil {
			return nil, err
		}
		packets[i] = packet
	}
	if len(packets) > cap(s.window) {
		results := make([]Result, 0, len(packets))
		for _, packet := range packets {
			result, err := s.sendPDU(ctx, packet)
			if result.Sequence != (Sequence{}) {
				results = append(results, result)
			}
			if err != nil {
				return results, err
			}
		}
		return results, nil
	}

	responses, batchErr := s.requestParts(ctx, packets)
	results := make([]Result, 0, len(responses))
	var resultErr error
	for i, response := range responses {
		if response.Command == 0 {
			continue
		}
		result, err := s.protocol.DecodeResult(response)
		if err == nil && result.Code != 0 {
			err = &StatusError{Protocol: s.protocol, Command: response.Command, Code: result.Code}
			if batchErr == nil && s.retryable(result) && s.cfg.OverloadRetries > 0 {
				if err = waitDelay(ctx, s.Done(), s.cfg.RetryDelay); err == nil {
					retry, retryErr := s.sendPDUWithRetries(ctx, packets[i], s.cfg.OverloadRetries-1)
					if retry.Sequence != (Sequence{}) {
						result = retry
					}
					err = retryErr
				}
			}
		}
		if result.Sequence != (Sequence{}) {
			results = append(results, result)
		}
		if err != nil {
			resultErr = errors.Join(resultErr, fmt.Errorf("segment %d: %w", i+1, err))
		}
	}
	return results, errors.Join(batchErr, resultErr)
}

func (s *Session) requestParts(ctx context.Context, packets []PDU) ([]PDU, error) {
	ctx, cancel := context.WithTimeout(ctx, s.cfg.Timeout)
	defer cancel()
	slots := min(len(packets), cap(s.window))
	if err := s.reserveWindow(ctx, slots); err != nil {
		return nil, err
	}
	defer s.releaseWindow(slots)

	// Some peers only acknowledge fragments once the whole message is assembled.
	sequences := make([]Sequence, 0, len(packets))
	entries := make([]pendingRequest, 0, len(packets))
	var batchErr error
	for i, packet := range packets {
		sequence, entry, err := s.startRequest(ctx, packet)
		if err != nil {
			batchErr = fmt.Errorf("send segment %d: %w", i+1, err)
			break
		}
		sequences = append(sequences, sequence)
		entries = append(entries, entry)
	}
	responses := make([]PDU, len(entries))
	for i, entry := range entries {
		response, err := s.awaitReply(ctx, entry)
		s.removePending(sequences[i])
		responses[i] = response
		if err != nil && batchErr == nil {
			batchErr = fmt.Errorf("acknowledge segment %d: %w", i+1, err)
		}
	}
	return responses, batchErr
}

// Assemble combines messages received on this session. Use the package-level
// Assemble with a shared namespace when a peer can spread segments over links.
func (s *Session) Assemble(ctx context.Context, store SegmentStore, message Message) (Message, bool, error) {
	return Assemble(ctx, store, s.protocol, s.namespace, message)
}

func waitDelay(ctx context.Context, done <-chan struct{}, delay time.Duration) error {
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-done:
		return ErrClosed
	case <-timer.C:
		return nil
	}
}
