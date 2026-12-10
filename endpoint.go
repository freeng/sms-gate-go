package smsgate

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"time"
)

type DialFunc func(context.Context, string, string) (net.Conn, error)

type Client struct {
	Protocol         Protocol
	Address          string
	Account          Account
	Session          SessionConfig
	DialContext      DialFunc
	VerifyPeerDigest bool
	ReconnectDelay   time.Duration
	OnConnect        func(*Session)
}

func (c Client) Dial(ctx context.Context) (*Session, error) {
	cfg := c.Session.defaults()
	if c.Address == "" {
		return nil, errors.New("client requires an address")
	}
	req, err := c.Protocol.encodeBind(c.Account, time.Now())
	if err != nil {
		return nil, err
	}
	start := uint32(1)
	if c.Protocol == SGIP12 {
		start = sgipSequence()
	}
	req.Sequence = makeSequence(c.Protocol, c.Account.NodeID, start)
	dial := c.DialContext
	if dial == nil {
		dialer := &net.Dialer{}
		dial = dialer.DialContext
	}
	bindCtx, cancel := context.WithTimeout(ctx, cfg.Timeout)
	defer cancel()
	conn, err := dial(bindCtx, "tcp", c.Address)
	if err != nil {
		return nil, err
	}
	ok := false
	defer func() {
		if !ok {
			conn.Close()
		}
	}()
	stop, err := bindDeadline(bindCtx, conn)
	if err != nil {
		return nil, err
	}
	defer stop()
	if err := c.Protocol.WritePDU(conn, req); err != nil {
		return nil, fmt.Errorf("write bind: %w", err)
	}
	reply, err := c.Protocol.ReadPDU(conn)
	if err != nil {
		return nil, fmt.Errorf("read bind response: %w", err)
	}
	if err := c.Protocol.checkBindResponse(req, reply, c.Account.Password, c.VerifyPeerDigest); err != nil {
		return nil, err
	}
	if err := finishBind(bindCtx, conn, stop); err != nil {
		return nil, err
	}
	bind, err := c.Protocol.decodeBind(req)
	if err != nil {
		return nil, err
	}
	ok = true
	return newSession(ctx, conn, c.Protocol, c.Account.User, bind.mode, false, c.Account.NodeID, start, cfg), nil
}

// Run keeps one bound session online until ctx is cancelled. Multiple links can
// run independently. OnConnect runs synchronously and should return promptly.
func (c Client) Run(ctx context.Context) error {
	cfg := c.Session.defaults()
	if c.Address == "" {
		return errors.New("client requires an address")
	}
	if _, err := c.Protocol.encodeBind(c.Account, time.Now()); err != nil {
		return err
	}
	delay := c.ReconnectDelay
	if delay <= 0 {
		delay = 3 * time.Second
	}
	for ctx.Err() == nil {
		session, err := c.Dial(ctx)
		if err == nil {
			if c.OnConnect != nil {
				c.OnConnect(session)
			}
			<-session.Done()
			err = session.Err()
		}
		if ctx.Err() == nil && cfg.OnError != nil {
			cfg.OnError(err)
		}
		if err := waitDelay(ctx, nil, delay); err != nil {
			return err
		}
	}
	return ctx.Err()
}

// LookupAccount selects credentials for the remote bind request.
type LookupAccount func(context.Context, string, Mode, net.Addr) (Account, bool)

type Server struct {
	Protocol       Protocol
	Mixed          bool // Select CMPP, SMPP, SGIP or SMGP from the initial bind PDU.
	SystemID       string
	Lookup         LookupAccount
	NodeID         uint32
	Session        SessionConfig
	MaxConnections int
	OnConnect      func(*Session)
}

// Serve owns the listener until it exits. Cancelling ctx closes the listener
// and all sessions. OnConnect can run concurrently for different connections.
func (s Server) Serve(ctx context.Context, listener net.Listener) error {
	if s.Lookup == nil {
		return errors.New("server requires account lookup")
	}
	if !s.Mixed {
		if _, err := s.Protocol.commands(); err != nil {
			return err
		}
	}
	if len(s.SystemID) >= 16 {
		return errors.New("server system ID exceeds SMPP limit")
	}
	s.Session = s.Session.defaults()
	if s.MaxConnections <= 0 {
		s.MaxConnections = 1024
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := context.AfterFunc(ctx, func() { listener.Close() })
	defer stop()
	defer listener.Close()
	active := make(chan struct{}, s.MaxConnections)
	for {
		conn, err := listener.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return err
		}
		select {
		case active <- struct{}{}:
			go func() {
				defer func() { <-active }()
				defer conn.Close()
				session, err := s.accept(ctx, conn)
				if err == nil {
					if s.OnConnect != nil {
						s.OnConnect(session)
					}
					<-session.Done()
					err = session.Err()
				}
				if ctx.Err() == nil && !errors.Is(err, ErrClosed) && !errors.Is(err, io.EOF) && s.Session.OnError != nil {
					s.Session.OnError(fmt.Errorf("%s: %w", conn.RemoteAddr(), err))
				}
			}()
		default:
			conn.Close()
		}
	}
}

func (s Server) accept(ctx context.Context, conn net.Conn) (*Session, error) {
	bindCtx, cancel := context.WithTimeout(ctx, s.Session.Timeout)
	defer cancel()
	stop, err := bindDeadline(bindCtx, conn)
	if err != nil {
		return nil, err
	}
	defer stop()
	p := s.Protocol
	var input io.Reader = conn
	if s.Mixed {
		var first [98]byte
		if _, err := io.ReadFull(conn, first[:8]); err != nil {
			return nil, err
		}
		length := binary.BigEndian.Uint32(first[:4])
		if length < 12 || length > uint32(len(first)) {
			return nil, fmt.Errorf("invalid bind PDU length %d", length)
		}
		if _, err := io.ReadFull(conn, first[8:length]); err != nil {
			return nil, err
		}
		p, err = detectProtocol(first[:length])
		if err != nil {
			return nil, err
		}
		input = bytes.NewReader(first[:length])
	}
	req, err := p.ReadPDU(input)
	if err != nil {
		return nil, err
	}
	if s.Mixed && p == CMPP30 && len(req.Body) == 27 && req.Body[22] == 0x20 {
		p = CMPP20
	}
	b, err := p.decodeBind(req)
	if err != nil {
		return nil, err
	}
	account, found := s.Lookup(bindCtx, b.user, b.mode, conn.RemoteAddr())
	if !found {
		account = Account{}
	}
	code := p.authenticate(b, account)
	systemID := s.SystemID
	if systemID == "" {
		systemID = "smsgate"
	}
	reply, err := p.bindResponse(req, b, systemID, account.Password, code)
	if err != nil {
		return nil, err
	}
	if err := p.WritePDU(conn, reply); err != nil {
		return nil, err
	}
	if code != 0 {
		return nil, &StatusError{Protocol: p, Command: reply.Command, Code: code}
	}
	if err := finishBind(bindCtx, conn, stop); err != nil {
		return nil, err
	}
	start, node := uint32(0), s.NodeID
	if p == SGIP12 {
		start = sgipSequence()
		if account.NodeID != 0 {
			node = account.NodeID
		}
	}
	return newSession(ctx, conn, p, account.User, b.mode, true, node, start, s.Session), nil
}

func bindDeadline(ctx context.Context, conn net.Conn) (func() bool, error) {
	deadline, _ := ctx.Deadline()
	if err := conn.SetDeadline(deadline); err != nil {
		return nil, err
	}
	return context.AfterFunc(ctx, func() { conn.Close() }), nil
}

func finishBind(ctx context.Context, conn net.Conn, stop func() bool) error {
	stop()
	if err := ctx.Err(); err != nil {
		return err
	}
	return conn.SetDeadline(time.Time{})
}

func sgipSequence() uint32 {
	var b [4]byte
	_, _ = rand.Read(b[:])
	return binary.BigEndian.Uint32(b[:])&0x7fffffff + 1
}

func detectProtocol(first []byte) (Protocol, error) {
	command := binary.BigEndian.Uint32(first[4:8])
	length := len(first)
	if length >= 16 && binary.BigEndian.Uint32(first[8:12]) == 0 {
		if command == 2 || command == 9 {
			return SMPP34, nil
		}
		// A receiver bind can coincide with any of the fixed login sizes.
		if command == 1 {
			bind, err := SMPP34.decodeBind(PDU{Command: command, Body: first[16:]})
			if err == nil && bind.user != "" && bind.version == SMPP34.version() {
				return SMPP34, nil
			}
		}
	}
	if command == 1 {
		switch length {
		case 39:
			return CMPP30, nil
		case 42:
			return SMGP30, nil
		case 61:
			return SGIP12, nil
		}
	}
	return "", fmt.Errorf("unknown bind command %#08x with length %d", command, length)
}
