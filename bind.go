package smsgate

import (
	"crypto/md5"
	"crypto/subtle"
	"errors"
	"fmt"
	"strconv"
	"time"
)

type Mode uint8

const (
	DefaultMode Mode = iota
	Transmitter
	Receiver
	Transceiver
)

type Account struct {
	User                   string
	Password               string
	Mode                   Mode
	SystemType             string // SMPP
	AddressRange           string // SMPP
	AddressTON, AddressNPI byte   // SMPP bind address
	NodeID                 uint32 // SGIP
}

type bindRequest struct {
	command        uint32
	user, password string
	mode           Mode
	digest         []byte
	timestamp      uint32
	version        byte
}

func (p Protocol) version() byte {
	switch p {
	case CMPP20:
		return 0x20
	case SMPP34:
		return 0x34
	default:
		return 0x30
	}
}

func (p Protocol) authWidths() (user, zeros int) {
	if p == SMGP30 {
		return 8, 7
	}
	return 6, 9
}

func digest(user string, zeros int, secret string, timestamp uint32) [16]byte {
	input := append([]byte(user), make([]byte, zeros)...)
	input = append(input, secret...)
	input = fmt.Appendf(input, "%010d", timestamp)
	return md5.Sum(input)
}

func (p Protocol) encodeBind(a Account, now time.Time) (PDU, error) {
	c, err := p.commands()
	if err != nil {
		return PDU{}, err
	}
	if a.User == "" || a.Password == "" {
		return PDU{}, errors.New("bind requires username and password")
	}
	if a.Mode > Transceiver {
		return PDU{}, fmt.Errorf("invalid bind mode %d", a.Mode)
	}
	var w encoder
	cmd := c.bind
	switch p {
	case SMPP34:
		switch a.Mode {
		case Transmitter:
			cmd = 2
		case Receiver:
			cmd = 1
		}
		w.cstring("system ID", a.User, 16)
		w.cstring("password", a.Password, 9)
		w.cstring("system type", a.SystemType, 13)
		w.u8(p.version())
		w.u8(a.AddressTON)
		w.u8(a.AddressNPI)
		w.cstring("address range", a.AddressRange, 41)
	case SGIP12:
		mode := byte(1)
		if a.Mode == Receiver {
			mode = 2
		} else if a.Mode == Transceiver {
			return PDU{}, errors.New("SGIP requires a bind direction")
		}
		w.u8(mode)
		w.fixed("login name", a.User, 16)
		w.fixed("password", a.Password, 16)
		w.fixed("reserve", "", 8)
	default:
		width, zeros := p.authWidths()
		timestamp, err := strconv.ParseUint(now.Format("0102150405"), 10, 32)
		if err != nil {
			return PDU{}, err
		}
		hash := digest(a.User, zeros, a.Password, uint32(timestamp))
		w.fixed("client ID", a.User, width)
		w.raw(hash[:])
		if p == SMGP30 {
			mode := byte(2)
			if a.Mode == Transmitter || a.Mode == Receiver {
				mode = byte(a.Mode - 1)
			}
			w.u8(mode)
			w.u32(uint32(timestamp))
			w.u8(p.version())
		} else {
			w.u8(p.version())
			w.u32(uint32(timestamp))
		}
	}
	return PDU{Command: cmd, Body: w.data}, w.err
}

func (p Protocol) decodeBind(packet PDU) (bindRequest, error) {
	r := decoder{data: packet.Body}
	b := bindRequest{command: packet.Command}
	c, err := p.commands()
	if err != nil {
		return b, err
	}
	if p == SMPP34 {
		switch packet.Command {
		case 1:
			b.mode = Receiver
		case 2:
			b.mode = Transmitter
		case 9:
			b.mode = Transceiver
		default:
			return b, errors.New("expected SMPP bind")
		}
	} else if packet.Command != c.bind {
		return b, fmt.Errorf("%s: expected a login request", p)
	}
	switch p {
	case SMPP34:
		b.user, b.password = r.cstring(16), r.cstring(9)
		r.cstring(13)
		b.version = r.u8()
		r.take(2)
		r.cstring(41)
	case SGIP12:
		b.mode = Mode(r.u8())
		if b.mode != Transmitter && b.mode != Receiver {
			return b, errors.New("unsupported SGIP login type")
		}
		b.user, b.password = r.fixed(16), r.fixed(16)
		r.take(8)
	default:
		width, _ := p.authWidths()
		b.user = r.fixed(width)
		b.digest = r.take(16)
		if p == SMGP30 {
			b.mode = Mode(r.u8()) + 1
			if b.mode < Transmitter || b.mode > Transceiver {
				return b, errors.New("invalid SMGP login mode")
			}
			b.timestamp, b.version = r.u32(), r.u8()
		} else {
			b.version, b.timestamp = r.u8(), r.u32()
		}
	}
	return b, r.done()
}

func (p Protocol) authenticate(b bindRequest, a Account) uint32 {
	if b.user == "" || a.User != b.user || a.Password == "" {
		if p == SMPP34 {
			return 0x0f
		}
		return 2
	}
	if p != SGIP12 && b.version != p.version() {
		if p == SMPP34 {
			return 0x0d
		}
		return 4
	}
	if a.Mode != DefaultMode && b.mode != DefaultMode && a.Mode != b.mode {
		if p == SMPP34 {
			return 0x0d
		}
		return 1
	}
	if p == SMPP34 || p == SGIP12 {
		if subtle.ConstantTimeCompare([]byte(b.password), []byte(a.Password)) == 1 {
			return 0
		}
		if p == SMPP34 {
			return 0x0e
		}
		return 3
	}
	_, zeros := p.authWidths()
	hash := digest(a.User, zeros, a.Password, b.timestamp)
	if subtle.ConstantTimeCompare(hash[:], b.digest) == 1 {
		return 0
	}
	return 3
}

func (p Protocol) bindResponse(req PDU, b bindRequest, systemID, password string, code uint32) (PDU, error) {
	resp := PDU{Command: req.Command | ResponseFlag, Sequence: req.Sequence}
	var w encoder
	switch p {
	case SMPP34:
		resp.Status = code
		if code == 0 {
			w.cstring("system ID", systemID, 16)
			writeTLVs(&w, []TLV{{Tag: 0x0210, Value: []byte{p.version()}}})
		}
	case SGIP12:
		w.result(code, false)
		w.fixed("reserve", "", 8)
	default:
		w.result(code, p != CMPP20)
		hash := [16]byte{}
		if code == 0 {
			input := make([]byte, 4, 20+len(password))
			input = append(input, b.digest...)
			input = append(input, password...)
			hash = md5.Sum(input)
		}
		w.raw(hash[:])
		w.u8(p.version())
	}
	resp.Body = w.data
	return resp, w.err
}

func (p Protocol) checkBindResponse(req, resp PDU, password string, verifyDigest bool) error {
	if resp.Command != req.Command|ResponseFlag || resp.Sequence != req.Sequence {
		return errors.New("unexpected bind response")
	}
	r := decoder{data: resp.Body}
	var code uint32
	switch p {
	case SMPP34:
		code = resp.Status
		if code == 0 {
			r.cstring(16)
			readTLVs(&r)
		}
	case SGIP12:
		code = uint32(r.u8())
		r.take(8)
	default:
		if p == CMPP20 {
			code = uint32(r.u8())
		} else {
			code = r.u32()
		}
		hash, version := r.take(16), r.u8()
		if r.err == nil && code == 0 {
			if version != p.version() {
				return fmt.Errorf("%s: peer selected version %#x", p, version)
			}
			if verifyDigest {
				b, err := p.decodeBind(req)
				if err != nil {
					return err
				}
				expected, err := p.bindResponse(req, b, "", password, 0)
				if err != nil {
					return err
				}
				if subtle.ConstantTimeCompare(hash, expected.Body[len(expected.Body)-17:len(expected.Body)-1]) != 1 {
					return errors.New("invalid peer bind authenticator")
				}
			}
		}
	}
	if code != 0 {
		return &StatusError{Protocol: p, Command: resp.Command, Code: code}
	}
	return r.done()
}
