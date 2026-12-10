package smsgate

import (
	"encoding/hex"
	"errors"
	"fmt"
)

type Kind uint8

const (
	Submit Kind = iota + 1
	Deliver
	Report
)

type Message struct {
	Kind                      Kind
	ID                        string // Hexadecimal wire ID for CMPP, SGIP and SMGP, textual ID for SMPP.
	From                      string
	To                        []string
	Service                   string
	Body                      []byte // Wire payload, including a user data header when UDHI is set.
	DCS                       byte
	PID                       byte
	UDHI                      bool
	Priority                  byte
	RegisteredDelivery        byte
	PacketTotal, PacketNumber byte
	TLVs                      []TLV
	Receipt                   *Receipt

	Billing                     Billing
	Provider                    string
	ValidUntil, Schedule        string
	LinkID, Reserve             string
	SourceType, DestinationType byte
	MessageType                 byte
	ReceiveTime                 string
	SMPP                        SMPPFields
}

type Billing struct {
	Address, FeeType, FeeCode, FixedFee                  string
	UserType, TerminalType, Agent, MoreToMT, SGIPFeeType byte
}

type SMPPFields struct {
	SourceTON, SourceNPI, DestinationTON, DestinationNPI byte
	ESMClass, ReplaceIfPresent, DefaultMessageID         byte
}

type Receipt struct {
	ID, Status, SubmittedAt, DoneAt, ErrorCode string
	Destination, Submitted, Delivered          string
	Text                                       string
	SMSCSequence                               uint32
	State, Error, Type                         byte
}

type Result struct {
	ID       string
	Code     uint32
	Sequence Sequence
}

type StatusError struct {
	Protocol Protocol
	Command  uint32
	Code     uint32
}

func (e *StatusError) Error() string {
	return fmt.Sprintf("%s command %#08x rejected with status %d (%#x)", e.Protocol, e.Command, e.Code, e.Code)
}

func (p Protocol) EncodeMessage(m Message) (PDU, error) {
	c, err := p.commands()
	if err != nil {
		return PDU{}, err
	}
	var cmd uint32
	switch m.Kind {
	case Submit:
		cmd = c.submit
	case Deliver:
		cmd = c.deliver
	case Report:
		cmd = c.report
		if cmd == 0 {
			cmd = c.deliver
		}
		if m.Receipt == nil {
			return PDU{}, errors.New("report requires receipt")
		}
	default:
		return PDU{}, fmt.Errorf("unknown message kind %d", m.Kind)
	}
	if m.Kind != Report && (len(m.To) == 0 || len(m.To) > 100) {
		return PDU{}, errors.New("a message requires 1 to 100 destinations")
	}
	if m.Kind == Deliver || (m.Kind != Report && p == SMPP34) || (m.Kind == Report && p != SGIP12) {
		if len(m.To) != 1 {
			return PDU{}, errors.New("command requires exactly one destination")
		}
	}
	for _, to := range m.To {
		if to == "" {
			return PDU{}, errors.New("empty destination address")
		}
	}
	var w encoder
	switch p {
	case CMPP20, CMPP30:
		p.encodeCMPP(&w, m)
	case SMPP34:
		encodeSMPP(&w, m)
	case SGIP12:
		encodeSGIP(&w, m)
	case SMGP30:
		encodeSMGP(&w, m)
	}
	return PDU{Command: cmd, Body: w.data}, w.err
}

func (p Protocol) DecodeMessage(packet PDU) (Message, error) {
	c, err := p.commands()
	if err != nil {
		return Message{}, err
	}
	r := decoder{data: packet.Body}
	var m Message
	switch {
	case packet.Command == c.submit:
		m.Kind = Submit
	case packet.Command == c.deliver:
		m.Kind = Deliver
	case c.report != 0 && packet.Command == c.report:
		m.Kind = Report
	default:
		return Message{}, fmt.Errorf("%s command %#08x is not a message", p, packet.Command)
	}
	switch p {
	case CMPP20, CMPP30:
		p.decodeCMPP(&r, &m)
	case SMPP34:
		decodeSMPP(&r, &m)
	case SGIP12:
		m.ID = sequenceID(packet.Sequence)
		decodeSGIP(&r, &m)
	case SMGP30:
		decodeSMGP(&r, &m)
	}
	if err := r.done(); err != nil {
		return Message{}, fmt.Errorf("%s command %#08x: %w", p, packet.Command, err)
	}
	return m, nil
}

func (p Protocol) EncodeResult(request PDU, result Result) (PDU, error) {
	response := PDU{Command: request.Command | ResponseFlag, Sequence: request.Sequence}
	var w encoder
	switch p {
	case CMPP20, CMPP30:
		writeID(&w, result.ID, 8)
		w.result(result.Code, p == CMPP30)
	case SMGP30:
		writeID(&w, result.ID, 10)
		w.u32(result.Code)
	case SGIP12:
		w.result(result.Code, false)
		w.fixed("reserve", "", 8)
	case SMPP34:
		response.Status = result.Code
		if result.Code == 0 {
			w.cstring("message ID", result.ID, 65)
		}
	default:
		return PDU{}, fmt.Errorf("unknown protocol %q", p)
	}
	response.Body = w.data
	return response, w.err
}

func (p Protocol) DecodeResult(response PDU) (Result, error) {
	result := Result{Sequence: response.Sequence}
	r := decoder{data: response.Body}
	switch p {
	case SMPP34:
		result.Code = response.Status
		if len(r.data) != 0 || result.Code == 0 {
			result.ID = r.cstring(65)
			// Some peers include optional parameters in the submit response.
			readTLVs(&r)
		}
	case CMPP20, CMPP30:
		result.ID = readID(&r, 8)
		if p == CMPP30 {
			result.Code = r.u32()
		} else {
			result.Code = uint32(r.u8())
		}
	case SMGP30:
		result.ID, result.Code = readID(&r, 10), r.u32()
	case SGIP12:
		result.ID, result.Code = sequenceID(response.Sequence), uint32(r.u8())
		r.take(8)
	default:
		return Result{}, fmt.Errorf("unknown protocol %q", p)
	}
	return result, r.done()
}

func readID(r *decoder, n int) string {
	return hex.EncodeToString(r.take(n))
}

func writeID(w *encoder, id string, n int) {
	if id == "" {
		w.raw(make([]byte, n))
		return
	}
	b, err := hex.DecodeString(id)
	if err != nil || len(b) != n {
		w.fail(fmt.Errorf("message ID must be %d hexadecimal characters", 2*n))
		return
	}
	w.raw(b)
}

func sequenceID(s Sequence) string {
	var w encoder
	w.u32(s.Node)
	w.u32(s.Timestamp)
	w.u32(s.Number)
	return hex.EncodeToString(w.data)
}

func addresses(r *decoder, size int) []string {
	n := int(r.u8())
	if r.err != nil {
		return nil
	}
	if n == 0 || n > 100 {
		r.err = fmt.Errorf("invalid destination count %d", n)
		return nil
	}
	result := make([]string, n)
	for i := range result {
		result[i] = r.fixed(size)
	}
	return result
}

func writeAddresses(w *encoder, list []string, size int) {
	w.u8(byte(len(list)))
	for _, to := range list {
		w.fixed("destination", to, size)
	}
}

func udhi(value bool) byte {
	if value {
		return 1
	}
	return 0
}
