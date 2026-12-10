package smsgate

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"strings"
)

type Protocol string

const (
	CMPP20 Protocol = "cmpp2.0"
	CMPP30 Protocol = "cmpp3.0"
	SMPP34 Protocol = "smpp3.4"
	SGIP12 Protocol = "sgip1.2"
	SMGP30 Protocol = "smgp3.0"
)

const (
	ResponseFlag uint32 = 0x80000000
	MaxPDUSize          = 64 * 1024
)

type Sequence struct {
	Node, Timestamp, Number uint32
}

type PDU struct {
	Command  uint32
	Status   uint32 // SMPP command_status
	Sequence Sequence
	Body     []byte
}

type commands struct {
	bind, close, ping, submit, deliver, report uint32
}

func (p Protocol) commands() (commands, error) {
	switch p {
	case CMPP20, CMPP30:
		return commands{bind: 1, close: 2, ping: 8, submit: 4, deliver: 5}, nil
	case SMPP34:
		return commands{bind: 9, close: 6, ping: 0x15, submit: 4, deliver: 5}, nil
	case SGIP12:
		return commands{bind: 1, close: 2, submit: 3, deliver: 4, report: 5}, nil
	case SMGP30:
		return commands{bind: 1, close: 6, ping: 4, submit: 2, deliver: 3}, nil
	default:
		return commands{}, fmt.Errorf("unknown protocol %q", p)
	}
}

func (p Protocol) headerSize() (int, error) {
	switch p {
	case CMPP20, CMPP30, SMGP30:
		return 12, nil
	case SMPP34:
		return 16, nil
	case SGIP12:
		return 20, nil
	default:
		return 0, fmt.Errorf("unknown protocol %q", p)
	}
}

func (p Protocol) ReadPDU(src io.Reader) (PDU, error) {
	size, err := p.headerSize()
	if err != nil {
		return PDU{}, err
	}
	var header [20]byte
	if _, err := io.ReadFull(src, header[:size]); err != nil {
		return PDU{}, err
	}
	r := decoder{data: header[:size]}
	length := r.u32()
	if length < uint32(size) || length > MaxPDUSize {
		return PDU{}, fmt.Errorf("%s: invalid PDU length %d", p, length)
	}
	packet := PDU{Command: r.u32()}
	switch p {
	case SMPP34:
		packet.Status = r.u32()
	case SGIP12:
		packet.Sequence.Node = r.u32()
		packet.Sequence.Timestamp = r.u32()
	}
	packet.Sequence.Number = r.u32()
	if length > uint32(size) {
		packet.Body = make([]byte, int(length)-size)
		if _, err := io.ReadFull(src, packet.Body); err != nil {
			return PDU{}, err
		}
	}
	return packet, nil
}

func (p Protocol) WritePDU(dst io.Writer, packet PDU) error {
	size, err := p.headerSize()
	if err != nil {
		return err
	}
	if len(packet.Body) > MaxPDUSize-size {
		return errors.New("PDU body is too large")
	}
	w := encoder{data: make([]byte, 0, size+len(packet.Body))}
	w.u32(uint32(size + len(packet.Body)))
	w.u32(packet.Command)
	switch p {
	case SMPP34:
		w.u32(packet.Status)
	case SGIP12:
		w.u32(packet.Sequence.Node)
		w.u32(packet.Sequence.Timestamp)
	}
	w.u32(packet.Sequence.Number)
	w.raw(packet.Body)
	n, err := dst.Write(w.data)
	if err == nil && n != len(w.data) {
		return io.ErrShortWrite
	}
	return err
}

type decoder struct {
	data []byte
	err  error
}

func (r *decoder) take(n int) []byte {
	if r.err != nil {
		return nil
	}
	if n < 0 || n > len(r.data) {
		r.err = io.ErrUnexpectedEOF
		return nil
	}
	part := r.data[:n]
	r.data = r.data[n:]
	return part
}

func (r *decoder) u8() byte {
	if b := r.take(1); b != nil {
		return b[0]
	}
	return 0
}

func (r *decoder) u16() uint16 {
	if b := r.take(2); b != nil {
		return binary.BigEndian.Uint16(b)
	}
	return 0
}

func (r *decoder) u32() uint32 {
	if b := r.take(4); b != nil {
		return binary.BigEndian.Uint32(b)
	}
	return 0
}

func (r *decoder) fixed(n int) string {
	return strings.TrimRight(string(r.take(n)), "\x00 ")
}

func (r *decoder) cstring(n int) string {
	if r.err != nil {
		return ""
	}
	end := strings.IndexByte(string(r.data[:min(n, len(r.data))]), 0)
	if end < 0 {
		r.err = fmt.Errorf("missing terminator in %d-byte C string", n)
		return ""
	}
	return string(r.take(end + 1)[:end])
}

func (r *decoder) done() error {
	if r.err == nil && len(r.data) != 0 {
		return fmt.Errorf("%d unexpected bytes", len(r.data))
	}
	return r.err
}

type encoder struct {
	data []byte
	err  error
}

func (w *encoder) u8(v byte)    { w.data = append(w.data, v) }
func (w *encoder) u16(v uint16) { w.data = binary.BigEndian.AppendUint16(w.data, v) }
func (w *encoder) u32(v uint32) { w.data = binary.BigEndian.AppendUint32(w.data, v) }
func (w *encoder) raw(v []byte) { w.data = append(w.data, v...) }

func (w *encoder) fail(err error) {
	if w.err == nil {
		w.err = err
	}
}

func (w *encoder) fixed(name, v string, n int) {
	if len(v) > n {
		w.fail(fmt.Errorf("%s exceeds %d bytes", name, n))
		return
	}
	w.data = append(w.data, v...)
	w.data = append(w.data, make([]byte, n-len(v))...)
}

func (w *encoder) cstring(name, v string, n int) {
	if len(v) >= n || strings.IndexByte(v, 0) >= 0 {
		w.fail(fmt.Errorf("%s must fit in a %d-byte C string", name, n))
		return
	}
	w.data = append(w.data, v...)
	w.u8(0)
}

func (w *encoder) counted(v []byte, maxLength int) {
	if len(v) > maxLength || len(v) > 255 {
		w.fail(fmt.Errorf("payload exceeds %d bytes", min(maxLength, 255)))
		return
	}
	w.u8(byte(len(v)))
	w.raw(v)
}

func (w *encoder) result(v uint32, wide bool) {
	if wide {
		w.u32(v)
	} else if v <= 255 {
		w.u8(byte(v))
	} else {
		w.fail(fmt.Errorf("result %d does not fit in one byte", v))
	}
}

type TLV struct {
	Tag   uint16
	Value []byte
}

func readTLVs(r *decoder) []TLV {
	var tlvs []TLV
	for len(r.data) > 0 && r.err == nil {
		tag := r.u16()
		value := r.take(int(r.u16()))
		if r.err == nil {
			tlvs = append(tlvs, TLV{Tag: tag, Value: value})
		}
	}
	return tlvs
}

func writeTLVs(w *encoder, tlvs []TLV) {
	for _, tlv := range tlvs {
		if len(tlv.Value) > 65535 || len(w.data)+len(tlv.Value)+4 > MaxPDUSize {
			w.fail(fmt.Errorf("TLV %#04x exceeds PDU size", tlv.Tag))
			return
		}
		w.u16(tlv.Tag)
		w.u16(uint16(len(tlv.Value)))
		w.raw(tlv.Value)
	}
}

func parameter(tlvs []TLV, tag uint16, size int) ([]byte, error) {
	for _, tlv := range tlvs {
		if tlv.Tag == tag {
			if size >= 0 && len(tlv.Value) != size {
				return nil, fmt.Errorf("TLV %#04x must contain %d bytes", tag, size)
			}
			return tlv.Value, nil
		}
	}
	return nil, nil
}
