package smsgate

import (
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
	"unicode/utf8"
)

const (
	WAPPort              uint16 = 2948
	WAPServiceIndication byte   = 0x2e
	WAPServiceLoading    byte   = 0x30
	WAPMMS               byte   = 0x3e
)

// WAPPush contains a connectionless WSP Push. The remaining header and
// application bytes can be passed to a WBXML or MMS decoder.
type WAPPush struct {
	SourcePort, DestinationPort uint16
	TransactionID               byte
	Header, Payload             []byte
}

func (p WAPPush) Message(template Message) (Message, error) {
	if len(p.Header) == 0 || len(p.Header) > 16383 || len(p.Payload) > 255*128 {
		return Message{}, errors.New("invalid WAP header or payload size")
	}
	if template.UDHI || template.Body != nil {
		return Message{}, errors.New("WAP template already has user data")
	}
	if p.DestinationPort == 0 {
		p.DestinationPort = WAPPort
	}
	body := make([]byte, 0, 11+len(p.Header)+len(p.Payload))
	body = append(body, 6, 5, 4)
	body = binary.BigEndian.AppendUint16(body, p.DestinationPort)
	body = binary.BigEndian.AppendUint16(body, p.SourcePort)
	body = append(body, p.TransactionID, 6)
	if len(p.Header) > 127 {
		body = append(body, byte(len(p.Header)>>7)|0x80)
	}
	body = append(body, byte(len(p.Header)&0x7f))
	body = append(body, p.Header...)
	body = append(body, p.Payload...)
	template.UDHI, template.DCS, template.Body = true, 4, body
	return template, nil
}

func DecodeWAPPush(message Message) (WAPPush, error) {
	header, payload, err := parseUDH(message)
	if err != nil {
		return WAPPush{}, err
	}
	segment, err := findConcat(header)
	if err != nil {
		return WAPPush{}, err
	}
	if segment.total != 0 {
		return WAPPush{}, errors.New("assemble multipart WAP push before decoding")
	}
	var push WAPPush
	for len(header) != 0 {
		n := int(header[1])
		if header[0] == 5 && n == 4 {
			push.DestinationPort = binary.BigEndian.Uint16(header[2:4])
			push.SourcePort = binary.BigEndian.Uint16(header[4:6])
		}
		header = header[2+n:]
	}
	if push.DestinationPort != WAPPort || len(payload) < 4 || (payload[1] != 6 && payload[1] != 7) {
		return WAPPush{}, errors.New("message is not a WAP push on port 2948")
	}
	push.TransactionID = payload[0]
	payload = payload[2:]
	length := 0
	for i, b := range payload {
		if i == 5 || length > MaxPDUSize>>7 {
			break
		}
		length = length<<7 | int(b&0x7f)
		if b&0x80 != 0 {
			continue
		}
		if length == 0 || length > len(payload)-i-1 {
			break
		}
		push.Header = payload[i+1 : i+1+length]
		push.Payload = payload[i+1+length:]
		return push, nil
	}
	return WAPPush{}, errors.New("invalid WSP header length")
}

func NewServiceIndication(url, label string) (WAPPush, error) {
	if err := validateWAPText(url, label); err != nil {
		return WAPPush{}, err
	}
	// WBXML 1.2, SI 1.0 public ID, UTF-8, empty string table.
	payload := []byte{2, 5, 0x6a, 0, 0x45, 0xc6, 0x0b, 3}
	payload = append(payload, url...)
	payload = append(payload, 0, 1, 3)
	payload = append(payload, label...)
	payload = append(payload, 0, 1, 1)
	return WAPPush{Header: []byte{0x80 | WAPServiceIndication}, Payload: payload}, nil
}

func NewServiceLoading(url string) (WAPPush, error) {
	if err := validateWAPText(url, ""); err != nil {
		return WAPPush{}, err
	}
	// WBXML 1.2, SL 1.0 public ID, UTF-8, empty string table.
	payload := []byte{2, 6, 0x6a, 0, 0x85, 8, 3}
	payload = append(payload, url...)
	payload = append(payload, 0, 1)
	return WAPPush{Header: []byte{0x80 | WAPServiceLoading}, Payload: payload}, nil
}

type MMSNotification struct {
	TransactionID   string
	ContentLocation string
	MessageSize     uint32
	ExpirySeconds   uint32
}

func (m MMSNotification) Push() (WAPPush, error) {
	if err := validateWAPText(m.ContentLocation, m.TransactionID); err != nil {
		return WAPPush{}, err
	}
	if m.TransactionID == "" || m.MessageSize == 0 || m.ExpirySeconds == 0 {
		return WAPPush{}, errors.New("MMS requires transaction ID, message size and expiry")
	}
	// M-Notification.ind, MMS 1.0, personal message, relative expiry.
	payload := []byte{0x8c, 0x82, 0x98}
	payload = append(payload, m.TransactionID...)
	payload = append(payload, 0, 0x8d, 0x90, 0x8a, 0x80, 0x8e)
	payload = appendWAPInteger(payload, m.MessageSize)
	expiry := appendWAPInteger([]byte{0x81}, m.ExpirySeconds)
	payload = append(payload, 0x88, byte(len(expiry)))
	payload = append(payload, expiry...)
	payload = append(payload, 0x83)
	payload = append(payload, m.ContentLocation...)
	payload = append(payload, 0)
	return WAPPush{Header: []byte{0x80 | WAPMMS, 0xaf, 0x84}, Payload: payload}, nil
}

func appendWAPInteger(dst []byte, value uint32) []byte {
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], value)
	i := 0
	for i < 3 && b[i] == 0 {
		i++
	}
	dst = append(dst, byte(4-i))
	return append(dst, b[i:]...)
}

func validateWAPText(location, label string) error {
	if location == "" || len(location)+len(label) > 255*128 {
		return errors.New("invalid WAP location or text length")
	}
	for _, value := range []string{location, label} {
		if !utf8.ValidString(value) || strings.IndexByte(value, 0) >= 0 {
			return fmt.Errorf("invalid WAP text")
		}
	}
	return nil
}
