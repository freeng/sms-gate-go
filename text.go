package smsgate

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"unicode/utf8"

	"github.com/warthog618/sms/encoding/gsm7"
	"github.com/warthog618/sms/encoding/ucs2"
	"golang.org/x/text/encoding/charmap"
	"golang.org/x/text/encoding/simplifiedchinese"
)

type Alphabet uint8

const (
	Auto Alphabet = iota
	ASCII
	UTF16BE
	GBK
	GSM7
)

type TextOptions struct {
	Alphabet Alphabet
	Flash    bool
}

// SplitText encodes text and adds an 8-bit concatenation header if needed.
// The caller can choose the reference when sending through multiple sessions.
func (p Protocol) SplitText(message Message, value string, opts TextOptions, reference byte) ([]Message, error) {
	if _, err := p.commands(); err != nil {
		return nil, err
	}
	if !utf8.ValidString(value) {
		return nil, errors.New("text is not valid UTF-8")
	}
	if len(value) > 255*160*utf8.UTFMax {
		return nil, errors.New("text exceeds the segment limit")
	}
	if message.Kind != Submit && message.Kind != Deliver {
		return nil, errors.New("text requires a submit or deliver message")
	}
	if message.UDHI || message.Body != nil {
		return nil, errors.New("text template already has user data")
	}
	alphabet := opts.Alphabet
	if alphabet == Auto {
		alphabet = ASCII
		if p == SMPP34 {
			alphabet = GSM7
		}
	}
	body, err := encodeText(value, alphabet)
	if err == nil && p == SMPP34 && opts.Flash && alphabet == ASCII {
		alphabet = GSM7
		body, err = encodeText(value, alphabet)
	}
	if err != nil && opts.Alphabet == Auto {
		alphabet = UTF16BE
		body, err = encodeText(value, alphabet)
	}
	if err != nil {
		return nil, err
	}
	switch alphabet {
	case ASCII:
		message.DCS = 0
		if p == SMPP34 {
			message.DCS = 1
		}
	case GSM7:
		if p != SMPP34 {
			return nil, fmt.Errorf("%s does not use GSM7 for DCS 0", p)
		}
		message.DCS = 0
	case UTF16BE:
		message.DCS = 8
	case GBK:
		if p == SMPP34 {
			return nil, errors.New("SMPP 3.4 does not define a GBK DCS")
		}
		message.DCS = 15
	}
	if opts.Flash {
		switch alphabet {
		case ASCII, GSM7:
			message.DCS = 0x10
		case UTF16BE:
			message.DCS = 0x18
		default:
			return nil, errors.New("flash SMS requires ASCII, GSM7 or UTF-16BE")
		}
	}
	limit := 140
	if alphabet == GSM7 {
		// SMPP short_message carries unpacked GSM septets.
		limit = 160
	}
	message.Body = body
	return splitPayload(message, reference, limit, alphabet)
}

func encodeText(value string, alphabet Alphabet) ([]byte, error) {
	switch alphabet {
	case ASCII:
		for i := 0; i < len(value); i++ {
			if value[i] > 127 {
				return nil, errors.New("text contains non-ASCII characters")
			}
		}
		return []byte(value), nil
	case GSM7:
		return gsm7.Encode([]byte(value))
	case UTF16BE:
		return ucs2.Encode([]rune(value)), nil
	case GBK:
		return simplifiedchinese.GBK.NewEncoder().Bytes([]byte(value))
	default:
		return nil, fmt.Errorf("unknown alphabet %d", alphabet)
	}
}

func (p Protocol) DecodeText(message Message) (string, error) {
	if _, err := p.commands(); err != nil {
		return "", err
	}
	_, body, err := parseUDH(message)
	if err != nil {
		return "", err
	}
	switch message.DCS {
	case 0, 0x10:
		if p == SMPP34 {
			value, err := gsm7.Decode(body, gsm7.Strict)
			return string(value), err
		}
		fallthrough
	case 1:
		for _, ch := range body {
			if ch > 127 {
				return "", errors.New("invalid ASCII message")
			}
		}
		return string(body), nil
	case 8, 0x18:
		value, err := ucs2.Decode(body)
		return string(value), err
	case 15:
		if p != SMPP34 {
			value, err := simplifiedchinese.GBK.NewDecoder().Bytes(body)
			if err == nil && bytes.Contains(value, []byte("\ufffd")) {
				err = errors.New("invalid GBK message")
			}
			return string(value), err
		}
	case 3:
		if p == SMPP34 {
			value, err := charmap.ISO8859_1.NewDecoder().Bytes(body)
			return string(value), err
		}
	}
	return "", fmt.Errorf("unsupported text DCS %#02x", message.DCS)
}

// SplitBinary preserves any non-concatenation UDH already set on the message.
func SplitBinary(message Message, reference byte) ([]Message, error) {
	if message.Kind != Submit && message.Kind != Deliver {
		return nil, errors.New("binary payload requires a submit or deliver message")
	}
	return splitPayload(message, reference, 140, Auto)
}

func splitPayload(message Message, reference byte, limit int, alphabet Alphabet) ([]Message, error) {
	header, body, err := parseUDH(message)
	if err != nil {
		return nil, err
	}
	existing, err := findConcat(header)
	if err != nil {
		return nil, err
	}
	if existing.total != 0 {
		return nil, errors.New("message already has a concatenation header")
	}
	if len(message.Body) <= limit {
		return []Message{message}, nil
	}
	// Six octets for concatenation UDH use seven septet positions in GSM7.
	room := limit - len(header) - 6
	if alphabet == GSM7 {
		room = limit - (8*(len(header)+6)+6)/7
	}
	if room <= 0 {
		return nil, errors.New("UDH leaves no room for message data")
	}

	segments := make([]Message, 0, min(255, (len(body)+room-1)/room))
	for start := 0; start < len(body); {
		end := min(start+room, len(body))
		if end != len(body) {
			switch alphabet {
			case GSM7:
				if body[end-1] == 0x1b {
					end--
				}
			case UTF16BE:
				end -= (end - start) % 2
				if end > start {
					unit := binary.BigEndian.Uint16(body[end-2 : end])
					if unit >= 0xd800 && unit <= 0xdbff {
						end -= 2
					}
				}
			case GBK:
				end = gbkBoundary(body, start, end)
			}
		}
		if end <= start || len(segments) == 255 {
			return nil, errors.New("message cannot fit in 255 SMS segments")
		}
		part := message
		part.UDHI = true
		part.PacketNumber = byte(len(segments) + 1)
		part.Body = make([]byte, 0, 6+len(header)+end-start)
		part.Body = append(part.Body, byte(5+len(header)), 0, 3, reference, 0, part.PacketNumber)
		part.Body = append(part.Body, header...)
		part.Body = append(part.Body, body[start:end]...)
		segments = append(segments, part)
		start = end
	}
	for i := range segments {
		segments[i].PacketTotal = byte(len(segments))
		segments[i].Body[4] = byte(len(segments))
	}
	return segments, nil
}

func gbkBoundary(body []byte, start, end int) int {
	for start < end {
		if body[start] < 0x81 {
			start++
		} else if start+1 < end {
			start += 2
		} else {
			break
		}
	}
	return start
}

func parseUDH(message Message) (header, payload []byte, err error) {
	if !message.UDHI {
		return nil, message.Body, nil
	}
	if len(message.Body) == 0 || int(message.Body[0])+1 > len(message.Body) {
		return nil, nil, errors.New("invalid user data header length")
	}
	end := int(message.Body[0]) + 1
	return message.Body[1:end], message.Body[end:], nil
}
