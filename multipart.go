package smsgate

import (
	"bytes"
	"container/list"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"
)

type concatInfo struct {
	ref          uint16
	format       byte
	total, index byte
	offset, size int
}

func findConcat(header []byte) (concatInfo, error) {
	var segment concatInfo
	for offset := 0; offset < len(header); {
		if len(header)-offset < 2 {
			return segment, errors.New("truncated UDH information element")
		}
		tag, n := header[offset], int(header[offset+1])
		end := offset + 2 + n
		if end > len(header) {
			return segment, errors.New("invalid UDH information element length")
		}
		if tag == 0 || tag == 8 {
			if segment.total != 0 || (tag == 0 && n != 3) || (tag == 8 && n != 4) {
				return segment, errors.New("invalid UDH concatenation element")
			}
			segment = concatInfo{
				ref: uint16(header[offset+2]), format: tag, total: header[end-2], index: header[end-1], offset: offset, size: n + 2,
			}
			if tag == 8 {
				segment.ref = binary.BigEndian.Uint16(header[offset+2:])
			}
			if segment.total == 0 || segment.index == 0 || segment.index > segment.total {
				return segment, errors.New("invalid concatenation index or total")
			}
		}
		offset = end
	}
	return segment, nil
}

const (
	sarReference = 0x020c
	sarTotal     = 0x020e
	sarIndex     = 0x020f
)

func smppSAR(tlvs []TLV) (concatInfo, error) {
	ref, err1 := parameter(tlvs, sarReference, 2)
	total, err2 := parameter(tlvs, sarTotal, 1)
	index, err3 := parameter(tlvs, sarIndex, 1)
	if err := errors.Join(err1, err2, err3); err != nil {
		return concatInfo{}, err
	}
	if ref == nil && total == nil && index == nil {
		return concatInfo{}, nil
	}
	if ref == nil || total == nil || index == nil || total[0] == 0 || index[0] == 0 || index[0] > total[0] {
		return concatInfo{}, errors.New("invalid SMPP SAR parameters")
	}
	return concatInfo{ref: binary.BigEndian.Uint16(ref), format: 0xff, total: total[0], index: index[0]}, nil
}

// SegmentKey identifies a multipart message. Namespace isolates accounts or
// links that can use the same reference concurrently.
type SegmentKey struct {
	Protocol                       Protocol
	Namespace                      string
	Kind                           Kind
	From, Destinations, Service    string
	Header                         string
	DCS, PID, ReferenceType, Total byte
	Reference                      uint16
}

type Segment struct {
	Key     SegmentKey
	Index   byte
	Message Message // Payload excludes the entire UDH.
}

// SegmentStore atomically adds a segment and returns a complete message when
// all segments are present. Implementations may persist state across nodes.
type SegmentStore interface {
	Add(context.Context, Segment) (message Message, complete bool, err error)
}

func Assemble(ctx context.Context, store SegmentStore, protocol Protocol, namespace string, message Message) (Message, bool, error) {
	if message.Kind == Report {
		return message, true, nil
	}
	header, payload, err := parseUDH(message)
	if err != nil {
		return Message{}, false, err
	}
	info, err := findConcat(header)
	if err != nil {
		return Message{}, false, err
	}
	if protocol == SMPP34 {
		sar, err := smppSAR(message.TLVs)
		if err != nil {
			return Message{}, false, err
		}
		if sar.total != 0 {
			if info.total != 0 {
				return Message{}, false, errors.New("SMPP message contains both UDH concatenation and SAR")
			}
			info = sar
			filtered := make([]TLV, 0, len(message.TLVs)-3)
			for _, tlv := range message.TLVs {
				switch tlv.Tag {
				case sarReference, sarTotal, sarIndex:
				default:
					filtered = append(filtered, tlv)
				}
			}
			message.TLVs = filtered
		}
	}
	if info.total == 0 {
		return message, true, nil
	}
	if store == nil {
		return Message{}, false, errors.New("multipart message requires a segment store")
	}
	if info.size != 0 {
		remaining := make([]byte, 0, len(header)-info.size)
		remaining = append(remaining, header[:info.offset]...)
		header = append(remaining, header[info.offset+info.size:]...)
	}
	key := SegmentKey{
		Protocol: protocol, Namespace: namespace, Kind: message.Kind,
		From: message.From, Destinations: strings.Join(message.To, "\x00"), Service: message.Service,
		Header: string(header), DCS: message.DCS, PID: message.PID, ReferenceType: info.format,
		Total: info.total, Reference: info.ref,
	}
	message.Body, message.UDHI = payload, false
	message.PacketNumber, message.PacketTotal = 0, 0
	return store.Add(ctx, Segment{Key: key, Index: info.index, Message: message})
}

type segmentGroup struct {
	key         SegmentKey
	deadline    time.Time
	parts       [][]byte
	first       Message
	count, size int
}

type memoryStore struct {
	mu        sync.Mutex
	groups    map[SegmentKey]*list.Element
	order     list.List
	maxGroups int
	ttl       time.Duration
}

func NewMemorySegmentStore(maxGroups int, ttl time.Duration) SegmentStore {
	if maxGroups <= 0 {
		maxGroups = 1024
	}
	if ttl <= 0 {
		ttl = 5 * time.Minute
	}
	return &memoryStore{groups: make(map[SegmentKey]*list.Element), maxGroups: maxGroups, ttl: ttl}
}

func (s *memoryStore) remove(entry *list.Element) {
	delete(s.groups, entry.Value.(*segmentGroup).key)
	s.order.Remove(entry)
}

func (s *memoryStore) Add(ctx context.Context, part Segment) (Message, bool, error) {
	if part.Index == 0 || part.Index > part.Key.Total || len(part.Key.Header) > 255 {
		return Message{}, false, errors.New("invalid segment metadata")
	}
	if len(part.Message.Body) > 254 {
		return Message{}, false, errors.New("multipart segment exceeds 254 bytes")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return Message{}, false, err
	}
	now := time.Now()
	for entry := s.order.Front(); entry != nil && !entry.Value.(*segmentGroup).deadline.After(now); entry = s.order.Front() {
		s.remove(entry)
	}
	entry := s.groups[part.Key]
	if entry == nil {
		if len(s.groups) >= s.maxGroups {
			return Message{}, false, errors.New("multipart storage is full")
		}
		entry = s.order.PushBack(&segmentGroup{key: part.Key, deadline: now.Add(s.ttl), parts: make([][]byte, part.Key.Total)})
		s.groups[part.Key] = entry
	}
	group := entry.Value.(*segmentGroup)
	index := int(part.Index) - 1
	if old := group.parts[index]; old != nil {
		if !bytes.Equal(old, part.Message.Body) {
			return Message{}, false, fmt.Errorf("conflicting segment %d of %d", part.Index, part.Key.Total)
		}
		return Message{}, false, nil
	}
	// Own the small payload instead of retaining the buffer of the entire PDU.
	group.parts[index] = append(make([]byte, 0, len(part.Message.Body)), part.Message.Body...)
	group.size += len(part.Message.Body)
	group.count++
	if index == 0 {
		group.first = part.Message
		group.first.Body = nil
		group.first.TLVs = make([]TLV, len(part.Message.TLVs))
		for i, param := range part.Message.TLVs {
			group.first.TLVs[i] = TLV{Tag: param.Tag, Value: bytes.Clone(param.Value)}
		}
	}
	if group.count != int(part.Key.Total) {
		return Message{}, false, nil
	}

	message := group.first
	message.UDHI = len(part.Key.Header) != 0
	message.Body = make([]byte, 0, group.size+len(part.Key.Header)+1)
	if message.UDHI {
		message.Body = append(message.Body, byte(len(part.Key.Header)))
		message.Body = append(message.Body, part.Key.Header...)
	}
	for _, chunk := range group.parts {
		message.Body = append(message.Body, chunk...)
	}
	s.remove(entry)
	return message, true, nil
}

// Session namespaces are unique across links unless a shared store and
// namespace are explicitly configured.
func newNamespace() string {
	var value [16]byte
	_, _ = rand.Read(value[:])
	return base64.RawURLEncoding.EncodeToString(value[:])
}
