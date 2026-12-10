package smsgate

import (
	"errors"
	"fmt"
)

const (
	CMPPQueryCommand  uint32 = 6
	CMPPCancelCommand uint32 = 7
	SGIPTraceCommand  uint32 = 0x1000
)

type CMPPQuery struct {
	Date    string // YYYYMMDD
	Type    byte
	Code    string
	Reserve string
}

type CMPPQueryResult struct {
	Query                                                       CMPPQuery
	MTSentMessages, MTSentUsers, MTSuccess, MTWaiting, MTFailed uint32
	MOSuccess, MOWaiting, MOFailed                              uint32
}

func (q CMPPQuery) PDU() (PDU, error) {
	var w encoder
	q.write(&w)
	w.fixed("reserve", q.Reserve, 8)
	return PDU{Command: CMPPQueryCommand, Body: w.data}, w.err
}

func DecodeCMPPQuery(packet PDU) (CMPPQuery, error) {
	if packet.Command != CMPPQueryCommand {
		return CMPPQuery{}, errors.New("expected CMPP_QUERY")
	}
	r := decoder{data: packet.Body}
	q := readCMPPQuery(&r)
	q.Reserve = r.fixed(8)
	return q, r.done()
}

func (result CMPPQueryResult) PDU(seq Sequence) (PDU, error) {
	var w encoder
	result.Query.write(&w)
	w.u32(result.MTSentMessages)
	w.u32(result.MTSentUsers)
	w.u32(result.MTSuccess)
	w.u32(result.MTWaiting)
	w.u32(result.MTFailed)
	w.u32(result.MOSuccess)
	w.u32(result.MOWaiting)
	w.u32(result.MOFailed)
	return PDU{Command: CMPPQueryCommand | ResponseFlag, Sequence: seq, Body: w.data}, w.err
}

func DecodeCMPPQueryResult(packet PDU) (CMPPQueryResult, error) {
	if packet.Command != CMPPQueryCommand|ResponseFlag {
		return CMPPQueryResult{}, errors.New("expected CMPP_QUERY_RESP")
	}
	r := decoder{data: packet.Body}
	result := CMPPQueryResult{Query: readCMPPQuery(&r)}
	result.MTSentMessages, result.MTSentUsers = r.u32(), r.u32()
	result.MTSuccess, result.MTWaiting, result.MTFailed = r.u32(), r.u32(), r.u32()
	result.MOSuccess, result.MOWaiting, result.MOFailed = r.u32(), r.u32(), r.u32()
	return result, r.done()
}

func (q CMPPQuery) write(w *encoder) {
	w.fixed("date", q.Date, 8)
	w.u8(q.Type)
	w.fixed("query code", q.Code, 10)
}

func readCMPPQuery(r *decoder) CMPPQuery {
	return CMPPQuery{Date: r.fixed(8), Type: r.u8(), Code: r.fixed(10)}
}

func CMPPCancel(id string) (PDU, error) {
	var w encoder
	writeID(&w, id, 8)
	return PDU{Command: CMPPCancelCommand, Body: w.data}, w.err
}

func DecodeCMPPCancel(packet PDU) (string, error) {
	if packet.Command != CMPPCancelCommand {
		return "", errors.New("expected CMPP_CANCEL")
	}
	r := decoder{data: packet.Body}
	id := readID(&r, 8)
	return id, r.done()
}

func CMPPCancelResult(seq Sequence, success bool) PDU {
	var w encoder
	if success {
		w.u32(0)
	} else {
		w.u32(1)
	}
	return PDU{Command: CMPPCancelCommand | ResponseFlag, Sequence: seq, Body: w.data}
}

func DecodeCMPPCancelResult(packet PDU) (bool, error) {
	if packet.Command != CMPPCancelCommand|ResponseFlag {
		return false, errors.New("expected CMPP_CANCEL_RESP")
	}
	r := decoder{data: packet.Body}
	value := r.u32()
	if err := r.done(); err != nil {
		return false, err
	}
	if value > 1 {
		return false, fmt.Errorf("invalid CMPP cancel result %d", value)
	}
	return value == 0, nil
}

type SGIPTrace struct {
	ID, UserNumber, Reserve string
}

type SGIPTraceHop struct {
	Result                                 byte
	NodeID, ReceiveTime, SendTime, Reserve string
}

func (trace SGIPTrace) PDU() (PDU, error) {
	var w encoder
	writeID(&w, trace.ID, 12)
	w.fixed("user number", trace.UserNumber, 21)
	w.fixed("reserve", trace.Reserve, 8)
	return PDU{Command: SGIPTraceCommand, Body: w.data}, w.err
}

func DecodeSGIPTrace(packet PDU) (SGIPTrace, error) {
	if packet.Command != SGIPTraceCommand {
		return SGIPTrace{}, errors.New("expected SGIP Trace")
	}
	r := decoder{data: packet.Body}
	trace := SGIPTrace{ID: readID(&r, 12), UserNumber: r.fixed(21), Reserve: r.fixed(8)}
	return trace, r.done()
}

func SGIPTraceResult(seq Sequence, hops []SGIPTraceHop) (PDU, error) {
	if len(hops) > 255 {
		return PDU{}, errors.New("SGIP trace has more than 255 hops")
	}
	var w encoder
	w.u8(byte(len(hops)))
	for _, hop := range hops {
		w.u8(hop.Result)
		w.fixed("node ID", hop.NodeID, 6)
		w.fixed("receive time", hop.ReceiveTime, 16)
		w.fixed("send time", hop.SendTime, 16)
		w.fixed("reserve", hop.Reserve, 8)
	}
	return PDU{Command: SGIPTraceCommand | ResponseFlag, Sequence: seq, Body: w.data}, w.err
}

func DecodeSGIPTraceResult(packet PDU) ([]SGIPTraceHop, error) {
	if packet.Command != SGIPTraceCommand|ResponseFlag {
		return nil, errors.New("expected SGIP Trace_Resp")
	}
	r := decoder{data: packet.Body}
	count := int(r.u8())
	if r.err != nil || len(r.data) != 47*count {
		return nil, errors.New("invalid SGIP trace hop count or body length")
	}
	hops := make([]SGIPTraceHop, count)
	for i := range hops {
		hops[i] = SGIPTraceHop{Result: r.u8(), NodeID: r.fixed(6), ReceiveTime: r.fixed(16), SendTime: r.fixed(16), Reserve: r.fixed(8)}
	}
	return hops, r.done()
}
