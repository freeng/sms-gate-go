package smsgate

import (
	"fmt"
	"strings"
)

const (
	smppReceiptID      = 0x001e
	smppMessagePayload = 0x0424
	smppMessageState   = 0x0427
)

func encodeSMPP(w *encoder, m Message) {
	w.cstring("service type", m.Service, 6)
	w.u8(m.SMPP.SourceTON)
	w.u8(m.SMPP.SourceNPI)
	w.cstring("source address", m.From, 21)
	w.u8(m.SMPP.DestinationTON)
	w.u8(m.SMPP.DestinationNPI)
	w.cstring("destination address", m.To[0], 21)
	esm := m.SMPP.ESMClass &^ 0x40
	if m.UDHI {
		esm |= 0x40
	}
	body := m.Body
	if m.Kind == Report {
		esm |= 0x04
		if body == nil {
			report := m.Receipt
			body = fmt.Appendf(nil, "id:%s sub:%s dlvrd:%s submit date:%s done date:%s stat:%s err:%s text:%s",
				report.ID, report.Submitted, report.Delivered, report.SubmittedAt, report.DoneAt, report.Status, report.ErrorCode, report.Text)
		}
	}
	w.u8(esm)
	w.u8(m.PID)
	w.u8(m.Priority)
	w.cstring("scheduled delivery", m.Schedule, 17)
	w.cstring("validity period", m.ValidUntil, 17)
	w.u8(m.RegisteredDelivery)
	w.u8(m.SMPP.ReplaceIfPresent)
	w.u8(m.DCS)
	w.u8(m.SMPP.DefaultMessageID)
	param, err := parameter(m.TLVs, smppMessagePayload, -1)
	if err != nil {
		w.fail(err)
	}
	if param != nil && len(body) != 0 {
		w.fail(fmt.Errorf("SMPP short_message and message_payload are mutually exclusive"))
	}
	w.counted(body, 254)
	writeTLVs(w, m.TLVs)
}

func decodeSMPP(r *decoder, m *Message) {
	m.Service = r.cstring(6)
	m.SMPP.SourceTON, m.SMPP.SourceNPI = r.u8(), r.u8()
	m.From = r.cstring(21)
	m.SMPP.DestinationTON, m.SMPP.DestinationNPI = r.u8(), r.u8()
	m.To = []string{r.cstring(21)}
	m.SMPP.ESMClass, m.PID, m.Priority = r.u8(), r.u8(), r.u8()
	m.UDHI = m.SMPP.ESMClass&0x40 != 0
	m.Schedule, m.ValidUntil = r.cstring(17), r.cstring(17)
	m.RegisteredDelivery, m.SMPP.ReplaceIfPresent = r.u8(), r.u8()
	m.DCS, m.SMPP.DefaultMessageID = r.u8(), r.u8()
	m.Body = r.take(int(r.u8()))
	for _, tlv := range readTLVs(r) {
		if tlv.Tag == smppMessagePayload {
			if len(m.Body) != 0 {
				r.err = fmt.Errorf("unexpected SMPP message_payload")
				return
			}
			m.Body = tlv.Value
		} else {
			m.TLVs = append(m.TLVs, tlv)
		}
	}
	if m.Kind == Deliver && m.SMPP.ESMClass&0x3c == 0x04 && r.err == nil {
		m.Kind = Report
		m.Receipt, r.err = decodeSMPPReceipt(m.Body, m.TLVs)
		m.Receipt.Destination = m.From
	}
}

func decodeSMPPReceipt(body []byte, tlvs []TLV) (*Receipt, error) {
	report := new(Receipt)
	text := strings.TrimRight(string(body), "\x00")
	fields := []struct {
		key    string
		target *string
	}{
		{"id:", &report.ID}, {"sub:", &report.Submitted}, {"dlvrd:", &report.Delivered},
		{"submit date:", &report.SubmittedAt}, {"done date:", &report.DoneAt},
		{"stat:", &report.Status}, {"err:", &report.ErrorCode}, {"text:", &report.Text},
	}
	var previous *string
	for _, field := range fields {
		index := strings.Index(text, field.key)
		if index < 0 {
			continue
		}
		if previous != nil {
			*previous = strings.TrimSpace(text[:index])
		}
		text = text[index+len(field.key):]
		previous = field.target
	}
	if previous != nil {
		*previous = strings.TrimSpace(text)
	}
	id, err := parameter(tlvs, smppReceiptID, -1)
	if err != nil {
		return report, err
	}
	if id != nil {
		report.ID = strings.TrimRight(string(id), "\x00")
	}
	state, err := parameter(tlvs, smppMessageState, 1)
	if state != nil {
		report.State = state[0]
	}
	if err == nil && report.ID == "" {
		err = fmt.Errorf("SMPP receipt has no message ID")
	}
	return report, err
}
