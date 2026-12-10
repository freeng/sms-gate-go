package smsgate

import "fmt"

func encodeSMGP(w *encoder, m Message) {
	if m.Kind == Submit {
		w.u8(m.MessageType)
		w.u8(m.RegisteredDelivery)
		w.u8(m.Priority)
		w.fixed("service ID", m.Service, 10)
		w.fixed("fee type", m.Billing.FeeType, 2)
		w.fixed("fee code", m.Billing.FeeCode, 6)
		w.fixed("fixed fee", m.Billing.FixedFee, 6)
		w.u8(m.DCS)
		w.fixed("valid time", m.ValidUntil, 17)
		w.fixed("scheduled time", m.Schedule, 17)
		w.fixed("source terminal ID", m.From, 21)
		w.fixed("charge terminal ID", m.Billing.Address, 21)
		writeAddresses(w, m.To, 21)
	} else {
		writeID(w, m.ID, 10)
		w.u8(udhi(m.Kind == Report))
		w.u8(m.DCS)
		w.fixed("receive time", m.ReceiveTime, 14)
		w.fixed("source terminal ID", m.From, 21)
		w.fixed("destination terminal ID", m.To[0], 21)
	}
	if m.Kind == Report {
		var body encoder
		encodeSMGPReceipt(&body, *m.Receipt)
		if body.err != nil {
			w.fail(body.err)
		}
		w.counted(body.data, 255)
	} else {
		w.counted(m.Body, 140)
	}
	w.fixed("reserve", m.Reserve, 8)
	for _, field := range []struct {
		tag   uint16
		value byte
	}{
		{1, m.PID}, {2, udhi(m.UDHI)}, {9, m.PacketTotal}, {10, m.PacketNumber},
	} {
		var supplied bool
		for _, tlv := range m.TLVs {
			if tlv.Tag != field.tag {
				continue
			}
			supplied = true
			if len(tlv.Value) != 1 || tlv.Value[0] != field.value {
				w.fail(fmt.Errorf("SMGP TLV %#04x conflicts with message fields", field.tag))
			}
		}
		if !supplied && field.value != 0 {
			writeTLVs(w, []TLV{{Tag: field.tag, Value: []byte{field.value}}})
		}
	}
	writeTLVs(w, m.TLVs)
}

func decodeSMGP(r *decoder, m *Message) {
	if m.Kind == Submit {
		m.MessageType, m.RegisteredDelivery, m.Priority = r.u8(), r.u8(), r.u8()
		m.Service = r.fixed(10)
		m.Billing.FeeType, m.Billing.FeeCode, m.Billing.FixedFee = r.fixed(2), r.fixed(6), r.fixed(6)
		m.DCS = r.u8()
		m.ValidUntil, m.Schedule = r.fixed(17), r.fixed(17)
		m.From, m.Billing.Address = r.fixed(21), r.fixed(21)
		m.To = addresses(r, 21)
	} else {
		m.ID = readID(r, 10)
		if r.u8() == 1 {
			m.Kind = Report
		}
		m.DCS = r.u8()
		m.ReceiveTime = r.fixed(14)
		m.From, m.To = r.fixed(21), []string{r.fixed(21)}
	}
	m.Body = r.take(int(r.u8()))
	m.Reserve = r.fixed(8)
	for _, tlv := range readTLVs(r) {
		switch tlv.Tag {
		case 1, 2, 9, 10:
			if len(tlv.Value) != 1 {
				r.err = fmt.Errorf("invalid length for SMGP TLV %#04x", tlv.Tag)
				return
			}
			switch tlv.Tag {
			case 1:
				m.PID = tlv.Value[0]
			case 2:
				m.UDHI = tlv.Value[0] != 0
			case 9:
				m.PacketTotal = tlv.Value[0]
			case 10:
				m.PacketNumber = tlv.Value[0]
			}
		default:
			m.TLVs = append(m.TLVs, tlv)
		}
	}
	if m.Kind == Report && r.err == nil {
		body := decoder{data: m.Body}
		m.Receipt = decodeSMGPReceipt(&body)
		m.Receipt.Destination = m.From
		r.err = body.done()
	}
}

func encodeSMGPReceipt(w *encoder, report Receipt) {
	w.raw([]byte("id:"))
	writeID(w, report.ID, 10)
	w.raw([]byte(" sub:"))
	w.fixed("submitted", report.Submitted, 3)
	w.raw([]byte(" dlvrd:"))
	w.fixed("delivered", report.Delivered, 3)
	w.raw([]byte(" submit date:"))
	w.fixed("submitted at", report.SubmittedAt, 10)
	w.raw([]byte(" done date:"))
	w.fixed("done at", report.DoneAt, 10)
	w.raw([]byte(" stat:"))
	w.fixed("status", report.Status, 7)
	w.raw([]byte(" err:"))
	w.fixed("error", report.ErrorCode, 3)
	w.raw([]byte(" text:"))
	w.fixed("text", report.Text, 20)
}

func decodeSMGPReceipt(r *decoder) *Receipt {
	expect := func(prefix string) {
		if string(r.take(len(prefix))) != prefix && r.err == nil {
			r.err = fmt.Errorf("SMGP receipt missing %q field", prefix)
		}
	}
	expect("id:")
	report := &Receipt{ID: readID(r, 10)}
	expect(" sub:")
	report.Submitted = r.fixed(3)
	expect(" dlvrd:")
	report.Delivered = r.fixed(3)
	expect(" submit date:")
	report.SubmittedAt = r.fixed(10)
	expect(" done date:")
	report.DoneAt = r.fixed(10)
	expect(" stat:")
	report.Status = r.fixed(7)
	expect(" err:")
	report.ErrorCode = r.fixed(3)
	expect(" text:")
	report.Text = r.fixed(min(20, len(r.data)))
	return report
}
