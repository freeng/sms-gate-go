package smsgate

import "fmt"

func encodeSGIP(w *encoder, m Message) {
	switch m.Kind {
	case Submit:
		w.fixed("SP number", m.From, 21)
		w.fixed("charge number", m.Billing.Address, 21)
		writeAddresses(w, m.To, 21)
		w.fixed("corporation ID", m.Provider, 5)
		w.fixed("service type", m.Service, 10)
		w.u8(m.Billing.SGIPFeeType)
		w.fixed("fee value", m.Billing.FeeCode, 6)
		w.fixed("given value", m.Billing.FixedFee, 6)
		w.u8(m.Billing.Agent)
		w.u8(m.Billing.MoreToMT)
		w.u8(m.Priority)
		w.fixed("expire time", m.ValidUntil, 16)
		w.fixed("schedule time", m.Schedule, 16)
		w.u8(m.RegisteredDelivery)
	case Deliver:
		w.fixed("user number", m.From, 21)
		w.fixed("SP number", m.To[0], 21)
	case Report:
		report := m.Receipt
		writeID(w, report.ID, 12)
		w.u8(report.Type)
		w.fixed("user number", report.Destination, 21)
		w.u8(report.State)
		w.u8(report.Error)
	}
	if m.Kind != Report {
		if len(m.Body) > 140 {
			w.fail(fmt.Errorf("SGIP payload exceeds 140 bytes"))
			return
		}
		w.u8(m.PID)
		w.u8(udhi(m.UDHI))
		w.u8(m.DCS)
		if m.Kind == Submit {
			w.u8(m.MessageType)
		}
		w.u32(uint32(len(m.Body)))
		w.raw(m.Body)
	}
	w.fixed("reserve", m.Reserve, 8)
}

func decodeSGIP(r *decoder, m *Message) {
	switch m.Kind {
	case Submit:
		m.From, m.Billing.Address = r.fixed(21), r.fixed(21)
		m.To = addresses(r, 21)
		m.Provider, m.Service = r.fixed(5), r.fixed(10)
		m.Billing.SGIPFeeType = r.u8()
		m.Billing.FeeCode, m.Billing.FixedFee = r.fixed(6), r.fixed(6)
		m.Billing.Agent, m.Billing.MoreToMT, m.Priority = r.u8(), r.u8(), r.u8()
		m.ValidUntil, m.Schedule = r.fixed(16), r.fixed(16)
		m.RegisteredDelivery = r.u8()
	case Deliver:
		m.From, m.To = r.fixed(21), []string{r.fixed(21)}
	case Report:
		m.Receipt = &Receipt{ID: readID(r, 12), Type: r.u8(), Destination: r.fixed(21), State: r.u8(), Error: r.u8()}
	}
	if m.Kind != Report {
		m.PID, m.UDHI, m.DCS = r.u8(), r.u8() != 0, r.u8()
		if m.Kind == Submit {
			m.MessageType = r.u8()
		}
		n := r.u32()
		if r.err == nil && n > uint32(len(r.data)) {
			r.err = fmt.Errorf("invalid SGIP payload length %d", n)
		}
		m.Body = r.take(int(n))
	}
	m.Reserve = r.fixed(8)
}
