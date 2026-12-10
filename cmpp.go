package smsgate

func (p Protocol) cmppWidths() (terminal, tail int) {
	if p == CMPP20 {
		return 21, 8
	}
	return 32, 20
}

func (p Protocol) encodeCMPP(w *encoder, m Message) {
	terminal, tail := p.cmppWidths()
	writeID(w, m.ID, 8)
	if m.Kind == Submit {
		total, index := m.PacketTotal, m.PacketNumber
		if total == 0 && index == 0 {
			total, index = 1, 1
		}
		w.u8(total)
		w.u8(index)
		w.u8(m.RegisteredDelivery)
		w.u8(m.Priority)
		w.fixed("service ID", m.Service, 10)
		w.u8(m.Billing.UserType)
		w.fixed("fee terminal ID", m.Billing.Address, terminal)
		if p == CMPP30 {
			w.u8(m.Billing.TerminalType)
		}
		p.writeCMPPContentHeader(w, m)
		w.fixed("message source", m.Provider, 6)
		w.fixed("fee type", m.Billing.FeeType, 2)
		w.fixed("fee code", m.Billing.FeeCode, 6)
		w.fixed("valid time", m.ValidUntil, 17)
		w.fixed("scheduled time", m.Schedule, 17)
		w.fixed("source ID", m.From, 21)
		writeAddresses(w, m.To, terminal)
		if p == CMPP30 {
			w.u8(m.DestinationType)
		}
	} else {
		w.fixed("destination ID", m.To[0], 21)
		w.fixed("service ID", m.Service, 10)
		p.writeCMPPContentHeader(w, m)
		w.fixed("source terminal ID", m.From, terminal)
		if p == CMPP30 {
			w.u8(m.SourceType)
		}
		w.u8(udhi(m.Kind == Report))
	}
	if m.Kind == Report {
		report := m.Receipt
		w.u8(byte(39 + terminal))
		writeID(w, report.ID, 8)
		w.fixed("report status", report.Status, 7)
		w.fixed("submit time", report.SubmittedAt, 10)
		w.fixed("done time", report.DoneAt, 10)
		w.fixed("report destination", report.Destination, terminal)
		w.u32(report.SMSCSequence)
	} else {
		w.counted(m.Body, 140)
	}
	if p == CMPP30 {
		w.fixed("link ID", m.LinkID, tail)
	} else {
		w.fixed("reserve", m.Reserve, tail)
	}
}

func (p Protocol) writeCMPPContentHeader(w *encoder, m Message) {
	w.u8(m.PID)
	w.u8(udhi(m.UDHI))
	w.u8(m.DCS)
}

func (p Protocol) decodeCMPP(r *decoder, m *Message) {
	terminal, tail := p.cmppWidths()
	m.ID = readID(r, 8)
	if m.Kind == Submit {
		m.PacketTotal, m.PacketNumber = r.u8(), r.u8()
		m.RegisteredDelivery, m.Priority = r.u8(), r.u8()
		m.Service = r.fixed(10)
		m.Billing.UserType = r.u8()
		m.Billing.Address = r.fixed(terminal)
		if p == CMPP30 {
			m.Billing.TerminalType = r.u8()
		}
		m.PID, m.UDHI, m.DCS = r.u8(), r.u8() != 0, r.u8()
		m.Provider = r.fixed(6)
		m.Billing.FeeType, m.Billing.FeeCode = r.fixed(2), r.fixed(6)
		m.ValidUntil, m.Schedule = r.fixed(17), r.fixed(17)
		m.From = r.fixed(21)
		m.To = addresses(r, terminal)
		if p == CMPP30 {
			m.DestinationType = r.u8()
		}
	} else {
		m.To = []string{r.fixed(21)}
		m.Service = r.fixed(10)
		m.PID, m.UDHI, m.DCS = r.u8(), r.u8() != 0, r.u8()
		m.From = r.fixed(terminal)
		if p == CMPP30 {
			m.SourceType = r.u8()
		}
		if r.u8() == 1 {
			m.Kind = Report
		}
	}
	m.Body = r.take(int(r.u8()))
	if p == CMPP30 {
		m.LinkID = r.fixed(tail)
	} else {
		m.Reserve = r.fixed(tail)
	}
	if m.Kind == Report && r.err == nil {
		report := decoder{data: m.Body}
		// Some gateways use CMPP 2.0 terminal widths inside a CMPP 3.0 report.
		switch len(m.Body) {
		case 60:
			terminal = 21
		case 71:
			terminal = 32
		}
		m.Receipt = &Receipt{
			ID: readID(&report, 8), Status: report.fixed(7),
			SubmittedAt: report.fixed(10), DoneAt: report.fixed(10),
			Destination: report.fixed(terminal), SMSCSequence: report.u32(),
		}
		r.err = report.done()
	}
}
