package us.bringardner.parley.smtp.server;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.Function;
import java.util.stream.Collectors;

import org.junit.jupiter.api.Test;

import us.bringardner.parley.dns.DNS;
import us.bringardner.parley.dns.Message;
import us.bringardner.parley.dns.Mx;
import us.bringardner.parley.dns.RR;
import us.bringardner.parley.dns.resolve.Lookup;
import us.bringardner.parley.dns.resolve.LookupResult;
import us.bringardner.parley.net.server.AdminRequest;
import us.bringardner.parley.smtp.test.TestDkim;

/** The MX, SPF and DMARC records a mail domain needs are asked for while they can't be found. */
public class TestMailDnsRecords {

	/** MX lookups from a set of the domains that have one; "tempfail." names time out */
	static Function<String, LookupResult<RR>> mx(Set<String> domains) {
		return name -> {
			if (name.startsWith("tempfail.")) {
				return Lookup.fromResponse(name, DNS.MX, null, rr -> rr);
			}
			Message m = new Message();
			m.setQuestion(name, DNS.MX, DNS.IN);
			m.setMessageTypeResponse();
			if (domains.contains(name)) {
				Mx record = new Mx(name);
				record.setPref((short) 10);
				record.setExchange("mx.test.");
				record.setTTL(300);
				m.addAnswer(record);
			} else {
				m.setResponseCode(DNS.NAME_ERROR);
			}
			return Lookup.fromResponse(name, DNS.MX, m, rr -> rr);
		};
	}

	private final Map<String, String> txt = new HashMap<>();
	private final Set<String> mx = new HashSet<>();

	private List<AdminRequest> requests(String... domains) {
		MailDnsRecords records = new MailDnsRecords(() -> TestDkim.keys(txt), () -> mx(mx), () -> "mx.test");
		for (String d : domains) {
			records.check(d);
		}
		return records.requests(List.of(domains));
	}

	private static List<String> ids(List<AdminRequest> requests) {
		return requests.stream().map(AdminRequest::getId).collect(Collectors.toList());
	}

	@Test
	public void aDomainWithNothingGetsAllThree() {
		List<AdminRequest> ret = requests("a.test");
		assertEquals(List.of("mx a.test", "spf a.test", "dmarc a.test"), ids(ret));
		assertEquals("name: @\ntype: MX\nvalue: 10 mx.test.\ndomain: a.test", ret.get(0).getDetails());
		assertEquals("name: @\ntype: TXT\nvalue: v=spf1 mx -all\ndomain: a.test", ret.get(1).getDetails());
		assertEquals("name: _dmarc\ntype: TXT\nvalue: v=DMARC1; p=none; rua=mailto:postmaster@a.test\ndomain: a.test",
				ret.get(2).getDetails());
		assertTrue(ret.stream().allMatch(r -> r.getLabel().equals("dns.record")));
	}

	@Test
	public void aRecordThatIsThereIsLeftAloneWhateverItSays() {
		mx.add("a.test");
		txt.put("a.test", "v=spf1 ip4:192.0.2.1 ~all");
		txt.put("_dmarc.a.test", "v=DMARC1;p=reject");
		assertEquals(List.of(), requests("a.test"));
	}

	@Test
	public void anotherTextRecordIsNotAnSpfRecord() {
		mx.add("a.test");
		txt.put("a.test", "v=spf10 something else");
		txt.put("_dmarc.a.test", "v=DMARC1; p=none");
		assertEquals(List.of("spf a.test"), ids(requests("a.test")));
	}

	@Test
	public void nothingIsAskedForWhileDnsCanNotSay() {
		txt.put("tempfail.test", "TEMPFAIL");
		txt.put("_dmarc.tempfail.test", "TEMPFAIL");
		assertEquals(List.of(), requests("tempfail.test"));
	}

	@Test
	public void nothingIsAskedForBeforeItWasLookedFor() {
		MailDnsRecords records = new MailDnsRecords(() -> TestDkim.keys(txt), () -> mx(mx), () -> "mx.test");
		assertEquals(List.of(), records.requests(List.of("a.test")));
	}
}
