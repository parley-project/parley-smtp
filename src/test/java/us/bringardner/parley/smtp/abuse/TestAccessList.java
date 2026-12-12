package us.bringardner.parley.smtp.abuse;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.net.InetAddress;
import java.util.Arrays;

import org.junit.jupiter.api.Test;

import us.bringardner.parley.smtp.MailAddress;
import us.bringardner.parley.smtp.abuse.AccessList.Action;
import us.bringardner.parley.smtp.abuse.AccessList.Decision;

public class TestAccessList {

	private static MailAddress from(String a) throws Exception {
		return MailAddress.parse(a, false);
	}

	private static InetAddress ip(String a) throws Exception {
		return InetAddress.getByName(a);
	}

	@Test
	public void entriesAreToldByForm() throws Exception {
		AccessList l = AccessList.parse("allow 192.0.2.0/24;deny Spammer@Example.ORG;junk example.net;deny 2001:db8::/32;allow 198.51.100.7");
		assertEquals(5, l.getEntries().size());
		assertEquals(AccessList.Kind.IP, l.getEntries().get(0).getKind());
		assertEquals(AccessList.Kind.SENDER, l.getEntries().get(1).getKind());
		assertEquals("spammer@example.org", l.getEntries().get(1).getValue());
		assertEquals(AccessList.Kind.DOMAIN, l.getEntries().get(2).getKind());
		assertEquals(AccessList.Kind.IP, l.getEntries().get(3).getKind());
		assertEquals("198.51.100.7", l.getEntries().get(4).getValue());
		assertEquals("allow 192.0.2.0/24;deny spammer@example.org;junk example.net;deny 2001:db8:0:0:0:0:0:0/32;allow 198.51.100.7"
				.replace("2001:db8:0:0:0:0:0:0", l.getEntries().get(3).getValue().replace("/32", "")), l.toAttribute());
	}

	@Test
	public void networkIsKeptWithoutHostBits() {
		assertEquals("192.0.2.0/24", AccessList.parseEntry("allow 192.0.2.77/24").getValue());
		assertEquals("10.0.0.0/8", AccessList.parseEntry("deny 10.1.2.3/8").getValue());
	}

	@Test
	public void matching() throws Exception {
		AccessList l = AccessList.parse("allow 192.0.2.0/24");
		assertTrue(l.evaluate(ip("192.0.2.9"), from("a@x.test")).isAllowedByAddress());
		assertNull(l.evaluate(ip("192.0.3.9"), from("a@x.test")).getAction());
		assertNull(l.evaluate(ip("2001:db8::1"), from("a@x.test")).getAction(), "v6 is not in a v4 network");

		l = AccessList.parse("deny example.org");
		assertTrue(l.evaluate(ip("192.0.2.9"), from("a@example.org")).isDeny());
		assertTrue(l.evaluate(ip("192.0.2.9"), from("a@mail.example.org")).isDeny(), "subdomain");
		assertNull(l.evaluate(ip("192.0.2.9"), from("a@notexample.org")).getAction(), "not a suffix of the name");
		assertNull(l.evaluate(ip("192.0.2.9"), null).getAction(), "the empty sender matches nothing");

		l = AccessList.parse("junk bob@example.org");
		assertTrue(l.evaluate(ip("192.0.2.9"), from("BOB@Example.org")).isJunk());
		assertNull(l.evaluate(ip("192.0.2.9"), from("rob@example.org")).getAction());
	}

	@Test
	public void senderAndDomainAllowNeverOverrideAuthentication() throws Exception {
		Decision d = AccessList.parse("allow example.org").evaluate(ip("192.0.2.9"), from("a@example.org"));
		assertTrue(d.isAllow());
		assertFalse(d.isAllowedByAddress());
	}

	@Test
	public void denyBeatsJunkBeatsAllowInOneList() throws Exception {
		AccessList l = AccessList.parse("allow example.org;junk a@example.org");
		assertTrue(l.evaluate(ip("192.0.2.9"), from("a@example.org")).isJunk());
		l = AccessList.parse("junk a@example.org;deny example.org;allow 192.0.2.0/24");
		Decision d = l.evaluate(ip("192.0.2.9"), from("a@example.org"));
		assertTrue(d.isDeny());
		assertFalse(d.isAllowedByAddress());
	}

	@Test
	public void usersListBeatsTheDomainsOnlyWhenItMatches() throws Exception {
		AccessList user = AccessList.parse("allow example.org");
		AccessList domain = AccessList.parse("deny example.org;deny other.test");
		assertTrue(AccessList.decide(user, domain, ip("192.0.2.9"), from("a@example.org")).isAllow());
		assertTrue(AccessList.decide(user, domain, ip("192.0.2.9"), from("a@other.test")).isDeny(), "the user's list says nothing");
		assertNull(AccessList.decide(null, null, ip("192.0.2.9"), from("a@other.test")).getAction());
		assertTrue(AccessList.decide(null, domain, ip("192.0.2.9"), from("a@other.test")).isDeny());
	}

	@Test
	public void lenientReadSkipsWhatIsNotAnEntry() {
		AccessList l = AccessList.parse("nonsense;;allow ;deny example.org;block x.test;allow 300.1.1.1;junk a@@b");
		assertEquals(1, l.getEntries().size());
		assertEquals(Action.DENY, l.getEntries().get(0).getAction());
		assertTrue(AccessList.parse(null).isEmpty());
	}

	@Test
	public void strictReadSaysWhatIsWrong() {
		assertThrows(IllegalArgumentException.class, () -> AccessList.parseStrict(Arrays.asList("block x.test")));
		assertThrows(IllegalArgumentException.class, () -> AccessList.parseStrict(Arrays.asList("allow 10.0.0.0/33")));
		assertThrows(IllegalArgumentException.class, () -> AccessList.parseStrict(Arrays.asList("deny a=b@x.test")));
		AccessList l = AccessList.parseStrict(Arrays.asList("deny x.test", " ", "deny X.test", "junk y.test"));
		assertEquals(Arrays.asList("deny x.test", "junk y.test"), l.toTexts(), "blank skipped, duplicate dropped");
		String[] many = new String[AccessList.MAX_ENTRIES + 1];
		for (int i = 0; i < many.length; i++) {
			many[i] = "deny d" + i + ".test";
		}
		assertThrows(IllegalArgumentException.class, () -> AccessList.parseStrict(Arrays.asList(many)));
	}

	@Test
	public void emptyListHasNoAttribute() {
		assertNull(AccessList.empty().toAttribute());
	}
}
