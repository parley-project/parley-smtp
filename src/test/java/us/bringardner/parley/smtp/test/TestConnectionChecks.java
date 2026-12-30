package us.bringardner.parley.smtp.test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static us.bringardner.parley.mail.test.MailTestSupport.ACL_FILE;
import static us.bringardner.parley.mail.test.MailTestSupport.deleteAll;

import java.net.InetAddress;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import us.bringardner.parley.files.FileSource;
import us.bringardner.parley.files.FileSourceFactory;
import us.bringardner.parley.net.server.FileUserRegistry;
import us.bringardner.parley.net.server.Server;
import us.bringardner.parley.smtp.abuse.ConnectionChecks;
import us.bringardner.parley.smtp.abuse.Dnsbl;
import us.bringardner.parley.smtp.abuse.RateLimiter;
import us.bringardner.parley.smtp.server.SmtpServer;

/** The checks of a client before any mail: block lists, HELO, pregreet and rate limits. */
public class TestConnectionChecks {

	private static SmtpServer b;
	private static FileSource rootB;

	@BeforeAll
	public static void start() throws Exception {
		System.setProperty("parley.mail.smtp." + FileUserRegistry.PROPERTY_FILE, ACL_FILE);
		System.setProperty("parley.mail.smtp." + Server.AUTHENTICATION_PROVIDER_PROPERTY, FileUserRegistry.class.getName());
		rootB = FileSourceFactory.getDefaultFactory().createTempDirectory("ccB");
		b = new SmtpServer(0, SmtpServer.SMTP_NAME, false);
		b.setMaildropRoot(rootB);
		MailStoreSetup.setUp(rootB);
		b.setHostname("mx.b.test");
		b.getDeliveryConfig().getLocalDomains().clear();
		b.addLocalDomain("b.test");
		b.setRequireTlsForLogin(false); // these tests log in without TLS
		b.startAndWait(10000);
	}

	@AfterAll
	public static void stop() throws Exception {
		if (b != null) {
			b.stop();
		}
		deleteAll(rootB);
	}

	@AfterEach
	public void reset() {
		ConnectionChecks c = b.getConnectionChecks();
		c.setLogOnly(false);
		c.setCheckHelo(false);
		c.setRequireReverseDns(false);
		c.setPregreetMillis(0);
		c.setMaxConnectionsPerMinute(0);
		c.setMaxConcurrentPerAddress(0);
		c.setMaxMessagesPerMinute(0);
		c.setMaxRecipientsPerMinute(0);
		c.setMaxUserMessagesPerMinute(ConnectionChecks.DEFAULT_MAX_USER_MESSAGES_PER_MINUTE);
		c.setMaxUserRecipientsPerMinute(ConnectionChecks.DEFAULT_MAX_USER_RECIPIENTS_PER_MINUTE);
		c.setMaxUserMessagesPerDay(ConnectionChecks.DEFAULT_MAX_USER_MESSAGES_PER_DAY);
		c.setMaxUserRecipientsPerDay(ConnectionChecks.DEFAULT_MAX_USER_RECIPIENTS_PER_DAY);
		c.getDnsbl().setZones(new ArrayList<>());
		c.resetCounters();
	}

	private static List<Object> a(String address) {
		Map<String, Object> m = new HashMap<>();
		m.put("A", address);
		return Arrays.asList(m);
	}

	@Test
	public void dnsblListsOnlyRealListings() throws Exception {
		Map<String, Object> zone = new HashMap<>();
		zone.put("1.2.0.192.bl.test", a("127.0.0.2"));
		zone.put("9.2.0.192.bl.test", a("127.255.255.254")); // the list refusing the query
		zone.put("2.2.0.192.second.test", a("127.0.0.4"));
		zone.put("3.2.0.192.bl.test", Arrays.asList("TIMEOUT"));
		TestSpfSuite.Zone dns = new TestSpfSuite.Zone(zone);

		Dnsbl d = new Dnsbl();
		assertNull(d.listedIn(InetAddress.getByName("192.0.2.1"), dns), "no zones");
		d.setZones(Arrays.asList("bl.test.", " second.test "));
		assertEquals("bl.test", d.listedIn(InetAddress.getByName("192.0.2.1"), dns));
		assertEquals("second.test", d.listedIn(InetAddress.getByName("192.0.2.2"), dns), "the second zone");
		assertNull(d.listedIn(InetAddress.getByName("192.0.2.9"), dns), "127.255.255.x is not a listing");
		assertNull(d.listedIn(InetAddress.getByName("192.0.2.3"), dns), "a failed lookup is not a listing");
		assertNull(d.listedIn(InetAddress.getByName("192.0.2.77"), dns), "not listed");
		assertNull(d.listedIn(InetAddress.getByName("127.0.0.1"), dns), "a loopback address is never asked");
		assertNull(d.listedIn(InetAddress.getByName("10.0.0.1"), dns), "a private address is never asked");
	}

	@Test
	public void dnsblKeepsAnswersAndDoesNotKeepFailures() throws Exception {
		Map<String, Object> zone = new HashMap<>();
		zone.put("1.2.0.192.bl.test", a("127.0.0.2"));
		zone.put("3.2.0.192.bl.test", Arrays.asList("TIMEOUT"));
		TestSpfSuite.Zone inner = new TestSpfSuite.Zone(zone);
		java.util.concurrent.atomic.AtomicInteger asked = new java.util.concurrent.atomic.AtomicInteger();
		us.bringardner.parley.smtp.spf.SpfDns dns = (name, type) -> {
			asked.incrementAndGet();
			return inner.lookup(name, type);
		};
		Dnsbl d = new Dnsbl();
		d.setZones(Arrays.asList("bl.test"));

		assertEquals("bl.test", d.listedIn(InetAddress.getByName("192.0.2.1"), dns));
		int afterFirst = asked.get();
		assertEquals("bl.test", d.listedIn(InetAddress.getByName("192.0.2.1"), dns));
		assertEquals(afterFirst, asked.get(), "a listing is kept");

		assertNull(d.listedIn(InetAddress.getByName("192.0.2.77"), dns));
		int afterNotListed = asked.get();
		assertNull(d.listedIn(InetAddress.getByName("192.0.2.77"), dns));
		assertEquals(afterNotListed, asked.get(), "that an address is not listed is kept too");

		assertNull(d.listedIn(InetAddress.getByName("192.0.2.3"), dns));
		int afterFailed = asked.get();
		assertNull(d.listedIn(InetAddress.getByName("192.0.2.3"), dns));
		assertTrue(asked.get() > afterFailed, "a failed lookup is not kept, so it is asked again");

		d.setZones(Arrays.asList("bl.test"));
		int beforeClear = asked.get();
		assertEquals("bl.test", d.listedIn(InetAddress.getByName("192.0.2.1"), dns));
		assertTrue(asked.get() > beforeClear, "changing the zones forgets what was kept");
	}

	@Test
	public void checkBlockListGivesTheRefusal() throws Exception {
		Map<String, Object> zone = new HashMap<>();
		zone.put("1.2.0.192.bl.test", a("127.0.0.2"));
		ConnectionChecks c = new ConnectionChecks();
		c.getDnsbl().setZones(Arrays.asList("bl.test"));
		ConnectionChecks.Refusal r = c.checkBlockList(InetAddress.getByName("192.0.2.1"), new TestSpfSuite.Zone(zone));
		assertNotNull(r);
		assertEquals(554, r.code);
		assertEquals("5.7.1", r.enhanced);
		assertTrue(r.text.contains("[192.0.2.1] blocked using bl.test"), r.text);
	}

	@Test
	public void rateLimiterSlidesItsWindow() {
		RateLimiter r = new RateLimiter(1000);
		long t = 10_000;
		assertTrue(r.tryAcquire("x", 2, t));
		assertTrue(r.tryAcquire("x", 2, t + 100));
		assertFalse(r.tryAcquire("x", 2, t + 200), "over the limit");
		assertTrue(r.tryAcquire("y", 2, t + 200), "another key");
		assertTrue(r.tryAcquire("x", 2, t + 1100), "the first event has left the window");
		assertTrue(r.tryAcquire("x", 0, t), "no limit");
	}

	@Test
	public void aPrivateClientIsNeverBlocked() throws Exception {
		b.getConnectionChecks().getDnsbl().setZones(Arrays.asList("bl.test"));
		try (TestSmtpServer.Client c = new TestSmtpServer.Client(b.getLocalPort())) {
			assertTrue(c.greeting.startsWith("220 "), c.greeting);
		}
	}

	@Test
	public void connectionRate() throws Exception {
		b.getConnectionChecks().setMaxConnectionsPerMinute(2);
		for (int i = 0; i < 2; i++) {
			try (TestSmtpServer.Client c = new TestSmtpServer.Client(b.getLocalPort())) {
				assertTrue(c.greeting.startsWith("220 "), c.greeting);
			}
		}
		try (TestSmtpServer.Client c = new TestSmtpServer.Client(b.getLocalPort())) {
			assertTrue(c.greeting.startsWith("421 4.7.0 "), c.greeting);
		}
	}

	@Test
	public void concurrentConnections() throws Exception {
		b.getConnectionChecks().setMaxConcurrentPerAddress(1);
		// an earlier test's connection is counted out a moment after its client closed it
		TestSmtpServer.Client[] let = new TestSmtpServer.Client[1];
		TestSmtpServer.waitFor(() -> {
			try {
				TestSmtpServer.Client c = new TestSmtpServer.Client(b.getLocalPort());
				if (c.greeting.startsWith("220 ")) {
					let[0] = c;
					return true;
				}
				c.close();
				return false;
			} catch (java.io.IOException e) {
				return false;
			}
		}, 10_000, "the first client to be let in");
		try (TestSmtpServer.Client first = let[0]) {
			try (TestSmtpServer.Client second = new TestSmtpServer.Client(b.getLocalPort())) {
				assertTrue(second.greeting.startsWith("421 4.7.0 "), second.greeting);
			}
		}
		// the first one ends, so the count falls and a new client is let in
		TestSmtpServer.waitFor(() -> {
			try (TestSmtpServer.Client c = new TestSmtpServer.Client(b.getLocalPort())) {
				return c.greeting.startsWith("220 ");
			} catch (Exception e) {
				return false;
			}
		}, 10000, "a connection after the first ended");
	}

	/** The HELO name is checked at DATA, and only for a client that may not relay (it is stored at EHLO). */
	@Test
	public void heloNames() throws Exception {
		b.getConnectionChecks().setCheckHelo(true);
		String[][] names = {{"localhost", "not fully qualified"}, {"mx.b.test", "our own name"}, {"B.TEST", "our own domain"}};
		for (String[] n : names) {
			try (TestSmtpServer.Client c = new TestSmtpServer.Client(b.getLocalPort())) {
				c.ok("EHLO " + n[0], "250"); // EHLO itself refuses nothing
				c.ok("MAIL FROM:<a@client.example>", "250");
				c.ok("RCPT TO:<team1@b.test>", "250");
				String reply = c.cmd("DATA");
				assertTrue(reply.startsWith("554 5.7.1 "), n[1] + ": " + reply);
				// the transaction is over, but the session goes on
				assertTrue(c.cmd("NOOP").startsWith("250"));
			}
		}
		try (TestSmtpServer.Client c = new TestSmtpServer.Client(b.getLocalPort())) {
			c.ok("EHLO client.example", "250");
			c.ok("MAIL FROM:<a@client.example>", "250");
			c.ok("RCPT TO:<team1@b.test>", "250");
			c.ok("DATA", "354");
			c.send(".");
			assertTrue(c.reply().startsWith("250"));
		}
		try (TestSmtpServer.Client c = new TestSmtpServer.Client(b.getLocalPort())) {
			c.ok("EHLO [192.0.2.7]", "250"); // an address literal
		}
	}

	@Test
	public void logOnlyRefusesNothing() throws Exception {
		b.getConnectionChecks().setCheckHelo(true);
		b.getConnectionChecks().setMaxConnectionsPerMinute(1);
		b.getConnectionChecks().setLogOnly(true);
		for (int i = 0; i < 3; i++) {
			try (TestSmtpServer.Client c = new TestSmtpServer.Client(b.getLocalPort())) {
				assertTrue(c.greeting.startsWith("220 "), c.greeting);
				c.ok("EHLO localhost", "250");
			}
		}
	}

	@SuppressWarnings("resource")
	@Test
	public void pregreet() throws Exception {
		b.getConnectionChecks().setPregreetMillis(400);
		// a polite client waits for the greeting
		try (TestSmtpServer.Client c = new TestSmtpServer.Client(b.getLocalPort())) {
			assertTrue(c.greeting.startsWith("220 "), c.greeting);
		}
		// an impatient one talks first
		try (java.net.Socket s = new java.net.Socket("localhost", b.getLocalPort())) {
			s.setSoTimeout(10000);
			s.getOutputStream().write("EHLO client.example\r\n".getBytes());
			s.getOutputStream().flush();
			String reply = new java.io.BufferedReader(new java.io.InputStreamReader(s.getInputStream())).readLine();
			assertNotNull(reply);
			assertTrue(reply.startsWith("554 5.5.0 "), reply);
		}
	}

	@Test
	public void messageRate() throws Exception {
		b.getConnectionChecks().setMaxMessagesPerMinute(2);
		try (TestSmtpServer.Client c = new TestSmtpServer.Client(b.getLocalPort())) {
			c.ok("EHLO client.example", "250");
			c.ok("MAIL FROM:<a@client.example>", "250");
			c.ok("RSET", "250");
			c.ok("MAIL FROM:<a@client.example>", "250");
			c.ok("RSET", "250");
			assertTrue(c.cmd("MAIL FROM:<a@client.example>").startsWith("450 4.7.1 "));
		}
	}

	@Test
	public void recipientRate() throws Exception {
		b.getConnectionChecks().setMaxRecipientsPerMinute(2);
		try (TestSmtpServer.Client c = new TestSmtpServer.Client(b.getLocalPort())) {
			c.ok("EHLO client.example", "250");
			c.ok("MAIL FROM:<a@client.example>", "250");
			c.ok("RCPT TO:<team1@b.test>", "250");
			c.ok("RCPT TO:<team1@b.test>", "250");
			assertTrue(c.cmd("RCPT TO:<team1@b.test>").startsWith("450 4.7.1 "));
		}
	}

	// ------------------------------------------------------------------ limits of a logged-in user

	@Test
	public void userLimitsHaveDefaults() {
		ConnectionChecks c = new ConnectionChecks();
		assertEquals(30, c.getMaxUserMessagesPerMinute());
		assertEquals(100, c.getMaxUserRecipientsPerMinute());
		assertEquals(1000, c.getMaxUserMessagesPerDay());
		assertEquals(2000, c.getMaxUserRecipientsPerDay());
	}

	@Test
	public void userRecipientLimitOfAMinute() {
		ConnectionChecks c = new ConnectionChecks();
		c.setMaxUserRecipientsPerMinute(2);
		assertNull(c.checkUserRecipientRate("tony"));
		assertNull(c.checkUserRecipientRate("Tony"), "the name's case doesn't matter");
		ConnectionChecks.Refusal r = c.checkUserRecipientRate("TONY");
		assertNotNull(r);
		assertEquals(450, r.code);
		assertEquals("4.7.1", r.enhanced);
		assertTrue(r.account);
		assertTrue(r.check.contains("tony"), r.check);
		assertNull(c.checkUserRecipientRate("carol"), "another user has the limit of their own");
	}

	@Test
	public void userMessageLimitOfADay() {
		ConnectionChecks c = new ConnectionChecks();
		c.setMaxUserMessagesPerMinute(0);
		c.setMaxUserMessagesPerDay(3);
		for (int i = 0; i < 3; i++) {
			assertNull(c.checkUserMessageRate("tony"), "message " + i);
		}
		ConnectionChecks.Refusal r = c.checkUserMessageRate("tony");
		assertNotNull(r);
		assertEquals(450, r.code);
		assertTrue(r.text.contains("Daily"), r.text);
		c.resetCounters();
		assertNull(c.checkUserMessageRate("tony"), "the counts start again");
	}

	@Test
	public void userLimitOfZeroIsNoLimit() {
		ConnectionChecks c = new ConnectionChecks();
		c.setMaxUserMessagesPerMinute(0);
		c.setMaxUserMessagesPerDay(0);
		c.setMaxUserRecipientsPerMinute(0);
		c.setMaxUserRecipientsPerDay(0);
		for (int i = 0; i < 500; i++) {
			assertNull(c.checkUserMessageRate("tony"));
			assertNull(c.checkUserRecipientRate("tony"));
		}
	}

	/** A logged-in user is limited by name at MAIL and at RCPT, on the connection and in a later one. */
	@Test
	public void loggedInUserIsLimitedOnTheServer() throws Exception {
		ConnectionChecks c = b.getConnectionChecks();
		c.setMaxUserRecipientsPerMinute(2);
		for (int session = 0; session < 2; session++) {
			try (TestSmtpServer.Client client = new TestSmtpServer.Client(b.getLocalPort())) {
				client.ok("EHLO client.example", "250");
				client.ok("AUTH PLAIN " + TestSmtpServer.plain("tony", "secret"), "235");
				client.ok("MAIL FROM:<>", "250");
				if (session == 0) {
					assertFalse(client.cmd("RCPT TO:<x1@b.test>").startsWith("450"), "first recipient");
					assertFalse(client.cmd("RCPT TO:<x2@b.test>").startsWith("450"), "second recipient");
					String reply = client.cmd("RCPT TO:<x3@b.test>");
					assertTrue(reply.startsWith("450 4.7.1 Too many recipients from your account"), reply);
				} else {
					// the count is the user's, not the connection's
					String reply = client.cmd("RCPT TO:<x4@b.test>");
					assertTrue(reply.startsWith("450 4.7.1 Too many recipients from your account"), reply);
				}
			}
		}
	}

	@Test
	public void loggedInUserMessageLimit() throws Exception {
		ConnectionChecks c = b.getConnectionChecks();
		c.setMaxUserMessagesPerMinute(2);
		try (TestSmtpServer.Client client = new TestSmtpServer.Client(b.getLocalPort())) {
			client.ok("EHLO client.example", "250");
			client.ok("AUTH PLAIN " + TestSmtpServer.plain("tony", "secret"), "235");
			client.ok("MAIL FROM:<>", "250");
			client.ok("RSET", "250");
			client.ok("MAIL FROM:<>", "250");
			client.ok("RSET", "250");
			String reply = client.cmd("MAIL FROM:<>");
			assertTrue(reply.startsWith("450 4.7.1 Too many messages from your account"), reply);
		}
	}

	@Test
	public void userLimitsOnlyLogWhenLogOnly() throws Exception {
		ConnectionChecks c = b.getConnectionChecks();
		c.setLogOnly(true);
		c.setMaxUserRecipientsPerMinute(1);
		try (TestSmtpServer.Client client = new TestSmtpServer.Client(b.getLocalPort())) {
			client.ok("EHLO client.example", "250");
			client.ok("AUTH PLAIN " + TestSmtpServer.plain("tony", "secret"), "235");
			client.ok("MAIL FROM:<>", "250");
			for (int i = 0; i < 3; i++) {
				assertFalse(client.cmd("RCPT TO:<x" + i + "@b.test>").startsWith("450"), "recipient " + i);
			}
		}
	}

	@Test
	public void userLimitsDoNotApplyToAnotherUsersOrAnAnonymousClient() throws Exception {
		ConnectionChecks c = b.getConnectionChecks();
		c.setMaxUserRecipientsPerMinute(1);
		try (TestSmtpServer.Client client = new TestSmtpServer.Client(b.getLocalPort())) {
			// not logged in: the limits of the address (none here), not of a user
			client.ok("EHLO client.example", "250");
			client.ok("MAIL FROM:<a@client.example>", "250");
			for (int i = 0; i < 3; i++) {
				assertFalse(client.cmd("RCPT TO:<x" + i + "@b.test>").startsWith("450 4.7.1 Too many recipients from your account"));
			}
		}
	}
}
