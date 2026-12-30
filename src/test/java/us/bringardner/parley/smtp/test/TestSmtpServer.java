package us.bringardner.parley.smtp.test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static us.bringardner.parley.mail.test.MailTestSupport.ACL_FILE;
import static us.bringardner.parley.mail.test.MailTestSupport.deleteAll;
import static us.bringardner.parley.mail.test.MailTestSupport.downAcl;
import static us.bringardner.parley.mail.test.MailTestSupport.scramAcl;
import static us.bringardner.parley.mail.test.MailTestSupport.scratchFile;

import java.io.BufferedInputStream;
import java.io.Closeable;
import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.function.BooleanSupplier;

import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.TrustManager;
import javax.net.ssl.X509TrustManager;

import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Tag;

import us.bringardner.parley.files.FileSource;
import us.bringardner.parley.files.FileSourceFactory;
import us.bringardner.parley.iam.AuthorizationResult;
import us.bringardner.parley.iam.ParleyPermission;
import us.bringardner.parley.iam.ProtectedResource;
import us.bringardner.parley.iam.Requester;
import us.bringardner.parley.iam.UserRegistry;
import us.bringardner.parley.iam.registry.ForwardingUserRegistry;
import us.bringardner.parley.mail.store.MailStore;
import us.bringardner.parley.mail.store.Mailbox;
import us.bringardner.parley.mail.store.MailboxRegistry;
import us.bringardner.parley.net.IProcessorFactory;
import us.bringardner.parley.net.ServerTestSupport;
import us.bringardner.parley.net.sasl.ISaslClient;
import us.bringardner.parley.net.sasl.SaslException;
import us.bringardner.parley.net.sasl.ScramMechanism;
import us.bringardner.parley.net.server.FileUserRegistry;
import us.bringardner.parley.net.server.Server;
import us.bringardner.parley.smtp.queue.DeliveryConfig;
import us.bringardner.parley.smtp.queue.DeliveryException;
import us.bringardner.parley.smtp.queue.MxResolver;
import us.bringardner.parley.smtp.server.SmtpCommand;
import us.bringardner.parley.smtp.server.SmtpRequestProcessor;
import us.bringardner.parley.smtp.server.SmtpServer;
import us.bringardner.parley.logging.testing.ErrorsExpected;

/**
 * End-to-end tests of SmtpServer over real sockets. Server A (domain a.test)
 * has a relay port and a submission port sharing one queue; server B (domain
 * b.test) is the "remote" MX that A relays to.
 */
@ErrorsExpected
@Tag("smoke")
public class TestSmtpServer {

	private static final String KEYSTORE = scratchFile("pop3keystore.p12");

	private static SmtpServer a;
	private static SmtpServer submission;
	private static SmtpServer b;
	private static FileSource rootA;
	private static FileSource rootB;
	private static int closedPort;

	@BeforeAll
	public static void start() throws Exception {
		ServerTestSupport.writeKeystore(FileSource.of(new File(KEYSTORE)));
		// The submission server reads its settings with its own prefix
		for (String prefix : new String[] {SmtpServer.SMTP_PREFIX, SmtpServer.SUBMISSION_PREFIX}) {
			System.setProperty(prefix + ".keyStoreName", KEYSTORE);
			System.setProperty(prefix + ".keyStorePassword", ServerTestSupport.KEYSTORE_PASSWORD);
			System.setProperty(prefix + ".keyStoreType", "PKCS12");
			System.setProperty(prefix + "." + FileUserRegistry.PROPERTY_FILE, ACL_FILE);
			System.setProperty(prefix + "." + Server.AUTHENTICATION_PROVIDER_PROPERTY, FileUserRegistry.class.getName());
		}
		FileSourceFactory f = FileSourceFactory.getDefaultFactory();
		rootA = f.createTempDirectory("smtpA");
		rootB = f.createTempDirectory("smtpB");
		try (ServerSocket s = new ServerSocket(0)) {
			closedPort = s.getLocalPort();
		}

		b = server(rootB, "mx.b.test", "b.test");
		b.startAndWait(10000);

		a = server(rootA, "mx.a.test", "a.test");
		DeliveryConfig c = a.getDeliveryConfig();
		c.setResolver((domain, port) -> {
			switch (domain) {
			case "b.test":
				return List.of(new MxResolver.Route("127.0.0.1", b.getLocalPort()));
			case "down.test":
				return List.of(new MxResolver.Route("127.0.0.1", closedPort));
			case "nullmx.test":
				throw DeliveryException.permanent("5.1.10", "The domain " + domain + " accepts no mail (null MX)");
			default:
				throw DeliveryException.permanent("5.1.2", "The domain " + domain + " doesn't exist");
			}
		});
		c.setRetrySchedule(300);
		c.setDelayWarning(600);
		c.setMaxAge(2500);
		c.setConnectTimeout(2000);
		c.addAlias("sales", "tony", "team1@b.test");
		c.addAlias("loop1", "loop2");
		c.addAlias("loop2", "loop1");
		a.startAndWait(10000);

		submission = new SmtpServer(0, SmtpServer.SMTP_NAME, false, SmtpServer.SUBMISSION_PREFIX); // a submission server from the start
		submission.setMaildropRoot(rootA);
		submission.setHostname("mx.a.test");
		submission.setLoginFailureDelay(0);
		submission.setRequireTlsForLogin(false); // most tests log in without TLS
		submission.setQueue(a.getQueue());
		submission.addListener("strict", 0, null, false).setRequireTls(true);
		submission.startAndWait(10000);
	}

	private static SmtpServer server(FileSource root, String host, String domain) throws IOException {
		SmtpServer s = new SmtpServer(0, SmtpServer.SMTP_NAME, false);
		s.setMaildropRoot(root);
		MailStoreSetup.setUp(root); // as an administrator would
		s.setHostname(host);
		s.getDeliveryConfig().getLocalDomains().clear();
		s.addLocalDomain(domain);
		s.setLoginFailureDelay(0);
		s.setRequireTlsForLogin(false); // most tests log in without TLS
		s.getSpf().setDns(new TestSpfSuite.Zone(new java.util.HashMap<>())); // SPF without real DNS: every domain has none
		s.getDmarc().setDns(TestDkim.keys(new java.util.HashMap<>())::txt); // nor DMARC: no policy records
		return s;
	}

	@AfterAll
	public static void stop() throws Exception {
		for (SmtpServer s : new SmtpServer[] {submission, a, b}) {
			if (s != null) {
				s.stop();
			}
		}
		deleteAll(rootA);
		deleteAll(rootB);
	}

	// ------------------------------------------------------------------ helpers

	/** A minimal SMTP client on a raw socket. */
	static final class Client implements Closeable {
		private final int port;
		Socket socket;
		InputStream in;
		OutputStream out;
		final String greeting;

		Client(int port) throws IOException {
			this.port = port;
			socket = new Socket("localhost", port);
			socket.setSoTimeout(30000);
			in = new BufferedInputStream(socket.getInputStream());
			out = socket.getOutputStream();
			greeting = reply();
		}

		String line() throws IOException {
			StringBuilder sb = new StringBuilder();
			java.io.ByteArrayOutputStream b = new java.io.ByteArrayOutputStream();
			int c;
			while ((c = in.read()) >= 0 && c != '\n') {
				if (c != '\r') {
					b.write(c);
				}
			}
			if (c < 0 && b.size() == 0) {
				return null;
			}
			sb.append(b.toString(StandardCharsets.UTF_8));
			return sb.toString();
		}

		/** A whole reply; multi-line replies are joined with "\n". */
		String reply() throws IOException {
			StringBuilder sb = new StringBuilder();
			String l;
			while ((l = line()) != null) {
				if (sb.length() > 0) {
					sb.append('\n');
				}
				sb.append(l);
				if (l.length() < 4 || l.charAt(3) == ' ') {
					break;
				}
			}
			return l == null && sb.length() == 0 ? null : sb.toString();
		}

		void send(String text) throws IOException {
			out.write((text + "\r\n").getBytes(StandardCharsets.UTF_8));
			out.flush();
		}

		void sendRaw(byte[] b) throws IOException {
			out.write(b);
			out.flush();
		}

		String cmd(String text) throws IOException {
			send(text);
			return reply();
		}

		void ok(String text, String expectedPrefix) throws IOException {
			String r = cmd(text);
			if (!r.startsWith(expectedPrefix)) {
				throw new AssertionError(text + " -> " + r);
			}
		}

		void startTls() throws Exception {
			SSLContext ctx = SSLContext.getInstance("TLS");
			ctx.init(null, new TrustManager[] {new X509TrustManager() {
				@Override
				public void checkClientTrusted(X509Certificate[] chain, String authType) {
				}

				@Override
				public void checkServerTrusted(X509Certificate[] chain, String authType) {
				}

				@Override
				public X509Certificate[] getAcceptedIssuers() {
					return new X509Certificate[0];
				}
			}}, null);
			SSLSocket ssl = (SSLSocket) ctx.getSocketFactory().createSocket(socket, "localhost", port, true);
			ssl.setUseClientMode(true);
			ssl.startHandshake();
			socket = ssl;
			in = new BufferedInputStream(ssl.getInputStream());
			out = ssl.getOutputStream();
		}

		/** A whole transaction; returns the final reply. */
		String sendMail(String from, String rcpt, String data) throws IOException {
			ok("MAIL FROM:<" + from + ">", "250");
			ok("RCPT TO:<" + rcpt + ">", "250");
			ok("DATA", "354");
			sendRaw(data.getBytes(StandardCharsets.UTF_8));
			send(".");
			return reply();
		}

		@Override
		public void close() throws IOException {
			socket.close();
		}
	}

	static String plain(String user, String password) {
		return Base64.getEncoder().encodeToString(("\0" + user + "\0" + password).getBytes(StandardCharsets.UTF_8));
	}

	/** The messages in a user's INBOX directory, as text, in name order. */
	static List<String> inbox(FileSource root, String maildrop) throws IOException {
		List<String> ret = new ArrayList<>();
		FileSource dir = root.getChild(maildrop);
		if (!dir.exists()) {
			return ret;
		}
		List<FileSource> files = new ArrayList<>();
		for (FileSource f : dir.listFiles()) {
			if (!f.getName().startsWith(".") && f.isFile()) {
				files.add(f);
			}
		}
		files.sort((x, y) -> x.getName().compareTo(y.getName()));
		for (FileSource f : files) {
			try (InputStream in = f.getInputStream()) {
				ret.add(new String(in.readAllBytes(), StandardCharsets.UTF_8));
			}
		}
		return ret;
	}

	/**
	 * Empty a maildrop. Waits until the queues have nothing left from earlier
	 * tests, so no late delivery lands in the new maildrop.
	 */
	static void reset(FileSource root, String maildrop) throws IOException {
		try {
			waitFor(() -> (a == null || a.getQueue().getEntries().isEmpty()) && (b == null || b.getQueue().getEntries().isEmpty()),
					30000, "the queues to empty");
		} catch (InterruptedException e) {
			Thread.currentThread().interrupt();
		} catch (AssertionError e) {
			throw new AssertionError(e.getMessage() + ": " + describeQueue(a) + describeQueue(b), e);
		}
		deleteAll(root.getChild(maildrop));
	}

	/** What a queue still holds and why, for a failure message. */
	static String describeQueue(SmtpServer s) {
		if (s == null) {
			return "";
		}
		StringBuilder sb = new StringBuilder(" [");
		for (var e : s.getQueue().getEntries()) {
			sb.append(e.getId()).append(" from ").append(e.getFrom());
			for (var r : e.getRecipients()) {
				sb.append(" to ").append(r.getAddress()).append(' ').append(r.getStatus()).append(" attempts=").append(r.getAttempts())
						.append(' ').append(r.getLastStatus()).append(' ').append(r.getLastResult());
			}
			sb.append("; ");
		}
		return sb.append(']').toString();
	}

	static void waitFor(BooleanSupplier condition, long millis, String what) throws InterruptedException {
		long end = System.currentTimeMillis() + millis;
		while (!condition.getAsBoolean()) {
			if (System.currentTimeMillis() > end) {
				throw new AssertionError("Timed out waiting for " + what);
			}
			Thread.sleep(50);
		}
	}

	static int count(FileSource root, String maildrop) {
		try {
			return inbox(root, maildrop).size();
		} catch (IOException e) {
			return -1;
		}
	}

	static String find(List<String> messages, String text) {
		for (String m : messages) {
			if (m.contains(text)) {
				return m;
			}
		}
		return null;
	}

	static final String MESSAGE = "From: x@ext.test\r\nTo: tony@a.test\r\nSubject: hello\r\n\r\nHello Tony\r\n..dot line\r\n";

	// ------------------------------------------------------------------ tests

	@Test
	public void testSession() throws Exception {
		try (Client c = new Client(a.getLocalPort())) {
			assertTrue(c.greeting.startsWith("220 mx.a.test ESMTP"), c.greeting);
			assertTrue(c.cmd("MAIL FROM:<x@ext.test>").startsWith("503 5.5.1"), "HELO first");
			String ehlo = c.cmd("EHLO client.example");
			for (String ext : new String[] {"PIPELINING", "SIZE 52428800", "8BITMIME", "SMTPUTF8", "ENHANCEDSTATUSCODES",
					"CHUNKING", "BINARYMIME", "DSN", "STARTTLS", "AUTH PLAIN LOGIN"}) {
				assertTrue(ehlo.contains("250-" + ext + "\n") || ehlo.endsWith("250 " + ext), ext + " in " + ehlo);
			}
			assertTrue(ehlo.startsWith("250-mx.a.test Hello client.example"), ehlo);
			assertTrue(c.cmd("EHLO").startsWith("501"));
			assertTrue(c.cmd("FOO").startsWith("500 5.5.2"));
			assertTrue(c.cmd("VRFY tony").startsWith("252 2.5.0"));
			assertTrue(c.cmd("EXPN list").startsWith("502"));
			assertTrue(c.cmd("HELP").startsWith("214"));
			assertTrue(c.cmd("NOOP anything").startsWith("250 2.0.0"));
			assertTrue(c.cmd("DATA").startsWith("503 5.5.1"), "DATA before MAIL");
			assertTrue(c.cmd("RCPT TO:<tony@a.test>").startsWith("503 5.5.1"));
			c.ok("MAIL FROM:<x@ext.test>", "250 2.1.0");
			assertTrue(c.cmd("MAIL FROM:<x@ext.test>").startsWith("503"), "nested MAIL");
			assertTrue(c.cmd("DATA").startsWith("554 5.5.1"), "no recipients");
			c.ok("RSET", "250 2.0.0");
			assertTrue(c.cmd("MAIL FROM:<x@ext.test> BOGUS=1").startsWith("555"));
			assertTrue(c.cmd("MAIL FROM:<not an address>").startsWith("501"));
			assertTrue(c.cmd("MAIL FROM:<x@ext.test> SIZE=999999999999").startsWith("552 5.3.4"));
			assertTrue(c.cmd("HELO client.example").startsWith("250 mx.a.test"));
			assertTrue(c.cmd("MAIL FROM:<x@ext.test> SIZE=10").startsWith("555"), "no parameters after HELO");
			assertTrue(c.cmd("QUIT").startsWith("221 2.0.0"));
			assertNull(c.reply(), "closed after QUIT");
		}
		try (Client c = new Client(a.getLocalPort())) {
			assertTrue(c.cmd("GET / HTTP/1.1").startsWith("421"), "not an SMTP client");
			assertNull(c.reply());
		}
	}

	/** A group's name is no mailbox: RCPT to it is refused like an unknown user's. */
	@Test
	public void testGroupIsNoRecipient() throws Exception {
		// nothing from earlier tests may be delivered while the queue has this registry
		reset(rootA, "staff");
		UserRegistry delivery = a.getQueue().getConfig().getUserRegistry();
		a.getQueue().getConfig().setUserRegistry(new FileUserRegistry() {
			{
				parseLine("tony, secret, READ|WRITE, groups=staff");
			}
		});
		try (Client c = new Client(a.getLocalPort())) {
			c.ok("EHLO client.example", "250");
			c.ok("MAIL FROM:<x@ext.test>", "250");
			String reply = c.cmd("RCPT TO:<staff@a.test>");
			assertTrue(reply.startsWith("550 5.1.1"), reply);
			c.ok("RCPT TO:<tony@a.test>", "250");
		} finally {
			a.getQueue().getConfig().setUserRegistry(delivery);
		}
	}

	@Test
	public void testLocalDelivery() throws Exception {
		reset(rootA, "tony");
		reset(rootA, "postmaster");
		try (Client c = new Client(a.getLocalPort())) {
			c.ok("EHLO client.example", "250");
			assertTrue(c.sendMail("x@ext.test", "tony@a.test", MESSAGE).startsWith("250 2.0.0 Ok: queued as "));
			c.ok("MAIL FROM:<>", "250");
			assertTrue(c.cmd("RCPT TO:<nobody@a.test>").startsWith("550 5.1.1"));
			// RCPT refuses nothing for being outside the local domains: a client that may not relay is refused at DATA
			c.ok("RCPT TO:<someone@b.test>", "250");
			assertTrue(c.cmd("DATA").startsWith("554 5.7.1 Relay access denied"), "not an open relay");
			c.ok("MAIL FROM:<>", "250");
			c.ok("RCPT TO:<Postmaster>", "250 2.1.5");
			c.ok("RCPT TO:<tony+news@A.TEST>", "250"); // subaddress, domain in any case
			c.ok("DATA", "354");
			c.send("Subject: to the postmaster\r\n\r\nhi\r\n.");
			assertTrue(c.reply().startsWith("250"));
		}
		waitFor(() -> count(rootA, "tony") == 2 && count(rootA, "postmaster") == 1, 30000, "local delivery");
		String m = find(inbox(rootA, "tony"), "Subject: hello");
		assertNotNull(m);
		assertTrue(m.startsWith("Return-Path: <x@ext.test>\r\nDelivered-To: tony@a.test\r\nReceived: from client.example ([127.0.0.1])\r\n"
				+ "\tby mx.a.test (Parley) with ESMTP id "), m);
		assertTrue(m.contains("\r\n\tfor <tony@a.test>; "), m);
		assertTrue(m.endsWith("\r\n\r\nHello Tony\r\n.dot line\r\n"), "dot-stuffing removed: " + m);
		String pm = inbox(rootA, "postmaster").get(0);
		assertTrue(pm.startsWith("Return-Path: <>\r\nDelivered-To: postmaster@a.test\r\n"), pm);

		// IMAP sees the same INBOX, with UIDs
		MailStore store = new MailStore(rootA.getChild("tony"), MailboxRegistry.get());
		Mailbox mb = store.open("INBOX");
		try {
			mb.refresh(true); // as SELECT does
			StringBuilder files = new StringBuilder();
			for (FileSource f : rootA.getChild("tony").listFiles()) {
				files.append(f.getName()).append(' ');
			}
			StringBuilder msgs = new StringBuilder();
			for (var info : mb.getMessages()) {
				msgs.append(info.getUid()).append('=').append(info.getName()).append(' ');
			}
			assertEquals(2, mb.count(), "files: " + files + " index: " + msgs);
		} finally {
			MailboxRegistry.get().release(mb);
		}
	}

	@Test
	public void testRelayNetworks() throws Exception {
		reset(rootB, "team1");
		SmtpServer trusted = server(rootA, "mx.a.test", "a.test");
		trusted.setQueue(a.getQueue());
		trusted.addRelayNetwork("127.0.0.0/8");
		trusted.startAndWait(10000);
		try (Client c = new Client(trusted.getLocalPort())) {
			c.ok("EHLO client.example", "250");
			c.ok("MAIL FROM:<app@a.test>", "250");
			c.ok("RCPT TO:<someone@b.test>", "250 2.1.5");
			c.ok("RSET", "250");
			// a client in relayNetworks may send to other domains: DATA is not refused
			assertTrue(c.sendMail("app@a.test", "team1@b.test", "From: app@a.test\r\nSubject: from the network\r\n\r\nhi\r\n")
					.startsWith("250 2.0.0"));
		} finally {
			trusted.stop();
		}
		waitFor(() -> count(rootB, "team1") == 1, 30000, "relay from a trusted network");
	}

	/** AUTH with SCRAM; returns the final reply. */
	private static String scram(Client c, ScramMechanism m, String user, String password) throws IOException {
		ISaslClient client = m.client(user, password);
		Base64.Encoder enc = Base64.getEncoder();
		String line = c.cmd("AUTH " + m.getName() + " " + enc.encodeToString(client.initialResponse()));
		while (line.startsWith("334 ")) {
			try {
				line = c.cmd(enc.encodeToString(client.evaluateChallenge(Base64.getDecoder().decode(line.substring(4).trim()))));
			} catch (SaslException e) {
				return c.cmd("*");
			}
		}
		return line;
	}

	@Test
	public void testAuthScram() throws Exception {
		try (Client c = new Client(submission.getLocalPort())) {
			// the test users include a hashed password without SCRAM credentials: SCRAM isn't offered
			String ehlo = c.cmd("EHLO client.example");
			assertTrue(ehlo.contains("AUTH PLAIN LOGIN"), ehlo);
			assertFalse(ehlo.contains("SCRAM"), ehlo);
			assertTrue(c.cmd("AUTH SCRAM-SHA-256").startsWith("504"));
		}
		UserRegistry acl = scramAcl();
		UserRegistry old = submission.getUserRegistry();
		submission.setUserRegistry(acl);
		try {
			try (Client c = new Client(submission.getLocalPort())) {
				String ehlo = c.cmd("EHLO client.example");
				assertTrue(ehlo.contains("AUTH SCRAM-SHA-256 SCRAM-SHA-1 PLAIN LOGIN"), ehlo);
				String reply = scram(c, ScramMechanism.SHA_256, "carol", "carolpw");
				assertTrue(reply.startsWith("235 2.7.0"), reply);
				assertTrue(c.cmd("AUTH PLAIN x").startsWith("503"), "already authenticated");
				assertTrue(c.cmd("MAIL FROM:<carol@a.test>").startsWith("250"));
			}
			try (Client c = new Client(submission.getLocalPort())) {
				c.cmd("EHLO client.example");
				assertTrue(scram(c, ScramMechanism.SHA_1, "carol", "carolpw").startsWith("235"));
			}
			try (Client c = new Client(submission.getLocalPort())) {
				c.cmd("EHLO client.example");
				String reply = scram(c, ScramMechanism.SHA_256, "carol", "wrong");
				assertTrue(reply.startsWith("535 5.7.8"), reply);
			}
			try (Client c = new Client(submission.getLocalPort())) {
				c.cmd("EHLO client.example");
				// the password is right, so the login stands; sending is refused, saying why
				String reply = scram(c, ScramMechanism.SHA_256, "reader", "pw");
				assertTrue(reply.startsWith("235 2.7.0 Authentication successful, but reader doesn't have the write permission"), reply);
				reply = c.cmd("MAIL FROM:<reader@a.test>");
				assertTrue(reply.startsWith("550 5.7.1 MAIL refused: reader doesn't have the write permission"), reply);
			}
		} finally {
			submission.setUserRegistry(old);
		}
	}

	/** scramAcl's users, but no permission check can be answered (a database outage, say). */
	private static UserRegistry permissionsDown() {
		return new ForwardingUserRegistry(scramAcl()) {
			@Override
			public AuthorizationResult checkPermission(Requester requester, ParleyPermission needed,
					ProtectedResource resource) {
				return AuthorizationResult.unavailable("the database is down");
			}
		};
	}

	/** The send permission can't be checked: MAIL FROM gets 451 4.7.0 (try again later), never 5xx, and nothing is counted. */
	@Test
	public void testSendPermissionUnavailable() throws Exception {
		UserRegistry old = submission.getUserRegistry();
		submission.setUserRegistry(permissionsDown());
		try (Client c = new Client(submission.getLocalPort())) {
			c.cmd("EHLO client.example");
			// the login doesn't need the permission; MAIL FROM does, and can't check it now
			String reply = c.cmd("AUTH PLAIN " + plain("carol", "carolpw"));
			assertTrue(reply.startsWith("235 2.7.0"), reply);
			for (int i = 0; i < 5; i++) {
				reply = c.cmd("MAIL FROM:<carol@a.test>");
				assertTrue(reply.startsWith("451 4.7.0 The write permission can't be checked now"), reply);
			}
		}
		try (Client c = new Client(submission.getLocalPort())) {
			c.cmd("EHLO client.example");
			String reply = scram(c, ScramMechanism.SHA_256, "carol", "carolpw");
			assertTrue(reply.startsWith("235 2.7.0"), reply);
		}
		try (Client c = new Client(submission.getLocalPort())) {
			c.cmd("EHLO client.example");
			String reply = c.cmd("AUTH PLAIN " + plain("carol", "wrong"));
			assertTrue(reply.startsWith("535 5.7.8"), "a wrong password is still refused: " + reply);
		} finally {
			submission.setUserRegistry(old);
		}
	}

	/**
	 * scramAcl's users, with sendAs answered here: carol holds it on the server as a whole; for
	 * reader (who can't send at all) and everyone else, the registry's own answer. With
	 * {@code down}, every sendAs check is UNAVAILABLE instead.
	 */
	private static UserRegistry sendAsAcl(boolean down) {
		return new ForwardingUserRegistry(scramAcl()) {
			@Override
			public AuthorizationResult checkPermission(Requester requester, ParleyPermission needed,
					ProtectedResource resource) {
				if (needed.getName().equals(SmtpCommand.SEND_AS)) {
					assertNull(resource, "sendAs is asked about the server as a whole, never an address");
					assertNull(needed.getResourceId(), "sendAs is asked about the server as a whole");
					if (down) {
						return AuthorizationResult.unavailable("the database is down");
					}
					if (requester.getPrincipal() != null && requester.getPrincipal().getName().equals("carol")) {
						return AuthorizationResult.allowed("carol holds sendAs");
					}
				}
				return super.checkPermission(requester, needed, resource);
			}
		};
	}

	/** MAIL FROM: a logged-in user's own address and aliases that list them pass; any other needs sendAs (553 5.7.1). */
	@Test
	public void testSenderAddress() throws Exception {
		try (Client c = new Client(submission.getLocalPort())) {
			c.ok("EHLO client.example", "250");
			c.ok("AUTH PLAIN " + plain("tony", "secret"), "235");
			for (String own : new String[] {"tony@a.test", "TONY@A.TEST", "tony+lists@a.test", ""}) {
				c.ok("MAIL FROM:<" + own + ">", "250");
				c.ok("RSET", "250");
			}
			// sales: tony, team1@b.test
			c.ok("MAIL FROM:<sales@a.test>", "250");
			c.ok("RSET", "250");
			for (String other : new String[] {"boss@ext.test", "joe@a.test", "tony@b.test", "team1@b.test"}) {
				String reply = c.cmd("MAIL FROM:<" + other + ">");
				assertTrue(reply.startsWith("553 5.7.1 Sender address <" + other + "> refused: tony doesn't have the sendAs permission"),
						other + " -> " + reply);
			}
			// a refused sender is not a failed login: the session stays logged in
			c.ok("MAIL FROM:<tony@a.test>", "250");
		}
		// team1 is in the alias as team1@b.test, and b.test isn't one of A's domains: not team1@a.test
		try (Client c = new Client(submission.getLocalPort())) {
			c.ok("EHLO client.example", "250");
			c.ok("AUTH PLAIN " + plain("team1", "secret"), "235");
			assertTrue(c.cmd("MAIL FROM:<sales@a.test>").startsWith("553 5.7.1"));
			c.ok("MAIL FROM:<team1@a.test>", "250");
		}
		// nobody logged in (mail from outside) isn't checked
		try (Client c = new Client(a.getLocalPort())) {
			c.ok("EHLO client.example", "250");
			c.ok("MAIL FROM:<tony@a.test>", "250");
		}
	}

	/** The From: header of a logged-in user's message is checked before it is signed and queued (550 5.7.1). */
	@Test
	public void testSenderHeader() throws Exception {
		reset(rootA, "tony");
		try (Client c = new Client(submission.getLocalPort())) {
			c.ok("EHLO client.example", "250");
			c.ok("AUTH PLAIN " + plain("tony", "secret"), "235");
			String reply = c.sendMail("tony@a.test", "tony@a.test", "From: The Boss <boss@ext.test>\r\nSubject: forged\r\n\r\nhi\r\n");
			assertTrue(reply.startsWith("550 5.7.1 From: <boss@ext.test> refused: tony doesn't have the sendAs permission"), reply);
			// every address in every From field
			reply = c.sendMail("tony@a.test", "tony@a.test",
					"From: Tony <tony@a.test>, boss@ext.test\r\nSubject: two\r\n\r\nhi\r\n");
			assertTrue(reply.startsWith("550 5.7.1 From: <boss@ext.test>"), reply);
			reply = c.sendMail("tony@a.test", "tony@a.test",
					"From: tony@a.test\r\nFrom: boss@ext.test\r\nSubject: two fields\r\n\r\nhi\r\n");
			assertTrue(reply.startsWith("550 5.7.1 From: <boss@ext.test>"), reply);
			// own address, an alias, a group, comments and quoted names pass
			reply = c.sendMail("tony@a.test", "tony@a.test",
					"From: \"Tony, at home\" <tony@a.test> (me), Sales: sales@a.test;\r\nSubject: allowed\r\n\r\nhi\r\n");
			assertTrue(reply.startsWith("250 2.0.0"), reply);
		}
		waitFor(() -> count(rootA, "tony") == 1, 30000, "the allowed message only");
		assertNotNull(find(inbox(rootA, "tony"), "Subject: allowed"));
	}

	/** A user holding sendAs may send as any address, in MAIL FROM and the From: header. */
	@Test
	public void testSendAsPermission() throws Exception {
		reset(rootA, "tony");
		UserRegistry old = submission.getUserRegistry();
		submission.setUserRegistry(sendAsAcl(false));
		try (Client c = new Client(submission.getLocalPort())) {
			c.ok("EHLO client.example", "250");
			c.ok("AUTH PLAIN " + plain("carol", "carolpw"), "235");
			String reply = c.sendMail("newsletter@ext.test", "tony@a.test",
					"From: Newsletter <newsletter@ext.test>\r\nSubject: on behalf\r\n\r\nhi\r\n");
			assertTrue(reply.startsWith("250 2.0.0"), reply);
		} finally {
			submission.setUserRegistry(old);
		}
		waitFor(() -> count(rootA, "tony") == 1, 30000, "the message sent as another address");
	}

	/** sendAs can't be checked: 451 4.7.0 (try again later), never a refusal. */
	@Test
	public void testSendAsUnavailable() throws Exception {
		UserRegistry old = submission.getUserRegistry();
		submission.setUserRegistry(sendAsAcl(true));
		try (Client c = new Client(submission.getLocalPort())) {
			c.ok("EHLO client.example", "250");
			c.ok("AUTH PLAIN " + plain("carol", "carolpw"), "235");
			// carol's own address doesn't need the registry
			c.ok("MAIL FROM:<carol@a.test>", "250");
			c.ok("RSET", "250");
			String reply = c.cmd("MAIL FROM:<other@ext.test>");
			assertTrue(reply.startsWith("451 4.7.0 The sendAs permission can't be checked now"), reply);
			reply = c.sendMail("carol@a.test", "tony@a.test", "From: other@ext.test\r\nSubject: x\r\n\r\nhi\r\n");
			assertTrue(reply.startsWith("451 4.7.0 The sendAs permission can't be checked now"), reply);
		} finally {
			submission.setUserRegistry(old);
		}
	}

	@Test
	public void testAccessControlUnavailable() throws Exception {
		UserRegistry old = submission.getUserRegistry();
		submission.setUserRegistry(downAcl());
		try (Client c = new Client(submission.getLocalPort())) {
			c.cmd("EHLO client.example");
			for (int i = 0; i < 6; i++) {
				String reply = c.cmd("AUTH PLAIN " + plain("tony", "secret"));
				assertTrue(reply.startsWith("454 4.7.0"), reply);
			}
			String reply = scram(c, ScramMechanism.SHA_256, "tony", "secret");
			assertTrue(reply.startsWith("454 4.7.0"), reply);
		} finally {
			submission.setUserRegistry(old);
		}
		// a local recipient that can't be looked up is tried again later, not refused as unknown,
		// and the cause is logged, since the reply doesn't give it
		UserRegistry delivery = a.getQueue().getConfig().getUserRegistry();
		a.getQueue().getConfig().setUserRegistry(downAcl());
		IProcessorFactory factory = a.getProcessorFactory();
		RecordingLogger log = new RecordingLogger();
		a.setProcessorFactory(() -> new RecordingProcessor(log));
		try (Client c = new Client(a.getLocalPort())) {
			c.cmd("EHLO client.example");
			c.ok("MAIL FROM:<x@elsewhere.test>", "250");
			String reply = c.cmd("RCPT TO:<tony@a.test>");
			assertTrue(reply.startsWith("451 4.3.0"), reply);
			assertTrue(c.cmd("RCPT TO:<sales@a.test>").startsWith("250"), "an alias needs no lookup");
		} finally {
			a.getQueue().getConfig().setUserRegistry(delivery);
			a.setProcessorFactory(factory);
		}
		assertEquals(1, log.errors.size(), log.errors.toString());
		String logged = log.errors.get(0);
		assertTrue(logged.contains("tony@a.test") && logged.contains("the database is down"), logged);
		assertNotNull(log.causes.get(0), "the exception is logged with its stack trace");
	}

	@Test
	public void testSubmission() throws Exception {
		reset(rootB, "team1");
		submission.setRequireTls(true);
		try (Client c = new Client(submission.getLocalPort())) {
			String ehlo = c.cmd("EHLO client.example");
			assertFalse(ehlo.contains("AUTH"), "no AUTH before TLS: " + ehlo);
			assertTrue(c.cmd("AUTH PLAIN " + plain("tony", "secret")).startsWith("538 5.7.11"));
			assertTrue(c.cmd("MAIL FROM:<tony@a.test>").startsWith("530 5.7.0"));
			c.ok("STARTTLS", "220 2.0.0");
			c.startTls();
			assertTrue(c.cmd("MAIL FROM:<tony@a.test>").startsWith("503"), "EHLO again after STARTTLS");
			ehlo = c.cmd("EHLO client.example");
			assertTrue(ehlo.contains("AUTH PLAIN LOGIN"), ehlo);
			assertFalse(ehlo.contains("STARTTLS"), ehlo);
			// MAIL needs no login: whether the client may send to other domains is decided at DATA
			c.ok("MAIL FROM:<tony@a.test>", "250");
			c.ok("RCPT TO:<team1@b.test>", "250");
			assertTrue(c.cmd("DATA").startsWith("554 5.7.1 Relay access denied"));
			assertTrue(c.cmd("AUTH PLAIN " + plain("tony", "wrong")).startsWith("535 5.7.8"));
			// AUTH LOGIN
			assertEquals("334 VXNlcm5hbWU6", c.cmd("AUTH LOGIN"));
			assertEquals("334 UGFzc3dvcmQ6", c.cmd(Base64.getEncoder().encodeToString("tony".getBytes())));
			assertTrue(c.cmd(Base64.getEncoder().encodeToString("secret".getBytes())).startsWith("235 2.7.0"));
			assertTrue(c.cmd("AUTH PLAIN x").startsWith("503"), "already authenticated");
			String r = c.sendMail("tony@a.test", "team1@b.test", "From: tony@a.test\r\nTo: team1@b.test\r\nSubject: submitted\r\n\r\nbody\r\n");
			assertTrue(r.startsWith("250 2.0.0"), r);
		} finally {
			submission.setRequireTls(false);
		}
		waitFor(() -> count(rootB, "team1") == 1, 30000, "relay to b.test");
		String m = inbox(rootB, "team1").get(0);
		assertTrue(m.contains("by mx.b.test (Parley) with ESMTPS id"), "A used STARTTLS with B: " + m);
		assertTrue(m.contains("by mx.a.test (Parley) with ESMTPSA id"), m);
		assertTrue(m.contains("\r\nDate: "), "submission adds Date: " + m);
		assertTrue(m.contains("\r\nMessage-ID: <"), "submission adds Message-ID: " + m);
		try (Client c = new Client(submission.getLocalPort())) {
			c.ok("EHLO client.example", "250");
			c.send("AUTH PLAIN");
			assertEquals("334 ", c.reply());
			assertTrue(c.cmd("*").startsWith("501"), "cancelled");
			c.send("AUTH PLAIN");
			c.reply();
			assertTrue(c.cmd(plain("tony", "secret")).startsWith("235"));
		}
	}

	@Test
	public void testRelayAndBounces() throws Exception {
		reset(rootA, "tony");
		reset(rootB, "team1");
		try (Client c = new Client(submission.getLocalPort())) {
			c.ok("EHLO client.example", "250");
			c.ok("AUTH PLAIN " + plain("tony", "secret"), "235");
			c.ok("MAIL FROM:<tony@a.test> RET=HDRS ENVID=env+2B1", "250");
			c.ok("RCPT TO:<team1@b.test>", "250");
			c.ok("RCPT TO:<nobody@b.test> ORCPT=rfc822;nobody+40b.test", "250");
			c.ok("RCPT TO:<x@nullmx.test>", "250");
			c.ok("RCPT TO:<x@nosuch.test> NOTIFY=NEVER", "250");
			c.ok("DATA", "354");
			c.send("From: tony@a.test\r\nSubject: mixed\r\n\r\nhi\r\n.");
			assertTrue(c.reply().startsWith("250"));
		}
		try {
			waitFor(() -> count(rootB, "team1") == 1 && count(rootA, "tony") == 1, 30000, "delivery and bounce");
		} catch (AssertionError e) {
			throw new AssertionError(e.getMessage() + ": team=" + inbox(rootB, "team1") + " tony=" + inbox(rootA, "tony")
					+ " queue=" + a.getQueue().getEntries());
		}
		String dsn = inbox(rootA, "tony").get(0);
		assertTrue(dsn.contains("Return-Path: <>"), dsn);
		assertTrue(dsn.contains("Subject: Undelivered Mail Returned to Sender"), dsn);
		assertTrue(dsn.contains("Content-Type: multipart/report; report-type=delivery-status;"), dsn);
		assertTrue(dsn.contains("Original-Envelope-Id: env+1"), dsn);
		assertTrue(dsn.contains("Final-Recipient: rfc822; nobody@b.test\r\nOriginal-Recipient: rfc822;nobody@b.test\r\n"
				+ "Action: failed\r\nStatus: 5.1.1\r\nRemote-MTA: dns; 127.0.0.1\r\nDiagnostic-Code: smtp; 550 5.1.1"), dsn);
		assertTrue(dsn.contains("Final-Recipient: rfc822; x@nullmx.test\r\nAction: failed\r\nStatus: 5.1.10"), dsn);
		assertFalse(dsn.contains("x@nosuch.test"), "NOTIFY=NEVER");
		assertTrue(dsn.contains("Content-Type: text/rfc822-headers"), "RET=HDRS: " + dsn);
		assertFalse(dsn.contains("\r\n\r\nhi\r\n"), "no body with RET=HDRS");

		// a bounce is never bounced: <> to an unknown domain is dropped
		try (Client c = new Client(a.getLocalPort())) {
			c.ok("EHLO client.example", "250");
			c.ok("MAIL FROM:<>", "250");
			c.ok("RCPT TO:<x@nosuch.test>", "250");
			assertTrue(c.cmd("DATA").startsWith("554 5.7.1 Relay access denied"), "no relay for strangers");
		}
	}

	@Test
	public void testDelayAndExpiry() throws Exception {
		reset(rootA, "jösé");
		try (Client c = new Client(submission.getLocalPort())) {
			c.ok("EHLO client.example", "250");
			c.ok("AUTH PLAIN " + plain("jösé", "pässwörd"), "235");
			c.ok("MAIL FROM:<jösé@a.test> SMTPUTF8", "250");
			c.ok("RCPT TO:<someone@down.test>", "250");
			c.ok("DATA", "354");
			c.send("Subject: later\r\n\r\nlater\r\n.");
			assertTrue(c.reply().startsWith("250"));
		}
		waitFor(() -> count(rootA, "jösé") == 2, 30000, "delay and failure notices");
		List<String> box = inbox(rootA, "jösé");
		String delay = find(box, "Delayed Mail");
		assertNotNull(delay, box.toString());
		assertTrue(delay.contains("Action: delayed\r\nStatus: 4.4.1"), delay);
		assertTrue(delay.contains("Will-Retry-Until: "), delay);
		assertTrue(delay.contains("message/global-delivery-status") || delay.contains("message/delivery-status"), delay);
		String fail = find(box, "Undelivered Mail");
		assertNotNull(fail);
		assertTrue(fail.contains("Action: failed"), fail);
		assertTrue(fail.contains("Gave up after"), fail);
		assertTrue(fail.contains("Content-Type: message/global"), "the returned UTF-8 message: " + fail);
	}

	@Test
	public void testAliases() throws Exception {
		reset(rootA, "tony");
		reset(rootB, "team1");
		reset(rootA, "postmaster");
		try (Client c = new Client(a.getLocalPort())) {
			c.ok("EHLO client.example", "250");
			assertTrue(c.sendMail("x@ext.test", "sales@a.test", "Subject: to sales\r\n\r\nhi\r\n").startsWith("250"),
					"aliases may expand to remote addresses");
			assertTrue(c.sendMail("x@ext.test", "loop1@a.test", "Subject: loop\r\n\r\nhi\r\n").startsWith("250"));
		}
		waitFor(() -> count(rootA, "tony") == 1 && count(rootB, "team1") == 1, 30000, "alias delivery");
		assertTrue(inbox(rootA, "tony").get(0).contains("Delivered-To: tony@a.test"));
	}

	@Test
	public void testPipeliningAndChunking() throws Exception {
		reset(rootA, "tony");
		try (Client c = new Client(a.getLocalPort())) {
			c.ok("EHLO client.example", "250");
			// one write, then the replies in order
			c.sendRaw(("MAIL FROM:<x@ext.test>\r\nRCPT TO:<nobody@a.test>\r\nRCPT TO:<tony@a.test>\r\nDATA\r\n")
					.getBytes(StandardCharsets.US_ASCII));
			assertTrue(c.reply().startsWith("250"));
			assertTrue(c.reply().startsWith("550"));
			assertTrue(c.reply().startsWith("250"));
			assertTrue(c.reply().startsWith("354"));
			c.send("Subject: pipelined\r\n\r\nx\r\n.");
			assertTrue(c.reply().startsWith("250"));

			// BDAT in two chunks; no dot-stuffing
			c.ok("MAIL FROM:<x@ext.test> BODY=BINARYMIME", "250");
			c.ok("RCPT TO:<tony@a.test>", "250");
			assertTrue(c.cmd("DATA").startsWith("503"), "BINARYMIME needs BDAT");
			byte[] part1 = "Subject: chunked\r\n\r\n.not stuffed\n".getBytes(StandardCharsets.US_ASCII);
			byte[] part2 = new byte[] {0, 1, 2, '\r', '\n'};
			c.sendRaw(("BDAT " + part1.length + "\r\n").getBytes(StandardCharsets.US_ASCII));
			c.sendRaw(part1);
			assertTrue(c.reply().startsWith("250 2.0.0 " + part1.length + " octets"));
			c.sendRaw(("BDAT " + part2.length + " LAST\r\n").getBytes(StandardCharsets.US_ASCII));
			c.sendRaw(part2);
			assertTrue(c.reply().startsWith("250 2.0.0 Ok: queued"));

			// BDAT without a transaction: the chunk is skipped
			c.sendRaw("BDAT 5 LAST\r\nhello".getBytes(StandardCharsets.US_ASCII));
			assertTrue(c.reply().startsWith("503"));
			c.ok("NOOP", "250");
		}
		waitFor(() -> count(rootA, "tony") == 2, 30000, "pipelined and chunked delivery");
		String chunked = find(inbox(rootA, "tony"), "chunked");
		assertTrue(chunked.contains("\r\n.not stuffed\r\n"), chunked);
	}

	@Test
	public void testSmugglingAndLimits() throws Exception {
		reset(rootA, "tony");
		try (Client c = new Client(a.getLocalPort())) {
			c.ok("EHLO client.example", "250");
			c.ok("MAIL FROM:<x@ext.test>", "250");
			c.ok("RCPT TO:<tony@a.test>", "250");
			c.ok("DATA", "354");
			// "\n.\n" is not the end of the data, so the "MAIL FROM" after it is content
			c.sendRaw("Subject: smuggle\r\n\r\nfirst\n.\nMAIL FROM:<evil@ext.test>\r\n.\r\n".getBytes(StandardCharsets.US_ASCII));
			String r = c.reply();
			assertTrue(r.startsWith("250"), r);
			c.ok("NOOP", "250");

			// too many hops
			StringBuilder hops = new StringBuilder();
			for (int i = 0; i < 101; i++) {
				hops.append("Received: from x by y; Fri, 02 Oct 2026 12:00:00 -0400\r\n");
			}
			assertTrue(c.sendMail("x@ext.test", "tony@a.test", hops + "Subject: loop\r\n\r\nx\r\n").startsWith("554 5.4.6"));

			// non-ASCII needs SMTPUTF8
			assertTrue(c.cmd("MAIL FROM:<jösé@a.test>").startsWith("553 5.6.7"));
			c.ok("MAIL FROM:<jösé@a.test> SMTPUTF8", "250");
			c.ok("RCPT TO:<tony@a.test>", "250");
			c.ok("RSET", "250");

			long old = a.getMaxMessageSize();
			a.setMaxMessageSize(100);
			try {
				r = c.sendMail("x@ext.test", "tony@a.test", "Subject: big\r\n\r\n" + "x".repeat(200) + "\r\n");
				assertTrue(r.startsWith("552 5.3.4"), r);
			} finally {
				a.setMaxMessageSize(old);
			}
			c.ok("NOOP", "250");
		}
		waitFor(() -> count(rootA, "tony") == 1, 30000, "delivery");
		String m = inbox(rootA, "tony").get(0);
		assertTrue(m.contains("first\r\n.\r\nMAIL FROM:<evil@ext.test>\r\n"), "kept as content: " + m);
	}

	@Test
	public void testQueueSurvivesRestart() throws Exception {
		FileSource root = FileSourceFactory.getDefaultFactory().createTempDirectory("smtpC");
		try {
			SmtpServer c1 = server(root, "mx.c.test", "c.test");
			c1.getDeliveryConfig().setResolver((d, p) -> List.of(new MxResolver.Route("127.0.0.1", closedPort)));
			c1.getDeliveryConfig().setRetrySchedule(60_000);
			c1.getDeliveryConfig().setConnectTimeout(1000);
			c1.addRelayNetwork("127.0.0.1/32");
			c1.startAndWait(10000);
			String id;
			try (Client c = new Client(c1.getLocalPort())) {
				c.ok("EHLO client.example", "250");
				String r = c.sendMail("x@c.test", "someone@far.test", "Subject: wait\r\n\r\nx\r\n");
				id = r.substring(r.lastIndexOf(' ') + 1);
			}
			waitFor(() -> c1.getQueue().getEntries().stream().anyMatch(e -> e.getRecipients().get(0).getAttempts() > 0), 10000,
					"a failed attempt");
			c1.stop();

			SmtpServer c2 = server(root, "mx.c.test", "c.test");
			c2.getDeliveryConfig().setResolver((d, p) -> List.of(new MxResolver.Route("127.0.0.1", closedPort)));
			c2.getDeliveryConfig().setRetrySchedule(60_000);
			c2.startAndWait(10000);
			try {
				assertEquals(1, c2.getQueue().getEntries().size());
				var e = c2.getQueue().getEntries().iterator().next();
				assertEquals(id, e.getId());
				assertEquals("someone@far.test", e.getRecipients().get(0).getAddress().toString());
				assertTrue(e.getRecipients().get(0).getLastResult().contains("Can't connect"), e.getRecipients().get(0).getLastResult());
			} finally {
				c2.stop();
			}
		} finally {
			deleteAll(root);
		}
	}

	@Test
	public void testUtf8Delivery() throws Exception {
		reset(rootB, "jösé");
		try (Client c = new Client(submission.getLocalPort())) {
			c.ok("EHLO client.example", "250");
			c.ok("AUTH PLAIN " + plain("tony", "secret"), "235");
			c.ok("MAIL FROM:<tony@a.test> SMTPUTF8 BODY=8BITMIME", "250");
			c.ok("RCPT TO:<jösé@b.test>", "250");
			c.ok("DATA", "354");
			c.send("From: tony@a.test\r\nTo: José <jösé@b.test>\r\nSubject: Grüße\r\n\r\nünïcödé\r\n.");
			assertTrue(c.reply().startsWith("250"));
		}
		waitFor(() -> count(rootB, "jösé") == 1, 30000, "UTF-8 relay");
		String m = inbox(rootB, "jösé").get(0);
		assertTrue(m.contains("with UTF8SMTPS id"), m);
		assertTrue(m.contains("Subject: Grüße\r\n\r\nünïcödé\r\n"), m);
	}

	/** A message larger than the test heap (64 MB) is received and delivered by streaming. */
	@Test
	public void testLargeMessage() throws Exception {
		reset(rootA, "tony");
		byte[] line = ("x".repeat(998) + "\r\n").getBytes(StandardCharsets.US_ASCII);
		int lines = 70_000; // about 70 MB
		long old = a.getMaxMessageSize();
		a.setMaxMessageSize(100L * 1024 * 1024);
		try (Client c = new Client(a.getLocalPort())) {
			c.ok("EHLO client.example", "250");
			c.ok("MAIL FROM:<x@ext.test> SIZE=" + (long) line.length * lines, "250");
			c.ok("RCPT TO:<tony@a.test>", "250");
			c.ok("DATA", "354");
			c.sendRaw("Subject: big\r\n\r\n".getBytes(StandardCharsets.US_ASCII));
			for (int i = 0; i < lines; i++) {
				c.out.write(line);
			}
			c.send(".");
			String r = c.reply();
			assertTrue(r.startsWith("250"), r);
		} finally {
			a.setMaxMessageSize(old);
		}
		waitFor(() -> {
			try {
				FileSource dir = rootA.getChild("tony");
				if (!dir.exists()) {
					return false;
				}
				for (FileSource f : dir.listFiles()) {
					if (!f.getName().startsWith(".") && f.isFile() && f.length() > (long) line.length * lines) {
						return true;
					}
				}
				return false;
			} catch (IOException e) {
				return false;
			}
		}, 60000, "large delivery");
	}

	/** The shared maxLoginAttempts setting: 3 by default */
	@Test
	public void testMaxLoginAttempts() throws Exception {
		for (int max : new int[] {3, 2}) {
			if( max != 3 ) {
				submission.setMaxLoginAttempts(max);
			}
			try (Client c = new Client(submission.getLocalPort())) {
				String ehlo = c.cmd("EHLO client.example");
				assertTrue(ehlo.contains("AUTH"), ehlo);
				for (int i = 1; i < max; i++) {
					assertTrue(c.cmd("AUTH PLAIN " + plain("tony", "wrong")).startsWith("535 5.7.8"), "failure "+i);
				}
				assertTrue(c.cmd("AUTH PLAIN " + plain("tony", "wrong")).startsWith("421 4.7.0"), "too many after "+max);
				assertNull(c.line(), "closed");
			} finally {
				submission.setMaxLoginAttempts(3);
			}
		}
	}

	/** loginTimeLimit applies to every server: it ends when MAIL starts or a login succeeds, and a client that does neither is closed. */
	@Test
	public void testLoginTimeLimit() throws Exception {
		submission.setLoginTimeLimit(300);
		a.setLoginTimeLimit(300);
		try (Client sub = new Client(submission.getLocalPort()); Client mx = new Client(a.getLocalPort());
				Client idle = new Client(a.getLocalPort())) {
			assertTrue(sub.cmd("EHLO client.example").startsWith("250"));
			assertTrue(mx.cmd("EHLO client.example").startsWith("250"));
			assertTrue(idle.cmd("EHLO client.example").startsWith("250"));
			// MAIL ends the limit for that connection only
			assertTrue(mx.cmd("MAIL FROM:<x@ext.test>").startsWith("250"));
			Thread.sleep(1000);
			// told why (421 4.4.2), then closed
			assertEquals("421 4.4.2 mx.a.test Error: no login in time", sub.line());
			assertNull(sub.line(), "a connection that neither logs in nor starts mail is closed after the limit");
			assertEquals("421 4.4.2 mx.a.test Error: no login in time", idle.line());
			assertNull(idle.line());
			String tmp = mx.cmd("NOOP");
			assertTrue(mx.cmd("NOOP").startsWith("250"), "starting mail ended the limit");
		} finally {
			submission.setLoginTimeLimit(0);
			a.setLoginTimeLimit(0);
		}
	}

	/** No server has a role: a client that may not relay is refused at DATA for an outside recipient, whatever the port. */
	@Test
	public void testOutsideRecipientIsRefusedAtDataOnEveryServer() throws Exception {
		for (SmtpServer s : new SmtpServer[] {a, submission}) {
			try (Client c = new Client(s.getLocalPort())) {
				c.ok("EHLO client.example", "250");
				c.ok("MAIL FROM:<x@ext.test>", "250");
				c.ok("RCPT TO:<tony@a.test>", "250");
				c.ok("RCPT TO:<someone@ext.test>", "250"); // RCPT refuses nothing for being outside the local domains
				String reply = c.cmd("DATA");
				assertTrue(reply.startsWith("554 5.7.1 Relay access denied: log in to send to other domains"), reply);
				// the whole message is refused, the session goes on and a message for local users only is taken
				assertTrue(c.cmd("NOOP").startsWith("250"));
				c.ok("MAIL FROM:<x@ext.test>", "250");
				c.ok("RCPT TO:<someone@ext.test>", "250");
				assertTrue(c.cmd("RSET").startsWith("250"));
			}
		}
	}

	private static int strictPort(SmtpServer s) {
		for (us.bringardner.parley.net.server.ParleyListener l : s.getListeners()) {
			if (l.getName().equals("strict")) {
				return l.getLocalPort();
			}
		}
		throw new AssertionError("no port named strict");
	}

	/** A port that requires TLS does, though the server and its own port don't. */
	@Test
	public void testRequireTlsOnOnePort() throws Exception {
		try (Client c = new Client(strictPort(submission))) {
			String ehlo = c.cmd("EHLO client.example");
			assertFalse(ehlo.contains("AUTH"), "no AUTH before TLS: " + ehlo);
			assertTrue(c.cmd("AUTH PLAIN " + plain("tony", "secret")).startsWith("538 5.7.11"));
			assertTrue(c.cmd("MAIL FROM:<tony@a.test>").startsWith("530 5.7.0"));
			c.ok("STARTTLS", "220 2.0.0");
			c.startTls();
			assertTrue(c.cmd("EHLO client.example").contains("AUTH"), "AUTH after TLS");
			assertTrue(c.cmd("AUTH PLAIN " + plain("tony", "secret")).startsWith("235"));
			c.ok("QUIT", "221");
		}
		try (Client c = new Client(submission.getLocalPort())) {
			assertTrue(c.cmd("EHLO client.example").contains("AUTH"), "the server's own port doesn't require TLS");
			c.ok("MAIL FROM:<tony@a.test>", "250");
			c.ok("QUIT", "221");
		}
	}

	/** By default a login needs TLS, while mail is still taken without it. */
	@Test
	public void testRequireTlsForLogin() throws Exception {
		assertTrue(new SmtpServer(0, SmtpServer.SMTP_NAME, false).isRequireTlsForLogin(), "the default");
		submission.setRequireTlsForLogin(true);
		try (Client c = new Client(submission.getLocalPort())) {
			String ehlo = c.cmd("EHLO client.example");
			assertFalse(ehlo.contains("AUTH"), "no AUTH before TLS: " + ehlo);
			assertTrue(c.cmd("AUTH PLAIN " + plain("tony", "secret")).startsWith("538 5.7.11"));
			c.ok("MAIL FROM:<x@ext.test>", "250");
			c.ok("RSET", "250");
			c.ok("STARTTLS", "220 2.0.0");
			c.startTls();
			assertTrue(c.cmd("EHLO client.example").contains("AUTH"), "AUTH after TLS");
			assertTrue(c.cmd("AUTH PLAIN " + plain("tony", "secret")).startsWith("235"));
			c.ok("QUIT", "221");
		} finally {
			submission.setRequireTlsForLogin(false);
		}
	}

	/** requireTls refuses MAIL before STARTTLS on every server, not only on submission. */
	@Test
	public void testRequireTlsAtMailOnEveryServer() throws Exception {
		for (SmtpServer s : new SmtpServer[] {a, submission}) {
			s.setRequireTls(true);
			try (Client c = new Client(s.getLocalPort())) {
				c.ok("EHLO client.example", "250");
				assertTrue(c.cmd("MAIL FROM:<x@ext.test>").startsWith("530 5.7.0"));
				c.ok("STARTTLS", "220 2.0.0");
				c.startTls();
				c.ok("EHLO client.example", "250");
				c.ok("MAIL FROM:<x@ext.test>", "250");
			} finally {
				s.setRequireTls(false);
			}
		}
	}

	/** A connection that sends too many commands that start no mail is closed; MAIL starts the count again. */
	@Test
	public void testMaxNonMailCommands() throws Exception {
		assertEquals(20, new SmtpServer(0, SmtpServer.SMTP_NAME, false).getMaxNonMailCommands(), "the default");
		a.setMaxNonMailCommands(3);
		try (Client c = new Client(a.getLocalPort())) {
			c.ok("EHLO client.example", "250");
			for (int i = 0; i < 3; i++) {
				c.ok("NOOP", "250");
			}
			c.ok("MAIL FROM:<x@ext.test>", "250");
			for (int i = 0; i < 3; i++) {
				c.ok("NOOP", "250");
			}
			assertTrue(c.cmd("NOOP").startsWith("421 4.7.0"));
			assertNull(c.reply(), "closed");
		} finally {
			a.setMaxNonMailCommands(20);
		}
	}

	/** A server's own default login limit is 5 minutes. */
	@Test
	public void testLoginTimeLimitDefaultsToFiveMinutes() throws Exception {
		assertEquals(5 * 60 * 1000, new SmtpServer(0, SmtpServer.SMTP_NAME, false).getLoginTimeLimit());
		assertEquals(5 * 60 * 1000, new SmtpServer(0, SmtpServer.SMTP_NAME, false, SmtpServer.SUBMISSION_PREFIX).getLoginTimeLimit());
	}

	/** Date and Message-ID are added for a client that may relay, and not for one that may not. */
	@Test
	public void testDateAndMessageIdOnlyForAClientThatMayRelay() throws Exception {
		reset(rootA, "tony");
		try (Client c = new Client(a.getLocalPort())) {
			c.ok("EHLO client.example", "250");
			assertTrue(c.sendMail("x@ext.test", "tony@a.test", "From: x@ext.test\r\nSubject: nodate\r\n\r\nhi\r\n").startsWith("250"));
		}
		try (Client c = new Client(submission.getLocalPort())) {
			c.ok("EHLO client.example", "250");
			c.ok("AUTH PLAIN " + plain("tony", "secret"), "235");
			assertTrue(c.sendMail("tony@a.test", "tony@a.test", "From: tony@a.test\r\nSubject: nodate2\r\n\r\nhi\r\n").startsWith("250"));
		}
		waitFor(() -> count(rootA, "tony") == 2, 30000, "both messages");
		String outside = find(inbox(rootA, "tony"), "Subject: nodate\r\n");
		assertNotNull(outside);
		assertFalse(outside.contains("\r\nDate: "), outside);
		assertFalse(outside.contains("\r\nMessage-ID: "), outside);
		String relayed = find(inbox(rootA, "tony"), "Subject: nodate2");
		assertNotNull(relayed);
		assertTrue(relayed.contains("\r\nDate: "), relayed);
		assertTrue(relayed.contains("\r\nMessage-ID: <"), relayed);
	}

	/** Keeps the errors a session logs, so a test can check them. */
	private static class RecordingLogger {
		final List<String> errors = java.util.Collections.synchronizedList(new ArrayList<>());
		final List<Throwable> causes = java.util.Collections.synchronizedList(new ArrayList<>());
	}

	/** A session that gives the errors it logs to a RecordingLogger (and logs nothing else). */
	private static class RecordingProcessor extends SmtpRequestProcessor {
		private static final long serialVersionUID = 1L;
		private final RecordingLogger log;

		RecordingProcessor(RecordingLogger log) {
			this.log = log;
		}

		@Override
		public void logError(String msg) {
			logError(msg, (Throwable) null);
		}

		@Override
		public void logError(java.util.function.Supplier<String> msg) {
			logError(msg.get(), (Throwable) null);
		}

		@Override
		public void logError(String msg, Throwable error) {
			log.errors.add(msg);
			log.causes.add(error);
		}
	}

	/** To-Do 19.7: SMTP QUIT is the reason in the server's disconnect line. */
	@Test
	public void testQuitIsTheReasonInTheDisconnectLine() throws Exception {
		try (us.bringardner.parley.logging.testing.LogCapture capture = new us.bringardner.parley.logging.testing.LogCapture();
				java.net.Socket socket = new java.net.Socket("localhost", a.getLocalPort())) {
			socket.setSoTimeout(10000);
			java.io.BufferedReader in = new java.io.BufferedReader(
					new java.io.InputStreamReader(socket.getInputStream(), java.nio.charset.StandardCharsets.UTF_8));
			assertNotNull(in.readLine(), "the greeting");
			socket.getOutputStream().write("QUIT\r\n".getBytes(java.nio.charset.StandardCharsets.UTF_8));
			socket.getOutputStream().flush();
			while (in.readLine() != null) {
				// the goodbye, then the server closes the connection
			}
			String line = null;
			long end = System.currentTimeMillis() + 10000;
			while (line == null && System.currentTimeMillis() < end) {
				line = capture.first("Disconnected (");
				if (line == null) {
					Thread.sleep(20);
				}
			}
			assertNotNull(line, "no disconnect line");
			assertTrue(line.startsWith("INFO [" + a.getName() + "-") && line.contains("] Disconnected (client quit) after "), line);
		}
	}

	/**
	 * To-Do 19.7: the session logs the queue ID of a message it takes in, and the queue delivers the
	 * message with that ID as its log ID, so a message can be followed from its session to its delivery.
	 */
	@Test
	public void testAMessageCanBeFollowedFromItsSessionToItsDelivery() throws Exception {
		reset(rootA, "tony");
		try (us.bringardner.parley.logging.testing.LogCapture capture = new us.bringardner.parley.logging.testing.LogCapture()) {
		// what the delivering thread's log ID is when the queue reports the delivery
		java.util.Map<String, String> deliveredWith = new java.util.concurrent.ConcurrentHashMap<>();
		us.bringardner.parley.smtp.queue.QueueListener listener = event -> {
			if (event.getType() == us.bringardner.parley.smtp.queue.QueueEvent.Type.DELIVERED) {
				deliveredWith.put(event.getId(), String.valueOf(us.bringardner.parley.core.LogContext.get()));
			}
		};
		a.getQueue().addQueueListener(listener);
		try {
			String id;
			try (Client c = new Client(a.getLocalPort())) {
				c.ok("EHLO client.example", "250");
				String reply = c.sendMail("x@ext.test", "tony@a.test", MESSAGE);
				assertTrue(reply.startsWith("250 2.0.0 Ok: queued as "), reply);
				id = reply.substring("250 2.0.0 Ok: queued as ".length()).trim();
			}
			waitFor(() -> deliveredWith.containsKey(id), 30000, "delivery of " + id);
			assertEquals(id, deliveredWith.get(id), "the queue delivers with the queue ID as its log ID");
			String queued = capture.first("] Queued " + id + " ");
			assertNotNull(queued, "no Queued line");
			assertTrue(queued.startsWith("INFO [" + a.getName() + "-"), queued);
			assertTrue(queued.contains("] Queued " + id + " from <x@ext.test> to <tony@a.test> ("), queued);
			assertTrue(queued.endsWith(" bytes)"), queued);
		} finally {
			a.getQueue().removeQueueListener(listener);
		}
		}
	}
}
