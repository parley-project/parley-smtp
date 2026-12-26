package us.bringardner.parley.smtp.test;

import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static us.bringardner.parley.mail.test.MailTestSupport.ACL_FILE;
import static us.bringardner.parley.mail.test.MailTestSupport.deleteAll;

import java.io.IOException;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.util.HashMap;
import java.util.concurrent.atomic.AtomicInteger;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import us.bringardner.parley.files.FileSource;
import us.bringardner.parley.files.FileSourceFactory;
import us.bringardner.parley.net.server.FileUserRegistry;
import us.bringardner.parley.net.server.Server;
import us.bringardner.parley.smtp.server.SmtpServer;

/**
 * Failures inside the server: a class that can't be loaded (a jar left off the class path, a LinkageError),
 * a disk that can't be written. The client is answered, a message that was saved is not refused (it would be
 * sent again), and message content still on the way is never read as commands.
 * The server is stopped and its store deleted after each test.
 */
public class TestInternalErrors {

	private static final String PREFIX = "parley.mail.smtp.";

	private static final String MESSAGE = "From: a@x.test\r\nSubject: missing class\r\n\r\nhi\r\n";

	private SmtpServer server;
	private FileSource root;

	@BeforeEach
	public void setUp() throws Exception {
		System.setProperty(PREFIX + FileUserRegistry.PROPERTY_FILE, ACL_FILE);
		System.setProperty(PREFIX + Server.AUTHENTICATION_PROVIDER_PROPERTY, FileUserRegistry.class.getName());
		root = FileSourceFactory.getDefaultFactory().createTempDirectory("internalErrors");
		server = new SmtpServer(0, SmtpServer.SMTP_NAME, false);
		server.setMaildropRoot(root);
		MailStoreSetup.setUp(root);
		server.setHostname("mx.b.test");
		server.getDeliveryConfig().getLocalDomains().clear();
		server.addLocalDomain("b.test");
		server.getSpf().setDns(new TestSpfSuite.Zone(new HashMap<>()));
		server.getDmarc().setDns(TestDkim.keys(new HashMap<>())::txt);
		server.startAndWait(10000);
	}

	@AfterEach
	public void tearDown() throws IOException {
		if (server != null) {
			server.stop();
		}
		System.clearProperty(PREFIX + FileUserRegistry.PROPERTY_FILE);
		System.clearProperty(PREFIX + Server.AUTHENTICATION_PROVIDER_PROPERTY);
		deleteAll(root);
	}

	@Test
	public void aSavedMessageIsAcceptedWhenAQueueListenerCannotLoadAClass() throws Exception {
		AtomicInteger events = new AtomicInteger();
		server.getQueue().addQueueListener(event -> {
			events.incrementAndGet();
			throw new NoClassDefFoundError("a/missing/Class");
		});
		try (TestSmtpServer.Client c = new TestSmtpServer.Client(server.getLocalPort())) {
			c.ok("EHLO client.example", "250");
			String r = c.sendMail("a@x.test", "team1@b.test", MESSAGE);
			assertTrue(r.startsWith("250"), r);
		}
		// accepted, and delivered: the later events fail too, and the delivery goes on
		TestSmtpServer.waitFor(() -> delivered(), 30000, "delivery");
		assertTrue(events.get() > 0);
	}

	@Test
	public void aCommandIsAnswered451AndTheSessionGoesOn() throws Exception {
		server.getSpf().setRejectFail(true);
		server.getSpf().setDns((name, type) -> {
			throw new NoClassDefFoundError("a/missing/Class");
		});
		try (TestSmtpServer.Client c = new TestSmtpServer.Client(server.getLocalPort())) {
			c.ok("EHLO client.example", "250");
			String r = c.cmd("MAIL FROM:<a@x.test>");
			assertTrue(r.startsWith("451 4.3.0"), r);
			c.ok("NOOP", "250");
		}
	}

	@Test
	public void afterDataTheClientIsAnswered451AndTheConnectionClosed() throws Exception {
		// looked up once the content has been received
		server.getDmarc().setDns(name -> {
			throw new NoClassDefFoundError("a/missing/Class");
		});
		try (TestSmtpServer.Client c = new TestSmtpServer.Client(server.getLocalPort())) {
			c.ok("EHLO client.example", "250");
			String r = c.sendMail("a@x.test", "team1@b.test", MESSAGE);
			assertTrue(r.startsWith("451 4.3.0"), r);
			// what was still on the way was message content, so nothing more is read as a command
			assertNothingMore(c);
		}
	}

	@Test
	public void afterDataAMessageThatCannotBeSavedClosesTheConnection() throws Exception {
		breakTheQueueDirectory();
		try (TestSmtpServer.Client c = new TestSmtpServer.Client(server.getLocalPort())) {
			c.ok("EHLO client.example", "250");
			c.ok("MAIL FROM:<a@x.test>", "250");
			c.ok("RCPT TO:<team1@b.test>", "250");
			c.ok("DATA", "354");
			String r = c.reply();
			assertTrue(r.startsWith("451 4.3.0"), r);
			// a line of the message that looks like a command
			assertNothingMore(c);
		}
	}

	@Test
	public void aChunkThatCannotBeSavedClosesTheConnection() throws Exception {
		breakTheQueueDirectory();
		try (TestSmtpServer.Client c = new TestSmtpServer.Client(server.getLocalPort())) {
			c.ok("EHLO client.example", "250");
			c.ok("MAIL FROM:<a@x.test>", "250");
			c.ok("RCPT TO:<team1@b.test>", "250");
			// the chunk is a line that looks like a command
			c.sendRaw("BDAT 6\r\nNOOP\r\n".getBytes(StandardCharsets.US_ASCII));
			String r = c.reply();
			assertTrue(r.startsWith("451 4.3.0"), r);
			assertNothingMore(c);
		}
	}

	/** A file where the queue's directory belongs: no message can be written */
	private void breakTheQueueDirectory() throws IOException {
		FileSource dir = server.getQueue().incoming("x").getParentFile();
		deleteAll(dir);
		try (OutputStream out = dir.getOutputStream()) {
			out.write(1);
		}
	}

	/** Sending NOOP gets no reply: the server closed the connection */
	private static void assertNothingMore(TestSmtpServer.Client c) {
		String next;
		try {
			next = c.cmd("NOOP");
		} catch (IOException closed) {
			next = null;
		}
		assertNull(next);
	}

	private boolean delivered() {
		try {
			return TestSmtpServer.inbox(root, "team1").stream().anyMatch(m -> m.contains("Subject: missing class\r\n"));
		} catch (IOException e) {
			return false; // not yet
		}
	}
}
