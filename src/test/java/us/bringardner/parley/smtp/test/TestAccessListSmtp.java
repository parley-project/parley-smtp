package us.bringardner.parley.smtp.test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static us.bringardner.parley.mail.test.MailTestSupport.deleteAll;

import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;

import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import us.bringardner.parley.files.FileSource;
import us.bringardner.parley.files.FileSourceFactory;
import us.bringardner.parley.mail.store.MailStore;
import us.bringardner.parley.mail.store.Mailbox;
import us.bringardner.parley.mail.store.MessageInfo;
import us.bringardner.parley.mail.store.MailboxRegistry;
import us.bringardner.parley.net.server.BlockingServer;
import us.bringardner.parley.net.server.FileUserRegistry;
import us.bringardner.parley.smtp.server.SmtpServer;

/** The allow and deny lists of users and domains, kept in the user registry, at RCPT and in delivery. */
public class TestAccessListSmtp {

	private static SmtpServer b;
	private static FileSource root;
	private static File users;
	private static String savedFile;
	private static String savedProvider;

	@BeforeAll
	public static void start() throws Exception {
		users = File.createTempFile("accessUsers", ".txt");
		String text = "plain , pw , , maildrop=plain\n"
				// the user's list: allow beats the domain's deny of d.test; junk for j.test; deny for blocked.test
				+ "mine , pw , , maildrop=mine|accessList=allow d.test;junk j.test;deny blocked.test\n"
				// the client is 127.0.0.1
				+ "ipdeny , pw , , maildrop=ipdeny|accessList=deny 127.0.0.0/8\n"
				+ "domain: b.test , accessList=deny d.test;deny e.test;junk a@f.test\n";
		Files.write(users.toPath(), text.getBytes(StandardCharsets.UTF_8));
		savedFile = System.getProperty("parley.mail.smtp." + FileUserRegistry.PROPERTY_FILE);
		savedProvider = System.getProperty("parley.mail.smtp." + BlockingServer.AUTHENTICATION_PROVIDER_PROPERTY);
		System.setProperty("parley.mail.smtp." + FileUserRegistry.PROPERTY_FILE, users.getPath());
		System.setProperty("parley.mail.smtp." + BlockingServer.AUTHENTICATION_PROVIDER_PROPERTY, FileUserRegistry.class.getName());
		root = FileSourceFactory.getDefaultFactory().createTempDirectory("alB");
		b = new SmtpServer(0, SmtpServer.SMTP_NAME, false);
		b.setMaildropRoot(root);
		MailStoreSetup.setUp(root, "mx.b.test");
		b.setHostname("mx.b.test");
		b.startAndWait(10000);
	}

	@AfterAll
	public static void stop() throws Exception {
		if (b != null) {
			b.stop();
		}
		deleteAll(root);
		users.delete();
		restore(FileUserRegistry.PROPERTY_FILE, savedFile);
		restore(BlockingServer.AUTHENTICATION_PROVIDER_PROPERTY, savedProvider);
	}

	private static void restore(String name, String value) {
		if (value == null) {
			System.clearProperty("parley.mail.smtp." + name);
		} else {
			System.setProperty("parley.mail.smtp." + name, value);
		}
	}

	private static String rcpt(String from, String to) throws IOException {
		try (TestSmtpServer.Client c = new TestSmtpServer.Client(b.getLocalPort())) {
			c.ok("EHLO client.example", "250");
			c.ok("MAIL FROM:<" + from + ">", "250");
			return c.cmd("RCPT TO:<" + to + ">");
		}
	}

	@Test
	public void domainsDenyAppliesToItsUsers() throws Exception {
		assertTrue(rcpt("x@d.test", "plain@b.test").startsWith("550 5.7.1 "));
		assertTrue(rcpt("x@mail.e.test", "plain@b.test").startsWith("550 5.7.1 "), "subdomain");
		assertTrue(rcpt("x@other.test", "plain@b.test").startsWith("250"));
	}

	@Test
	public void usersListBeatsTheDomains() throws Exception {
		assertTrue(rcpt("x@d.test", "mine@b.test").startsWith("250"), "allow of the user beats the domain's deny");
		assertTrue(rcpt("x@blocked.test", "mine@b.test").startsWith("550 5.7.1 "));
		assertTrue(rcpt("x@e.test", "mine@b.test").startsWith("550 5.7.1 "), "the user's list says nothing: the domain's applies");
	}

	@Test
	public void deniedClientAddress() throws Exception {
		assertTrue(rcpt("x@any.test", "ipdeny@b.test").startsWith("550 5.7.1 "));
		assertTrue(rcpt("x@any.test", "plain@b.test").startsWith("250"));
	}

	@Test
	public void oneRecipientDeniedTheOtherAccepted() throws Exception {
		try (TestSmtpServer.Client c = new TestSmtpServer.Client(b.getLocalPort())) {
			c.ok("EHLO client.example", "250");
			c.ok("MAIL FROM:<x@blocked.test>", "250");
			assertTrue(c.cmd("RCPT TO:<mine@b.test>").startsWith("550 5.7.1 "));
			c.ok("RCPT TO:<plain@b.test>", "250");
			c.ok("DATA", "354");
			c.sendRaw("From: x@blocked.test\r\nSubject: one of two\r\n\r\nhi\r\n".getBytes(StandardCharsets.UTF_8));
			c.send(".");
			assertTrue(c.reply().startsWith("250"));
		}
		TestSmtpServer.waitFor(() -> inbox("plain", "one of two"), 30000, "one of two");
	}

	@Test
	public void junkEntryDeliversToJunkOfThatRecipientOnly() throws Exception {
		try (TestSmtpServer.Client c = new TestSmtpServer.Client(b.getLocalPort())) {
			c.ok("EHLO client.example", "250");
			c.ok("MAIL FROM:<x@j.test>", "250");
			c.ok("RCPT TO:<mine@b.test>", "250");
			c.ok("RCPT TO:<plain@b.test>", "250");
			c.ok("DATA", "354");
			c.sendRaw("From: x@j.test\r\nSubject: junk entry\r\n\r\nhi\r\n".getBytes(StandardCharsets.UTF_8));
			c.send(".");
			assertTrue(c.reply().startsWith("250"));
		}
		TestSmtpServer.waitFor(() -> junk("mine", "junk entry") && inbox("plain", "junk entry"), 30000, "junk entry");
		assertEquals(false, inbox("mine", "junk entry"), "not in the INBOX of the user whose list says junk");
		assertEquals(false, junk("plain", "junk entry"), "the other recipient's mail is as usual");
	}

	@Test
	public void senderEntryOfTheDomainsList() throws Exception {
		try (TestSmtpServer.Client c = new TestSmtpServer.Client(b.getLocalPort())) {
			c.ok("EHLO client.example", "250");
			c.ok("MAIL FROM:<a@f.test>", "250");
			c.ok("RCPT TO:<plain@b.test>", "250");
			c.ok("DATA", "354");
			c.sendRaw("From: a@f.test\r\nSubject: domain junk\r\n\r\nhi\r\n".getBytes(StandardCharsets.UTF_8));
			c.send(".");
			assertTrue(c.reply().startsWith("250"));
		}
		TestSmtpServer.waitFor(() -> junk("plain", "domain junk"), 30000, "domain junk");
		// another sender of f.test is not listed
		assertTrue(rcpt("z@f.test", "plain@b.test").startsWith("250"));
	}

	private static boolean inbox(String maildrop, String subject) {
		try {
			for (String m : TestSmtpServer.inbox(root, maildrop)) {
				if (m.contains("Subject: " + subject + "\r\n")) {
					return true;
				}
			}
		} catch (IOException e) {
			// not yet
		}
		return false;
	}

	private static boolean junk(String maildrop, String subject) {
		try {
			MailStore store = new MailStore(root.getChild(maildrop), MailboxRegistry.get());
			if (!store.exists("Junk")) {
				return false;
			}
			Mailbox mb = store.open("Junk");
			try {
				mb.refresh(true);
				for (MessageInfo m : mb.getMessages()) {
					try (InputStream in = mb.surrogate(m).getInputStream()) {
						if (new String(in.readAllBytes(), StandardCharsets.UTF_8).contains("Subject: " + subject + "\r\n")) {
							return true;
						}
					}
				}
				return false;
			} finally {
				MailboxRegistry.get().release(mb);
			}
		} catch (IOException e) {
			return false;
		}
	}
}
