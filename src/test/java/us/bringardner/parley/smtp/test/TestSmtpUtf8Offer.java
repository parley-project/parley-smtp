package us.bringardner.parley.smtp.test;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static us.bringardner.parley.mail.test.MailTestSupport.ACL_FILE;
import static us.bringardner.parley.mail.test.MailTestSupport.deleteAll;

import java.nio.charset.StandardCharsets;

import org.junit.jupiter.api.Test;

import us.bringardner.parley.files.FileSource;
import us.bringardner.parley.files.FileSourceFactory;
import us.bringardner.parley.net.server.FileUserRegistry;
import us.bringardner.parley.net.server.Server;
import us.bringardner.parley.smtp.server.SmtpServer;

/** SMTPUTF8 is offered only where a mailbox with a non-ASCII name can be stored. */
public class TestSmtpUtf8Offer {

	@Test
	public void aStoreOnLocalFilesNeedsAFileNameCharsetThatCanWriteAnyName() throws Exception {
		FileSource root = FileSourceFactory.getDefaultFactory().createTempDirectory("utf8names");
		try {
			assertTrue(SmtpServer.canStoreAnyName(root, StandardCharsets.UTF_8));
			assertFalse(SmtpServer.canStoreAnyName(root, StandardCharsets.US_ASCII));
			assertFalse(SmtpServer.canStoreAnyName(root, StandardCharsets.ISO_8859_1));
		} finally {
			deleteAll(root);
		}
	}

	@Test
	public void aServerThatCantStoreTheNamesNeitherOffersNorAcceptsSmtpUtf8() throws Exception {
		System.setProperty("parley.mail.smtp." + FileUserRegistry.PROPERTY_FILE, ACL_FILE);
		System.setProperty("parley.mail.smtp." + Server.AUTHENTICATION_PROVIDER_PROPERTY, FileUserRegistry.class.getName());
		FileSource root = FileSourceFactory.getDefaultFactory().createTempDirectory("utf8offer");
		SmtpServer s = new SmtpServer(0, SmtpServer.SMTP_NAME, false) {
			private static final long serialVersionUID = 1L;

			@Override
			public boolean isSmtpUtf8Available() {
				return false;
			}
		};
		try {
			s.setMaildropRoot(root);
			MailStoreSetup.setUp(root, "mx.c.test");
			s.setHostname("mx.c.test");
			s.startAndWait(10000);
			try (TestSmtpServer.Client c = new TestSmtpServer.Client(s.getLocalPort())) {
				String ehlo = c.cmd("EHLO client.example");
				assertTrue(ehlo.contains("8BITMIME"), ehlo);
				assertFalse(ehlo.contains("SMTPUTF8"), ehlo);
				c.ok("MAIL FROM:<x@ext.test> SMTPUTF8", "555");
				c.ok("MAIL FROM:<j\u00f6s\u00e9@ext.test>", "553");
				c.ok("MAIL FROM:<x@ext.test>", "250");
				c.ok("RCPT TO:<j\u00f6s\u00e9@mx.c.test>", "553");
			}
		} finally {
			s.stop();
			deleteAll(root);
		}
	}
}
