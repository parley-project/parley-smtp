package us.bringardner.parley.smtp.test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static us.bringardner.parley.mail.test.MailTestSupport.ACL_FILE;
import static us.bringardner.parley.mail.test.MailTestSupport.deleteAll;

import java.net.InetAddress;

import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import us.bringardner.parley.files.FileSource;
import us.bringardner.parley.files.FileSourceFactory;
import us.bringardner.parley.net.server.Server;
import us.bringardner.parley.net.server.FileUserRegistry;
import us.bringardner.parley.smtp.server.SmtpServer;

/** An address with too many failed logins over several connections is refused, with the SMTP busy line. */
public class TestLoginBan {

	private static SmtpServer b;
	private static FileSource root;

	@BeforeAll
	public static void start() throws Exception {
		System.setProperty("parley.mail.smtp." + FileUserRegistry.PROPERTY_FILE, ACL_FILE);
		System.setProperty("parley.mail.smtp." + Server.AUTHENTICATION_PROVIDER_PROPERTY, FileUserRegistry.class.getName());
		root = FileSourceFactory.getDefaultFactory().createTempDirectory("lbB");
		b = new SmtpServer(0, SmtpServer.SMTP_NAME, false);
		b.setMaildropRoot(root);
		MailStoreSetup.setUp(root);
		b.setHostname("mx.b.test");
		b.setLoginBanFailures(3);
		b.setLoginFailureDelay(0);
		b.setRequireTlsForLogin(false); // these tests log in without TLS
		b.startAndWait(10000);
	}

	@AfterAll
	public static void stop() throws Exception {
		if (b != null) {
			b.stop();
		}
		deleteAll(root);
	}

	@Test
	public void bannedAfterFailedLoginsOnSeveralConnections() throws Exception {
		for (int i = 0; i < 3; i++) {
			try (TestSmtpServer.Client c = new TestSmtpServer.Client(b.getLocalPort())) {
				assertTrue(c.greeting.startsWith("220 "), c.greeting);
				c.cmd("EHLO t.test");
				assertTrue(c.cmd("AUTH PLAIN " + TestSmtpServer.plain("tony", "wrong" + i)).startsWith("535"));
			}
		}
		assertTrue(b.getLoginBans().bannedFor(InetAddress.getLoopbackAddress()) > 0);
		try (TestSmtpServer.Client c = new TestSmtpServer.Client(b.getLocalPort())) {
			assertEquals(SmtpServer.DEFAULT_SERVER_BUSY_MESSAGE, c.greeting.trim());
			assertTrue(c.greeting.startsWith("421 "), c.greeting);
		}
	}
}
