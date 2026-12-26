package us.bringardner.parley.smtp.server;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import us.bringardner.parley.files.FileSource;
import us.bringardner.parley.files.FileSourceFactory;
import us.bringardner.parley.iam.PrincipalChanges;
import us.bringardner.parley.net.server.FileUserRegistry;
import us.bringardner.parley.smtp.queue.MailQueue;
import us.bringardner.parley.smtp.test.MailStoreSetup;

/**
 * The local domains are the domains in the user registry: the queue's {@code domains} setting is not read.
 */
public class TestRegistryDomains {

	@TempDir
	File dir;

	private String savedRoot;
	private FileSource mail;
	private FileUserRegistry registry;
	private SmtpServer server;

	@BeforeEach
	public void setUp() throws Exception {
		savedRoot = System.getProperty("parley.mail.smtp.dataStore");
		System.setProperty("parley.mail.smtp.dataStore", new File(dir, "mail").getPath());
		mail = FileSourceFactory.getDefaultFactory().createFileSource(new File(dir, "mail").getPath());
		MailStoreSetup.setUp(mail);
		File users = new File(dir, "users.txt");
		Files.write(users.toPath(), "root , pw , admin\ndomain: a.test\n".getBytes(StandardCharsets.UTF_8));
		registry = new FileUserRegistry();
		registry.initialize(FileSourceFactory.getDefaultFactory().createFileSource(users.getPath()));
		server = new SmtpServer(0, "t", false);
		server.setUserRegistry(registry);
	}

	@AfterEach
	public void tearDown() throws Exception {
		if (server != null) {
			server.stop();
		}
		if (registry != null) {
			registry.close();
		}
		if (savedRoot == null) {
			System.clearProperty("parley.mail.smtp.dataStore");
		} else {
			System.setProperty("parley.mail.smtp.dataStore", savedRoot);
		}
	}

	@Test
	public void theRegistrysDomainsAreLocal() throws Exception {
		assertTrue(server.getQueue().getConfig().isLocalDomain("a.test"));
		assertFalse(server.getQueue().getConfig().isLocalDomain("b.test"));
	}

	@Test
	public void theQueuesDomainsSettingIsNotRead() throws Exception {
		writeQueueFile(mail, "domains=old.test\n");
		assertFalse(server.getQueue().getConfig().isLocalDomain("old.test"));
		assertTrue(server.getQueue().getConfig().isLocalDomain("a.test"));
	}

	@Test
	public void aReloadTakesTheDomainsTheRegistryHasNow() throws Exception {
		MailQueue queue = server.getQueue();
		assertTrue(registry.apply(registry.findPrincipal("root"),
				new PrincipalChanges().createDomain("b.test").delete("a.test")));
		queue.reload();
		assertTrue(queue.getConfig().isLocalDomain("b.test"));
		assertFalse(queue.getConfig().isLocalDomain("a.test"));
		assertEquals(1, queue.getConfig().getLocalDomains().size());
	}

	@Test
	public void aDomainsSpamFilterIsItsOwn() throws Exception {
		MailQueue queue = server.getQueue();
		assertTrue(registry.apply(registry.findPrincipal("root"),
				new PrincipalChanges().setAttribute("a.test", SmtpServer.SPAM_FILTER, "off")));
		queue.reload();
		assertEquals("off", queue.getConfig().getSpamDomains().get("a.test"));
		assertTrue(registry.apply(registry.findPrincipal("root"),
				new PrincipalChanges().setAttribute("a.test", SmtpServer.SPAM_FILTER, SmtpServer.SPAM_FILTER_DEFAULT)));
		queue.reload();
		assertFalse(queue.getConfig().getSpamDomains().containsKey("a.test"), "the server's own");
	}

	/** A queue.properties left in the queue's folder, which is not read */
	private static void writeQueueFile(FileSource mail, String text) throws Exception {
		FileSource q = mail.getChild(SmtpServer.QUEUE_DIRECTORY);
		q.mkdirs();
		try (java.io.OutputStream out = q.getChild(MailQueue.SETTINGS_FILE).getOutputStream()) {
			out.write(text.getBytes(java.nio.charset.StandardCharsets.UTF_8));
		}
	}
}
