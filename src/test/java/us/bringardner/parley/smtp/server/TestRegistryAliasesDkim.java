package us.bringardner.parley.smtp.server;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.List;
import java.util.Properties;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import us.bringardner.parley.files.FileSource;
import us.bringardner.parley.files.FileSourceFactory;
import us.bringardner.parley.iam.PrincipalChanges;
import us.bringardner.parley.net.server.FileUserRegistry;
import us.bringardner.parley.smtp.MailAddress;
import us.bringardner.parley.smtp.dkim.DkimKeys;
import us.bringardner.parley.smtp.queue.DeliveryConfig;
import us.bringardner.parley.smtp.queue.LocalDelivery;
import us.bringardner.parley.smtp.queue.MailQueue;
import us.bringardner.parley.smtp.test.MailStoreSetup;

/**
 * Aliases, forwarding, DKIM keys and the primary domain are in the user registry: attributes of
 * the users, groups and domains. The queue's {@code aliases}, {@code dkim.keys} and
 * {@code dkim.shared} settings are not read.
 */
public class TestRegistryAliasesDkim {

	@TempDir
	File dir;

	private String savedRoot;
	private FileSource mail;
	private FileUserRegistry registry;
	private SmtpServer server;

	private File key(String name) throws Exception {
		File f = new File(dir, name);
		Files.write(f.toPath(), DkimKeys.toPem(DkimKeys.generate("rsa").getPrivate()).getBytes(StandardCharsets.US_ASCII));
		return f;
	}

	@BeforeEach
	public void setUp() throws Exception {
		savedRoot = System.getProperty("parley.mail.smtp.dataStore");
		System.setProperty("parley.mail.smtp.dataStore", new File(dir, "mail").getPath());
		mail = FileSourceFactory.getDefaultFactory().createFileSource(new File(dir, "mail").getPath());
		MailStoreSetup.setUp(mail, "mx.localhost");
		File users = new File(dir, "users.txt");
		String text = "root , pw , admin\n"
				+ "tony , pw , , alias.sales=true|alias.info@a.test=true|forward=out@elsewhere.test;copy@elsewhere.test\n"
				+ "jose , pw , , alias.sales=true\n"
				+ "ana , pw , , groups=crew\n"
				+ "group: crew , alias.team=true\n"
				+ "domain: a.test , dkim.selector=s1|dkim.key=" + key("a.pem").getPath() + "|primary=true\n"
				+ "domain: b.test\n"
				+ "domain: c.test , dkim.selector=s3|dkim.key=" + key("c.pem").getPath() + "\n";
		Files.write(users.toPath(), text.getBytes(StandardCharsets.UTF_8));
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

	private LocalDelivery delivery() {
		return new LocalDelivery(server.getQueue().getConfig());
	}

	@Test
	public void anAliasIsMadeOfTheUsersThatHaveIt() throws Exception {
		LocalDelivery.Target t = delivery().find(new MailAddress("sales", "a.test"));
		assertNotNull(t);
		assertNull(t.user, "an alias is not a user");
		assertEquals(List.of("tony", "jose"), t.members);
	}

	@Test
	public void anAliasCanBeAFullAddress() throws Exception {
		LocalDelivery.Target t = delivery().find(new MailAddress("info", "a.test"));
		assertEquals(List.of("tony"), t.members);
		assertNull(delivery().find(new MailAddress("info", "b.test")), "only a.test has it");
	}

	@Test
	public void aGroupThatHasAnAliasIsItsMembers() throws Exception {
		LocalDelivery.Target t = delivery().find(new MailAddress("team", "a.test"));
		assertEquals(List.of("ana"), t.members);
	}

	@Test
	public void aUserForwardsToItsForwardAddresses() throws Exception {
		LocalDelivery.Target t = delivery().find(new MailAddress("tony", "a.test"));
		assertEquals("tony", t.user, "the user's own mailbox still gets it");
		assertEquals(List.of("out@elsewhere.test", "copy@elsewhere.test"), t.forwards);
		assertNull(delivery().find(new MailAddress("jose", "a.test")).forwards);
	}

	@Test
	public void anAliasGivenToNobodyDoesNotExist() throws Exception {
		assertNull(delivery().find(new MailAddress("nobody", "a.test")));
	}

	@Test
	public void aRemovedUserTakesItsAliasesWithIt() throws Exception {
		assertTrue(registry.apply(registry.findPrincipal("root"), new PrincipalChanges().delete("jose")));
		registry.reloadNow();
		assertEquals(List.of("tony"), delivery().find(new MailAddress("sales", "a.test")).members);
	}

	@Test
	public void theDomainsWithAKeySignAndThePrimaryKeyIsShared() throws Exception {
		DeliveryConfig c = server.getQueue().getConfig();
		assertEquals("s1", c.dkimSignerFor("a.test").getSelector());
		assertEquals("s3", c.dkimSignerFor("c.test").getSelector());
		assertEquals("a.test", c.getDkim().getShared(), "the primary domain's key is the shared one");
		assertEquals("s1", c.dkimSignerFor("b.test").getSelector(), "a domain without a key signs with the shared one");
	}

	@Test
	public void withoutAPrimaryNothingIsShared() throws Exception {
		assertTrue(registry.apply(registry.findPrincipal("root"),
				new PrincipalChanges().setAttribute("a.test", "primary", null)));
		server.getQueue().reload();
		assertNull(server.getQueue().getConfig().getDkim().getShared());
		assertNull(server.getQueue().getConfig().dkimSignerFor("b.test"));
		assertEquals("s1", server.getQueue().getConfig().dkimSignerFor("a.test").getSelector());
	}

	@Test
	public void aReloadFollowsTheRegistrysKeys() throws Exception {
		assertTrue(registry.apply(registry.findPrincipal("root"),
				new PrincipalChanges().setAttribute("c.test", "dkim.selector", "s9")));
		server.getQueue().reload();
		assertEquals("s9", server.getQueue().getConfig().dkimSignerFor("c.test").getSelector());
	}

	@Test
	public void theQueuesOldSettingsAreNotRead() throws Exception {
		FileSource q = mail.getChild(SmtpServer.QUEUE_DIRECTORY);
		File aliases = new File(dir, "aliases.txt");
		Files.write(aliases.toPath(), "old: tony\n".getBytes(StandardCharsets.UTF_8));
		Properties p = MailQueue.readSettings(q);
		p.setProperty("aliases", aliases.getPath());
		p.setProperty("dkim.keys", "b.test:old:" + key("b.pem").getPath());
		p.setProperty("dkim.shared", "b.test");
		MailQueue.writeSettings(q, p);
		server.getQueue().reload();
		assertNull(delivery().find(new MailAddress("old", "a.test")));
		assertEquals("a.test", server.getQueue().getConfig().getDkim().getShared());
		assertFalse(server.getQueue().getConfig().getDkim().getSigners().stream().anyMatch(s -> s.getSelector().equals("old")));
	}
}
