package us.bringardner.parley.smtp.server;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static us.bringardner.parley.mail.test.MailTestSupport.deleteAll;

import java.io.ByteArrayInputStream;
import java.nio.charset.StandardCharsets;
import java.util.List;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import us.bringardner.parley.files.FileSource;
import us.bringardner.parley.files.FileSourceFactory;
import us.bringardner.parley.net.server.WebInterface;
import us.bringardner.parley.smtp.MailAddress;
import us.bringardner.parley.smtp.queue.DeliveryConfig;
import us.bringardner.parley.smtp.queue.MailQueue;

/** The SMTP server's web page for its queue. The queue is not started, so its messages stay. */
public class TestQueuePage {

	private FileSource root;
	private MailQueue queue;
	private WebInterface page;

	@BeforeEach
	public void setUp() throws Exception {
		root = FileSourceFactory.getDefaultFactory().createTempDirectory("queuePage");
		DeliveryConfig config = new DeliveryConfig();
		config.setMaildropRoot(root);
		queue = new MailQueue(root.getChild(".smtp-queue"), config);
		SmtpServer server = new SmtpServer();
		server.setQueue(queue);
		page = server.getWebInterface();
	}

	@AfterEach
	public void tearDown() throws Exception {
		queue.stop();
		deleteAll(root);
	}

	private String enqueue(String subject) throws Exception {
		return queue.enqueue(MailAddress.parse("from@here.test", true), List.of(MailAddress.parse("to@far.test", true)),
				new ByteArrayInputStream(("Subject: " + subject + "\r\n\r\nthe body\r\n").getBytes(StandardCharsets.UTF_8)), false).getId();
	}

	@Test
	public void thePageHasItsFiles() {
		assertNotNull(page.resource(WebInterface.SCRIPT));
		assertNotNull(page.resource(WebInterface.STYLES));
		assertNull(page.resource("../SmtpServer.class"));
	}

	@Test
	public void messagesAreListedReadRetriedAndDeleted() throws Exception {
		assertTrue(page.call("GET", "/queue", null, "me").contains("\"total\":0"));
		String id = enqueue("hello");

		String list = page.call("GET", "/queue", null, "me");
		assertTrue(list.contains("\"total\":1") && list.contains(id) && list.contains("to@far.test")
				&& list.contains("\"pending\":true"), list);
		assertTrue(page.call("GET", "/queue/" + id, null, "me").contains("Subject: hello"));
		assertTrue(page.call("POST", "/queue/" + id + "/retry", null, "me").contains(id));
		assertTrue(page.call("POST", "/flush", null, "me").contains(id));

		assertTrue(page.call("POST", "/queue/" + id + "/delete", null, "me").contains("\"total\":0"));
		assertEquals(0, queue.getEntries().size());
	}

	@Test
	public void aMessageThatHasGoneIsSaidToHaveGone() {
		for (String path : new String[] { "/queue/nothing/retry", "/queue/nothing/delete" }) {
			IllegalArgumentException e = assertThrows(IllegalArgumentException.class, () -> page.call("POST", path, null, "me"));
			assertTrue(e.getMessage().contains("no longer in the queue"), e.getMessage());
		}
		assertThrows(IllegalArgumentException.class, () -> page.call("GET", "/queue/nothing", null, "me"));
		assertThrows(IllegalArgumentException.class, () -> page.call("GET", "/elsewhere", null, "me"));
	}
}
