package us.bringardner.parley.smtp.server;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.nio.file.Path;
import java.util.HashMap;
import java.util.Map;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import us.bringardner.parley.files.FileSourceFactory;
import us.bringardner.parley.smtp.queue.MailQueue;

/** {@link SmtpServer#QUEUE_SYNC_INTERVAL}; the queue is made but never started, so nothing is left running */
public class TestQueueSyncInterval {

	@TempDir
	Path folder;

	private SmtpServer server(Map<String, String> settings) throws Exception {
		SmtpServer ret = new SmtpServer(0, SmtpServer.SMTP_NAME, false);
		ret.setMaildropRoot(FileSourceFactory.getDefaultFactory().createFileSource(folder.toString()));
		Map<String, String> all = new HashMap<>();
		all.put(ret.getPropertyPrefix() + ".hostname", "mail.s.test"); // required
		settings.forEach((k, v) -> all.put(ret.getPropertyPrefix() + "." + k, v));
		ret.applySettings(all);
		return ret;
	}

	@Test
	public void theDefaultIsAMinute() throws Exception {
		assertEquals(MailQueue.DEFAULT_SYNC_INTERVAL, server(Map.of()).getQueue().getSyncInterval());
	}

	@Test
	public void theSettingIsUsed() throws Exception {
		assertEquals(30_000, server(Map.of(SmtpServer.QUEUE_SYNC_INTERVAL, "30s")).getQueue().getSyncInterval());
	}

	@Test
	public void lessThanASecondIsRefused() throws Exception {
		SmtpServer server = server(Map.of(SmtpServer.QUEUE_SYNC_INTERVAL, "60"));
		assertThrows(RuntimeException.class, server::getQueue);
	}
}
