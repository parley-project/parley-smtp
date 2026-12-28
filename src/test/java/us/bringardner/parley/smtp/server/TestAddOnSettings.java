package us.bringardner.parley.smtp.server;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Properties;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import us.bringardner.parley.core.BaseObject;

/** A custom spam filter's settings come from the server's settings file, not from the shared settings list */
public class TestAddOnSettings {

	@TempDir
	Path dir;

	@Test
	void aSettingNoDescriptionNamesIsFoundInTheServersFile() throws Exception {
		Path file = Files.writeString(dir.resolve("smtp.properties"),
				"parley.mail.smtp.spam.mine.own=specific\n");
		String[] read = new String[1];
		SmtpServer server = new SmtpServer(0, SmtpServer.SMTP_NAME, false) {
			@Override
			public void logDebug(String msg) {
				if ("read".equals(msg)) {
					read[0] = setting("spam.mine.own");
				}
				super.logDebug(msg);
			}
		};
		Properties handed = new Properties();
		handed.setProperty(server.propertyName("configFile"), file.toString());
		server.setConfiguration(handed);
		try {
			server.loadSettings();
			BaseObject.clearSettings();
			server.logDebug("read");
			assertEquals("specific", read[0]);
		} finally {
			BaseObject.clearSettings();
		}
	}
}
