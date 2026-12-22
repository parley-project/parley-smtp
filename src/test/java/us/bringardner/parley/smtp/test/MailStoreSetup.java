package us.bringardner.parley.smtp.test;

import java.io.IOException;

import us.bringardner.parley.files.FileSource;
import us.bringardner.parley.mail.store.MailLocks;
import us.bringardner.parley.net.lock.Sharing;

/**
 * What an administrator does once for a new mail store, for the tests: the store's settings file
 * (which IMAP and POP3 need). The local domains are not a setting: they are the domains in the
 * user registry the server uses.
 */
public final class MailStoreSetup {

	private MailStoreSetup() {
	}

	/** The store's settings */
	public static void setUp(FileSource root) throws IOException {
		MailLocks.writeStoreSettings(root, Sharing.HOST);
	}
}
