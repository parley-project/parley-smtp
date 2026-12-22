package us.bringardner.parley.smtp.queue;

import java.io.IOException;

import us.bringardner.parley.files.FileSource;
import us.bringardner.parley.mail.store.MailboxRegistry;
import us.bringardner.parley.net.lock.LockDomain;
import us.bringardner.parley.net.lock.Sharing;
import us.bringardner.parley.net.lock.StoreLocks;

/**
 * The lock domains of the mail stores SMTP uses: parley-net's {@link StoreLocks}, told to parley-mail's
 * {@link MailboxRegistry} so that delivery into a mailbox locks through the same domain.
 * Every domain taken here is given back with {@link #release(LockDomain)}.
 */
public final class SmtpStoreLocks {

	private SmtpStoreLocks() {
	}

	/**
	 * The lock domain of a mail store, for a server that starts using it.
	 *
	 * @param root the mail store
	 * @param sharing how many servers share it
	 * @return its domain
	 * @throws IOException if its locks can't be set up
	 */
	public static synchronized LockDomain acquire(FileSource root, Sharing sharing) throws IOException {
		LockDomain d = StoreLocks.get().acquire(root, sharing);
		try {
			MailboxRegistry.get().useLocks(d);
		} catch (IOException e) {
			StoreLocks.get().release(d);
			throw e;
		}
		return d;
	}

	/**
	 * A reference of one's own on the domain of a directory in a store already taken with {@link #acquire}.
	 *
	 * @return the domain, or null if the directory is in no store taken here
	 * @throws IOException if the path can't be resolved
	 */
	public static synchronized LockDomain acquireFor(FileSource dir) throws IOException {
		return StoreLocks.get().acquireFor(dir);
	}

	/** Give a domain back: after the last one, mailboxes no longer lock through it. */
	public static synchronized void release(LockDomain d) {
		if (d == null) {
			return;
		}
		StoreLocks.get().release(d);
		boolean inUse;
		try {
			inUse = StoreLocks.get().domainOf(d.root()) == d;
		} catch (IOException e) {
			inUse = false;
		}
		if (!inUse) {
			MailboxRegistry.get().stopUsingLocks(d);
		}
	}
}
