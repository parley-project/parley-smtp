package us.bringardner.parley.smtp.server;

import us.bringardner.parley.net.IConnection;
import us.bringardner.parley.io.LineTooLongException;
import java.io.BufferedOutputStream;
import java.io.FilterOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.SocketTimeoutException;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;

import us.bringardner.parley.iam.AuthenticationResult;
import us.bringardner.parley.iam.AuthorizationResult;
import us.bringardner.parley.files.FileSource;
import us.bringardner.parley.mail.Rfc2822Date;
import us.bringardner.parley.mail.server.AbstractMailProcessor;
import us.bringardner.parley.net.server.ConnectionLostException;
import us.bringardner.parley.net.server.ICommand;
import us.bringardner.parley.net.server.IRequestContext;
import us.bringardner.parley.smtp.MailAddress;
import us.bringardner.parley.smtp.SMTP;
import us.bringardner.parley.smtp.SmtpInput;
import us.bringardner.parley.smtp.SmtpStreams;
import us.bringardner.parley.iam.ParleyPrincipal;
import us.bringardner.parley.iam.UserRegistry;
import us.bringardner.parley.smtp.abuse.AccessList;
import us.bringardner.parley.smtp.abuse.ConnectionChecks;
import us.bringardner.parley.smtp.dkim.ArcResult;
import us.bringardner.parley.smtp.dkim.DkimResult;
import us.bringardner.parley.smtp.dkim.HeaderFields;
import us.bringardner.parley.smtp.queue.HeaderRewriter;
import us.bringardner.parley.smtp.queue.MailQueue;
import us.bringardner.parley.smtp.queue.QueueEntry;
import us.bringardner.parley.smtp.queue.QueuedRecipient;
import us.bringardner.parley.smtp.queue.DeliveryConfig;
import us.bringardner.parley.smtp.dmarc.DmarcRecord;
import us.bringardner.parley.smtp.dmarc.DmarcResult;
import us.bringardner.parley.smtp.spam.Spam;
import us.bringardner.parley.smtp.spam.SpamRequest;
import us.bringardner.parley.smtp.spam.SpamVerdict;
import us.bringardner.parley.smtp.spf.Spf;
import us.bringardner.parley.smtp.spf.SpfResult;
import us.bringardner.parley.io.IoUtils;

/**
 * One SMTP session (RFC 5321). Like the FTP, POP3 and IMAP processors it runs
 * command classes from {@link SmtpCommandFactory}; it reads the socket itself
 * so message content (DATA, BDAT) is streamed into the queue as bytes.
 * <p>
 * Replies are flushed only when no more pipelined commands are waiting
 * (PIPELINING, RFC 2920).
 */
public class SmtpRequestProcessor extends AbstractMailProcessor implements SMTP {

	private static final long serialVersionUID = 1L;

	private static final int MAX_COMMAND_LINE = 4096;
	private static final int MAX_ERRORS = 20;
	private static final int POLL_INTERVAL = 1000;
	private static final SecureRandom RANDOM = new SecureRandom();

	/** A mail transaction: MAIL, RCPTs and content (RFC 5321 section 3.3). */
	public static final class Transaction {
		public MailAddress from;
		public long declaredSize = -1;
		public QueueEntry.Body body = QueueEntry.Body.SEVEN_BIT;
		public boolean smtpUtf8;
		public String ret;
		public String envid;
		public final List<QueuedRecipient> recipients = new ArrayList<>();
		/** The SPF result of MAIL FROM (null if not checked). */
		public SpfResult spf;
		/** BDAT in progress. */
		String id;
		FileSource incoming;
		OutputStream out;
		long chunked;
		boolean tooLarge;
		public boolean bdatUsed;
		/** The recipients in a local domain, and how many of them have an allow entry for this message ({@code AccessList}). */
		public int localRecipients;
		public int allowedRecipients;
		/** ... and how many have an allow entry for the client's address, which also overrides a failed DMARC check. */
		public int addressAllowedRecipients;
		/** The recipients in other domains: only a client that may relay is accepted with one (checked when the content starts). */
		public int outsideRecipients;
		/** The checks of the client were made, at DATA or the first BDAT. */
		boolean clientChecked;
	}

	private transient SmtpInput in;
	private transient OutputStream out;
	private String helo;
	private boolean esmtp;
	private Transaction transaction;
	private int errors;
	private volatile boolean closing;
	/** The connection is counted in the per-address limits ({@link ConnectionChecks#enter}) */
	private boolean counted;
	private boolean reverseDnsChecked;
	private ConnectionChecks.Refusal reverseDnsRefusal;
	/** The commands that start no mail (NOOP, RSET, VRFY) since the last MAIL */
	private int nonMailCommands;

	public SmtpRequestProcessor() {
		super();
		setCommandFactory(new SmtpCommandFactory());
		setName("SmtpRequestProcessor");
		setPropertyPrefix("parley.mail.smtp.session");
	}

	public SmtpServer getSmtpServer() {
		return (SmtpServer) getServer();
	}

	// ------------------------------------------------------------------ session loop

	/** The checks of the client when it connects, then the 220 greeting; a refused client gets its reply and the session ends. */
	@Override
	protected void sendGreeting() throws IOException {
		openStreams();
		if (!admit()) {
			return;
		}
		reply(SERVICE_READY, null, getSmtpServer().getHostname() + " ESMTP Parley ready");
		flush();
	}

	/**
	 * One command line, read as bytes up to {@link #MAX_COMMAND_LINE} and decoded as UTF-8. A line
	 * that is too long is answered (500 5.5.6) and the next one read. While the client sends
	 * nothing the read waits (until the session times out or the server stops); then the session ends with 421:
	 * 4.4.2 when the client was idle too long, 4.3.2 when the server is stopping.
	 */
	@Override
	public IRequestContext readRequest() throws IOException {
		while (true) {
			byte[] raw;
			try {
				raw = in.readLine(MAX_COMMAND_LINE);
			} catch (SocketTimeoutException e) {
				if (stopping) {
					replyClosing(us.bringardner.parley.net.server.CloseReason.SERVER_STOPPING);
				} else {
					replyClosing(us.bringardner.parley.net.server.CloseReason.IDLE);
				}
				return null;
			} catch (LineTooLongException e) {
				error(SYNTAX_ERROR, "5.5.6", "Line too long");
				if (closing) {
					flush();
					return null;
				}
				if (!in.hasBuffered()) {
					flush();
				}
				continue;
			}
			if (raw == null) {
				return null;
			}
			return getRequestContextFactory().getRequestContext(new String(raw, StandardCharsets.UTF_8));
		}
	}

	/** The client was last heard from when the reader last received a byte. */
	@Override
	protected long getLastActivityTime() {
		return in == null ? super.getLastActivityTime() : in.getLastReceived();
	}

	/** Replies are sent when the client has sent nothing more (pipelining, RFC 2920), or the session is closing. */
	@Override
	protected void afterRequest() throws IOException {
		if (!in.hasBuffered() || closing) {
			flush();
		}
	}

	/** True once a 421 has been sent (too many errors or failed logins, a refused client, QUIT, the server closing it). */
	@Override
	protected boolean isSessionEnding() {
		return closing;
	}

	/** Leave the per-address counts and drop an unfinished mail transaction. */
	@Override
	protected void sessionEnded() {
		if (counted) {
			getSmtpServer().getConnectionChecks().leave(getClientAddress());
		}
		abortTransaction();
	}

	/** A command failed with an unexpected error (already logged): 451 4.3.0; the session goes on. */
	@Override
	protected void replyCommandFailed(IRequestContext request) throws IOException {
		reply(LOCAL_ERROR, "4.3.0", "Local error in processing; try again later");
	}

	@Override
	protected void runRequest(IRequestContext request) throws IOException {
		String line = request.getCommandLine();
		int sp = line.indexOf(' ');
		String verb = (sp < 0 ? line : line.substring(0, sp)).toUpperCase(Locale.ROOT);
		String args = sp < 0 ? "" : line.substring(sp + 1);
		if (isDebugEnabled()) {
			logDebug("Received command=" + verb);
		}
		if (verb.isEmpty()) {
			error(SYNTAX_ERROR, "5.5.2", "Syntax error: empty command");
			return;
		}
		ICommand command = ((SmtpCommandFactory) getCommandFactory()).getCommand(verb);
		if (!(command instanceof SmtpCommand)) {
			if (verb.endsWith(":") || verb.equals("GET") || verb.equals("POST")) {
				// an HTTP or other non-SMTP client
				reply(SERVICE_NOT_AVAILABLE, "4.7.0", "This is an SMTP server; closing the connection");
				closing = true;
				return;
			}
			error(SYNTAX_ERROR, "5.5.2", "Command unrecognized: " + sanitize(verb));
			return;
		}
		recordCommandUsed(command.getName());
		if (verb.equals("MAIL")) {
			nonMailCommands = 0;
		} else if ((verb.equals("NOOP") || verb.equals("RSET") || verb.equals("VRFY"))
				&& getSmtpServer().getMaxNonMailCommands() > 0 && ++nonMailCommands > getSmtpServer().getMaxNonMailCommands()) {
			reply(SERVICE_NOT_AVAILABLE, "4.7.0", "Too many commands that send no mail; closing the connection");
			closing = true;
			return;
		}
		try {
			((SmtpCommand) command).execute(this, args);
		} catch (ConnectionLostException e) {
			throw e;
		} catch (IllegalArgumentException e) {
			error(PARAMETER_ERROR, "5.5.4", "Syntax error in parameters: " + sanitize(e.getMessage()));
		} catch (IOException e) {
			if (isTlsHandshakeFailure(e)) {
				// STARTTLS: the client's handshake failed, and there's no connection left to answer on;
				// the session loop ends the session and logs the failed handshake (one INFO line)
				throw new ConnectionLostException(e);
			}
			logError("Error in " + verb, e);
			closeAfterContent(verb);
			reply(LOCAL_ERROR, "4.3.0", "Local error in processing; try again later");
		} catch (RuntimeException e) {
			// the caller logs it and replies 451
			closeAfterContent(verb);
			throw e;
		} catch (LinkageError e) {
			// a class can't be loaded (a jar left off the class path); a RuntimeException is answered by the caller
			logError("Error in " + verb, e);
			closeAfterContent(verb);
			reply(LOCAL_ERROR, "4.3.0", "Local error in processing; try again later");
		}
	}

	/**
	 * A DATA or BDAT that failed ends the session: what is still on the way may be message content, which
	 * must not be read as commands.
	 */
	private void closeAfterContent(String verb) {
		if (verb.equals("DATA") || verb.equals("BDAT")) {
			closing = true;
		}
	}

	// ------------------------------------------------------------------ checks of the client

	private us.bringardner.parley.smtp.spf.SpfDns dns() {
		return getSmtpServer().getDeliveryConfig().getSpf().getDns();
	}

	/**
	 * The checks made when a client connects: the limits per address and the pregreet wait (a setting; off
	 * unless {@code pregreet.delay} is set, and not made when TLS is already on). Skipped for clients that may relay.
	 * The block lists are checked when the message content starts ({@link #clientRefused}).
	 *
	 * @return false if the client was refused (the reply is sent and the session ends)
	 */
	private boolean admit() throws IOException {
		if (mayRelay()) {
			return true;
		}
		SmtpServer server = getSmtpServer();
		ConnectionChecks cc = server.getConnectionChecks();
		InetAddress ip = getClientAddress();
		counted = true;
		ConnectionChecks.Refusal r = cc.enter(ip);
		if (r == null && cc.getPregreetMillis() > 0 && !isTls()) {
			r = waitForGreeting(cc);
		}
		return !refuse(r, true);
	}

	/** Wait for the pregreet time; the refusal if the client sends anything before our greeting. */
	private ConnectionChecks.Refusal waitForGreeting(ConnectionChecks cc) throws IOException {
		InputStream raw = getConnection().getInputStream();
		long end = System.currentTimeMillis() + cc.getPregreetMillis();
		while (true) {
			if (raw.available() > 0 || in.hasBuffered()) {
				return cc.pregreet();
			}
			long left = end - System.currentTimeMillis();
			if (left <= 0) {
				return null;
			}
			try {
				Thread.sleep(Math.min(left, 50));
			} catch (InterruptedException e) {
				Thread.currentThread().interrupt();
				return null;
			}
		}
	}

	/**
	 * Act on a failed check: log it, and unless the checks only log, reply to the client.
	 *
	 * @param close end the session after the reply
	 * @return true if the client was refused
	 */
	private boolean refuse(ConnectionChecks.Refusal r, boolean close) throws IOException {
		if (r == null) {
			return false;
		}
		ConnectionChecks cc = getSmtpServer().getConnectionChecks();
		String said = (cc.isLogOnly() ? "Would refuse " : "Refused ") + getClientAddress().getHostAddress() + " (" + r + ")";
		if (r.account) {
			logWarn(said);
		} else {
			logInfo(said);
		}
		if (cc.isLogOnly()) {
			return false;
		}
		if (close) {
			reply(r.code, r.enhanced, r.text);
			flush();
			closing = true;
		} else {
			error(r.code, r.enhanced, r.text);
		}
		return true;
	}

	/**
	 * Checks at MAIL: the rate of messages of a logged-in user, or from the address of any other client.
	 * Skipped for clients that may relay and aren't logged in.
	 *
	 * @return true if the client was refused (the reply is sent)
	 */
	public boolean mailRefused() throws IOException {
		if (isAuthenticated()) {
			// a logged-in user is limited by name, whatever the address; the checks of an address don't apply
			return refuse(getSmtpServer().getConnectionChecks().checkUserMessageRate(getPrincipal().getName()), false);
		}
		if (mayRelay()) {
			return false;
		}
		ConnectionChecks cc = getSmtpServer().getConnectionChecks();
		return refuse(cc.checkMessageRate(getClientAddress()), false);
	}

	/**
	 * Check at RCPT: the rate of recipients of a logged-in user, or from the address of any other client.
	 * Skipped for clients that may relay and aren't logged in.
	 */
	public boolean recipientRefused() throws IOException {
		return recipientRefused(false);
	}

	/**
	 * As {@link #recipientRefused()}.
	 *
	 * @param exempt true when an allow entry of the recipient lets this client past the limit on its address
	 *               (a logged-in user's limit always applies)
	 */
	public boolean recipientRefused(boolean exempt) throws IOException {
		ConnectionChecks cc = getSmtpServer().getConnectionChecks();
		if (isAuthenticated()) {
			return refuse(cc.checkUserRecipientRate(getPrincipal().getName()), false);
		}
		return !mayRelay() && !exempt && refuse(cc.checkRecipientRate(getClientAddress()), false);
	}

	/**
	 * What the access lists of a local recipient and of the recipient's domain say about this message
	 * ({@link AccessList#decide}): the user's list first, the domain's list when none of its entries match.
	 * A registry that can't answer now is the same as no list (logged as a warning).
	 *
	 * @param user the recipient's user name, null for an alias (then only the domain's list applies)
	 */
	public AccessList.Decision accessDecision(String user, MailAddress recipient, MailAddress sender) {
		UserRegistry registry = getSmtpServer().getDeliveryConfig().getUserRegistry();
		if (registry == null) {
			return AccessList.Decision.NONE;
		}
		try {
			AccessList userList = null;
			if (user != null) {
				ParleyPrincipal p = registry.findUser(user);
				userList = p == null ? null : AccessList.parse(p.getAttribute(AccessList.ATTRIBUTE));
			}
			ParleyPrincipal d = registry.findDomain(recipient.getAsciiDomain());
			AccessList domainList = d == null ? null : AccessList.parse(d.getAttribute(AccessList.ATTRIBUTE));
			return AccessList.decide(userList, domainList, getClientAddress(), sender);
		} catch (IOException | RuntimeException e) {
			// the mail is accepted as it was before the lists (an alias is found without the registry)
			logWarn("Can't read the access list of " + recipient + ": " + e);
			return AccessList.Decision.NONE;
		}
	}

	/**
	 * The checks of the client, made when the content of a message is about to start (DATA, or the first BDAT), because
	 * only then are all of its recipients known. A client that may relay (a login with the send permission, or an address in
	 * {@code relayNetworks}) is not checked. For any other client:
	 * <ol>
	 * <li>the message is refused as a whole when any recipient is outside the local domains (554 5.7.1): only a client
	 * that may relay sends to other domains;</li>
	 * <li>unless every local recipient has an allow entry for the message ({@link AccessList}), the block lists, the name the client gave
	 * at HELO or EHLO ({@code helo.check}) and the reverse DNS of its address ({@code rdns.require}) are checked.</li>
	 * </ol>
	 * A refusal is a 554 reply (451 for a refusal that is only for now) and ends the transaction.
	 *
	 * @return true if the client was refused (the reply is sent and the transaction is gone)
	 */
	public boolean clientRefused(Transaction t) throws IOException {
		if (t.clientChecked) {
			return false;
		}
		t.clientChecked = true;
		if (mayRelay()) {
			return false;
		}
		if (t.outsideRecipients > 0) {
			abortTransaction();
			error(TRANSACTION_FAILED, "5.7.1", "Relay access denied: log in to send to other domains");
			return true;
		}
		if (t.localRecipients > 0 && t.allowedRecipients == t.localRecipients) {
			return false;
		}
		SmtpServer server = getSmtpServer();
		ConnectionChecks cc = server.getConnectionChecks();
		ConnectionChecks.Refusal r = cc.checkBlockList(getClientAddress(), dns());
		if (r == null && helo != null) {
			List<String> own = new ArrayList<>(server.getDeliveryConfig().getLocalDomains());
			own.add(server.getHostname());
			r = cc.checkHelo(helo, own);
		}
		if (r == null) {
			if (!reverseDnsChecked) {
				reverseDnsChecked = true;
				try {
					reverseDnsRefusal = cc.checkReverseDns(getClientAddress(), dns());
				} catch (RuntimeException e) {
					logError("Reverse DNS check of " + getClientAddress().getHostAddress() + " failed", e);
				}
			}
			r = reverseDnsRefusal;
		}
		return refuseContent(r);
	}

	/** As {@link #refuse(ConnectionChecks.Refusal, boolean)} for the start of a message: the reply is for DATA or BDAT (RFC 5321 section 4.3.2) and ends the transaction. */
	private boolean refuseContent(ConnectionChecks.Refusal r) throws IOException {
		if (r == null) {
			return false;
		}
		ConnectionChecks cc = getSmtpServer().getConnectionChecks();
		logInfo((cc.isLogOnly() ? "Would refuse " : "Refused ") + getClientAddress().getHostAddress() + " (" + r + ")");
		if (cc.isLogOnly()) {
			return false;
		}
		abortTransaction();
		error(r.code >= 500 ? TRANSACTION_FAILED : LOCAL_ERROR, r.enhanced, r.text);
		return true;
	}

	/** Reply with an error, closing the connection after too many. */
	public void error(int code, String enhanced, String text) throws IOException {
		if (++errors >= MAX_ERRORS) {
			reply(SERVICE_NOT_AVAILABLE, "4.7.0", "Too many errors; closing the connection");
			closing = true;
			return;
		}
		reply(code, enhanced, text);
	}

	static String sanitize(String text) {
		if (text == null) {
			return "";
		}
		StringBuilder sb = new StringBuilder();
		for (int i = 0; i < text.length() && sb.length() < 60; i++) {
			char c = text.charAt(i);
			sb.append(c < 32 || c == 127 ? '?' : c);
		}
		return sb.toString();
	}

	private void openStreams() throws IOException {
		IConnection con = getConnection();
		con.setTimeout(POLL_INTERVAL);
		InputStream rawIn = con.getInputStream();
		OutputStream rawOut = con.getOutputStream();
		in = new SmtpInput(new java.io.FilterInputStream(rawIn) {
			@Override
			public int read(byte[] b, int off, int len) throws IOException {
				try {
					return super.read(b, off, len);
				} catch (SocketTimeoutException e) {
					throw e;
				} catch (IOException e) {
					throw new ConnectionLostException(e);
				}
			}
		});
		// keep waiting for the client unless stopped or idle for too long (the server's maxIdleTime)
		in.setKeepWaiting(() -> !stopping && running && !isIdleTooLong());
		// the session's output lock is held from the first reply written to the buffer to its flush
		out = new us.bringardner.parley.net.server.SessionOutputStream(new BufferedOutputStream(new FilterOutputStream(rawOut) {
			@Override
			public void write(byte[] b, int off, int len) throws IOException {
				try {
					out.write(b, off, len);
				} catch (IOException e) {
					throw new ConnectionLostException(e);
				}
			}

			@Override
			public void flush() throws IOException {
				try {
					out.flush();
				} catch (IOException e) {
					throw new ConnectionLostException(e);
				}
			}
		}, 16 * 1024), getOutputLock());
	}

	// ------------------------------------------------------------------ replies

	/** "code enhanced text" (the enhanced status code may be null). */
	public void reply(int code, String enhanced, String text) throws IOException {
		out.write((code + " " + (enhanced == null ? "" : enhanced + " ") + text + "\r\n").getBytes(StandardCharsets.UTF_8));
	}

	/** A multi-line reply: "code-line" ... "code line". */
	public void reply(int code, List<String> lines) throws IOException {
		for (int i = 0; i < lines.size(); i++) {
			out.write((code + (i + 1 < lines.size() ? "-" : " ") + lines.get(i) + "\r\n").getBytes(StandardCharsets.UTF_8));
		}
	}

	@Override
	public void reply(String text) throws IOException {
		out.write((text + "\r\n").getBytes(StandardCharsets.UTF_8));
	}

	@Override
	public String translateResponseCode(int code) {
		return String.valueOf(code);
	}

	public void flush() throws IOException {
		out.flush();
	}

	/** Read one line from the client (AUTH responses); null at end of stream. */
	public String readLine() throws IOException {
		flush();
		byte[] b = in.readLine(MAX_COMMAND_LINE);
		return b == null ? null : new String(b, StandardCharsets.UTF_8);
	}

	public SmtpInput getInput() {
		return in;
	}

	/** End the session after the current reply (QUIT). */
	public void close() {
		closing = true;
	}

	// ------------------------------------------------------------------ session state

	public String getHelo() {
		return helo;
	}

	/** EHLO or HELO: a new session state, with any transaction reset. */
	public void hello(String name, boolean esmtp) {
		this.helo = name;
		this.esmtp = esmtp;
		abortTransaction();
	}

	public boolean isEsmtp() {
		return esmtp;
	}

	public boolean isAuthenticated() {
		return getPrincipal() != null;
	}

	public InetAddress getClientAddress() {
		return getConnection().getRemoteAddress();
	}

	/** True if the client may send to non-local domains. */
	public boolean mayRelay() {
		// logged in is not enough: the user needs the send permission too
		return checkSend().getStatus() == AuthorizationResult.Status.ALLOWED || getSmtpServer().isRelayAllowed(getClientAddress());
	}

	public Transaction getTransaction() {
		return transaction;
	}

	/** MAIL: start a transaction. */
	public void setTransaction(Transaction t) {
		abortTransaction();
		transaction = t;
	}

	/** RSET, a new EHLO, or the end of the session: forget the transaction. */
	public void abortTransaction() {
		Transaction t = transaction;
		transaction = null;
		if (t != null && t.incoming != null) {
			try {
				if (t.out != null) {
					t.out.close();
				}
			} catch (IOException e) {
				// ignore
			}
			try {
				t.incoming.delete();
			} catch (IOException e) {
				// ignore
			}
		}
	}

	public MailQueue getQueue() {
		return getSmtpServer().getQueue();
	}

	/** STARTTLS: negotiate TLS and forget everything known about the client (RFC 3207 section 4.2). */
	@Override
	protected void beforeTls() throws IOException {
		flush();
	}

	@Override
	protected void afterTls() throws IOException {
		openStreams();
		helo = null;
		esmtp = false;
		logout();
		abortTransaction();
	}

	// ------------------------------------------------------------------ AUTH

	/**
	 * May this connection not log in until it uses TLS? True when it may not do anything until then
	 * (requireTls), and, unless {@link SmtpServer#isRequireTlsForLogin()} is off, on any connection
	 * without TLS.
	 *
	 * @since 2.0.0
	 */
	public boolean isAuthBlockedUntilTls() {
		return isLoginBlockedUntilTls() || (!isTls() && getSmtpServer().isRequireTlsForLogin());
	}

	/**
	 * Log in with a user name and password (SASLprep'd, RFC 4013, by parley-mail). Failed logins
	 * are counted, and answered late, by parley-net. The send permission isn't part of logging in:
	 * MAIL FROM and relaying need it ({@link #checkSend()}).
	 *
	 * @return AUTHENTICATED when the session is logged in; REFUSED for a wrong password or an
	 * unknown user (answer 535); UNAVAILABLE when the user registry can't answer now (answer 454,
	 * try again later)
	 * @throws IllegalStateException when the server has no user registry
	 * @since 2.0.0 (returned a boolean)
	 */
	public AuthenticationResult login(String user, String password) {
		return authenticate(user, password);
	}

	/**
	 * May the logged-in user send mail (the send permission, {@link SmtpCommand#SEND_PERMISSION})?
	 * MAIL FROM asks, and relaying is allowed only with it.
	 *
	 * @return ALLOWED, DENIED (also when nobody is logged in) or UNAVAILABLE
	 * @since 2.0.0
	 */
	public AuthorizationResult checkSend() {
		if (!isAuthenticated()) {
			return AuthorizationResult.denied("nobody is logged in");
		}
		return checkPermission(SmtpCommand.SEND_PERMISSION, null);
	}

	/**
	 * May the logged-in user send with this sender address (MAIL FROM, or an address in the
	 * From: header)? Allowed for the user's own address, for an alias that lists the user, and
	 * for any address when the user holds sendAs on the server as a whole
	 * ({@link SmtpCommand#SEND_AS_PERMISSION}). A session nobody is logged in to isn't checked
	 * (mail from outside, or a client in {@code relayNetworks}), nor is the null sender
	 * ({@code <>}, used for bounces).
	 * <p>
	 * The user's own address: a user name that is a full address matches it (a {@code +detail}
	 * is ignored); a bare user name ({@code tony}) matches that local part at every local domain.
	 * An alias is one a user or group has ({@link DeliveryConfig#ALIAS_PREFIX}), looked up as local delivery does (the full
	 * address, then the local part at a local domain; each with and without {@code +detail}); it
	 * lists the user when one of its members is the user's name, or the user's address at the
	 * alias's domain. Aliases are not followed into other aliases.
	 *
	 * @param address the sender; null for the null sender
	 * @return ALLOWED, DENIED (the user would need sendAs) or UNAVAILABLE (the registry can't
	 * answer now)
	 * @since 2.0.0
	 */
	public AuthorizationResult checkSender(MailAddress address) {
		if (!isAuthenticated()) {
			return AuthorizationResult.allowed("nobody is logged in: only logins are checked");
		}
		if (address == null) {
			return AuthorizationResult.allowed("the null sender");
		}
		String user = getPrincipal().getName().toLowerCase(Locale.ROOT);
		String local = address.getLocalPart().toLowerCase(Locale.ROOT);
		String domain = address.getAsciiDomain() == null ? "" : address.getAsciiDomain().toLowerCase(Locale.ROOT);
		int plus = local.indexOf('+');
		String base = plus > 0 ? local.substring(0, plus) : local;
		DeliveryConfig config = getQueue().getConfig();
		boolean localDomain = !domain.isEmpty() && config.isLocalDomain(domain);
		if (isUser(user, base, domain, localDomain)) {
			return AuthorizationResult.allowed(user + " sends as its own address");
		}
		List<String> keys = new ArrayList<>(4);
		keys.add(local + "@" + domain);
		keys.add(base + "@" + domain);
		if (localDomain) {
			keys.add(local);
			keys.add(base);
		}
		for (String key : keys) {
			List<String> members;
			try {
				members = config.findAliasMembers(key);
			} catch (IOException ex) {
				return AuthorizationResult.unavailable("the user registry can't answer now: " + ex.getMessage());
			}
			if (members == null) {
				continue;
			}
			for (String member : members) {
				String m = member.trim().toLowerCase(Locale.ROOT);
				int at = m.lastIndexOf('@');
				boolean listed = at < 0 ? isUser(user, m, domain, localDomain)
						: isUser(user, m.substring(0, at), m.substring(at + 1), config.isLocalDomain(m.substring(at + 1)));
				if (listed) {
					return AuthorizationResult.allowed(user + " is in the alias " + key);
				}
			}
			// the first alias found is the one delivery uses
			break;
		}
		return checkPermission(SmtpCommand.SEND_AS_PERMISSION, null);
	}

	/** True if the user (a lower-case name) is local@domain: by full address, or a bare name at a local domain */
	private static boolean isUser(String user, String local, String domain, boolean localDomain) {
		if (user.indexOf('@') >= 0) {
			return user.equals(local + "@" + domain);
		}
		return localDomain && user.equals(local);
	}

	/**
	 * Check the From: header of the logged-in user's message before it is signed and queued:
	 * every address in every From field must pass {@link #checkSender(MailAddress)}. A message
	 * with no From field passes (there is nothing to sign it as).
	 *
	 * @return null when it may go on; otherwise the result that stops it, with the address
	 * refused as its reason when it was DENIED
	 */
	private AuthorizationResult checkHeaderFrom(Transaction t) throws IOException {
		if (!isAuthenticated()) {
			return null;
		}
		HeaderFields header;
		try (InputStream in = new java.io.BufferedInputStream(t.incoming.getInputStream())) {
			header = HeaderFields.read(in);
		}
		for (HeaderFields.Field f : header.getAll("From")) {
			for (String text : HeaderFields.addresses(f.getValue())) {
				MailAddress address;
				try {
					address = MailAddress.parse(text, true);
				} catch (IllegalArgumentException e) {
					address = null;
				}
				AuthorizationResult r = address == null ? checkPermission(SmtpCommand.SEND_AS_PERMISSION, null)
						: checkSender(address);
				if (r.getStatus() != AuthorizationResult.Status.ALLOWED) {
					return r.getStatus() == AuthorizationResult.Status.UNAVAILABLE ? r
							: AuthorizationResult.denied(text);
				}
			}
		}
		return null;
	}

	/** Reply to an AUTH the user registry couldn't check: not counted as a failure (RFC 4954 454). */
	public void authUnavailable() throws IOException {
		reply(TEMP_AUTH_FAILURE, "4.7.0", "Temporary authentication failure, try again later");
	}

	/**
	 * Reply to a failed AUTH. The failure has been counted by parley-net; the one too many gets no
	 * 535, only the 421 goodbye ({@link #replyTooManyLoginFailures()}), and the connection is closed.
	 */
	public void authFailed() throws IOException {
		if (isTooManyLoginFailures()) {
			replyTooManyLoginFailures();
			return;
		}
		reply(AUTH_FAILED, "5.7.8", "Authentication credentials invalid");
	}

	/**
	 * The server is closing this session on its own (parley-net's idle check, its login time
	 * limit, or the server stopping): 421 with RFC 3463's 4.4.2 (timeout) or 4.3.2 (shutting
	 * down), as the session's own read timeout and stop already answer. It used to be closed
	 * with no reply.
	 */
	@Override
	public void replyClosing(us.bringardner.parley.net.server.CloseReason reason) throws IOException {
		// under the output lock, so the check and the 421 are one step: never two goodbyes
		java.util.concurrent.locks.ReentrantLock lock = getOutputLock();
		lock.lock();
		try {
			if (closing) {
				return; // already said goodbye
			}
			closing = true;
			String host = getSmtpServer().getHostname();
			switch (reason) {
				case SERVER_STOPPING:
					reply(SERVICE_NOT_AVAILABLE, "4.3.2", host + " Service shutting down");
					break;
				case LOGIN_TIME_LIMIT:
					reply(SERVICE_NOT_AVAILABLE, "4.4.2", host + " Error: no login in time");
					break;
				default:
					reply(SERVICE_NOT_AVAILABLE, "4.4.2", host + " Error: timeout exceeded");
					break;
			}
			flush();
		} finally {
			lock.unlock();
		}
	}

	/** The goodbye after too many failed logins; the connection is closed after it. */
	@Override
	protected void replyTooManyLoginFailures() throws IOException {
		reply(SERVICE_NOT_AVAILABLE, "4.7.0", "Too many authentication failures");
		closing = true;
	}

	// ------------------------------------------------------------------ message content

	/** The protocol for the Received header (RFC 3848, RFC 6531). */
	private String protocol(Transaction t) {
		String p = t.smtpUtf8 ? "UTF8SMTP" : esmtp ? "ESMTP" : "SMTP";
		if (!t.smtpUtf8 && !esmtp) {
			return p;
		}
		if (isTls()) {
			p += "S";
		}
		if (isAuthenticated()) {
			p += "A";
		}
		return p;
	}

	/** Start the content of a transaction: the queue file with our Received header. */
	private void openContent(Transaction t) throws IOException {
		t.id = MailQueue.newId();
		t.incoming = getQueue().incoming(t.id);
		t.out = IoUtils.buffered(t.incoming.getOutputStream());
		String client = getClientAddress().getHostAddress();
		if (client.indexOf(':') >= 0) {
			int zone = client.indexOf('%');
			client = "IPv6:" + (zone > 0 ? client.substring(0, zone) : client);
		}
		StringBuilder r = new StringBuilder("Received: from ").append(helo == null ? "unknown" : sanitize(helo))
				.append(" ([").append(client).append("])\r\n\tby ").append(getSmtpServer().getHostname())
				.append(" (Parley) with ").append(protocol(t)).append(" id ").append(t.id);
		if (t.recipients.size() == 1) {
			r.append("\r\n\tfor <").append(t.recipients.get(0).getAddress()).append('>');
		}
		r.append("; ").append(new Rfc2822Date()).append("\r\n");
		t.out.write(r.toString().getBytes(StandardCharsets.UTF_8));
	}

	/** DATA: read the content, queue the message and reply. */
	public void receiveData(Transaction t) throws IOException {
		openContent(t);
		SmtpInput.DataResult result;
		SmtpStreams.CrlfOutputStream crlf = new SmtpStreams.CrlfOutputStream(t.out);
		try {
			result = in.readData(crlf, getSmtpServer().getMaxMessageSize());
			crlf.finish();
		} finally {
			t.out.close();
			t.out = null;
		}
		if (result.tooLarge) {
			abortTransaction();
			reply(EXCEEDED_STORAGE, "5.3.4", "Message size exceeds fixed limit");
			return;
		}
		finish(t);
	}

	/** BDAT: one chunk; the last one queues the message. */
	public void receiveChunk(Transaction t, long size, boolean last) throws IOException {
		if (t.out == null && !t.tooLarge) {
			openContent(t);
		}
		t.bdatUsed = true;
		long max = getSmtpServer().getMaxMessageSize();
		if (t.tooLarge || t.chunked + size > max) {
			t.tooLarge = true;
			in.readFully(size, null);
		} else {
			in.readFully(size, t.out);
			t.chunked += size;
		}
		if (!last) {
			if (t.tooLarge) {
				reply(EXCEEDED_STORAGE, "5.3.4", "Message size exceeds fixed limit");
				abortTransaction();
			} else {
				reply(OK, "2.0.0", size + " octets received");
			}
			return;
		}
		if (t.tooLarge) {
			abortTransaction();
			reply(EXCEEDED_STORAGE, "5.3.4", "Message size exceeds fixed limit");
			return;
		}
		t.out.close();
		t.out = null;
		if (t.body != QueueEntry.Body.BINARY) {
			normalize(t);
		}
		finish(t);
	}

	/** Make a BDAT message's line ends CRLF (except BINARYMIME content). */
	private void normalize(Transaction t) throws IOException {
		FileSource src = t.incoming;
		FileSource dst = getQueue().incoming(t.id + "n");
		try (InputStream i = IoUtils.buffered(src.getInputStream());
				OutputStream o = IoUtils.buffered(dst.getOutputStream());
				SmtpStreams.CrlfOutputStream c = new SmtpStreams.CrlfOutputStream(o)) {
			i.transferTo(c);
		}
		src.delete();
		if (!dst.renameTo(src)) {
			throw new IOException("Can't store the message");
		}
	}

	/** Check the headers, add the Date and Message-ID a client that may relay left out, queue the message and reply 250. */
	private void finish(Transaction t) throws IOException {
		HeaderScan scan = HeaderScan.of(t.incoming);
		if (scan.received > getSmtpServer().getMaxHops()) {
			abortTransaction();
			reply(TRANSACTION_FAILED, "5.4.6", "Too many hops; a mail loop?");
			return;
		}
		if (mayRelay() && (!scan.date || !scan.messageId)) {
			// a client that may relay is a user's mail program: RFC 6409 section 8.2 and 8.3
			StringBuilder add = new StringBuilder();
			if (!scan.date) {
				add.append("Date: ").append(new Rfc2822Date()).append("\r\n");
			}
			if (!scan.messageId) {
				add.append("Message-ID: <").append(t.id).append('.').append(Long.toHexString(RANDOM.nextLong() & Long.MAX_VALUE))
						.append('@').append(getSmtpServer().getHostname()).append(">\r\n");
			}
			insertAfterTrace(t, add.toString());
		}
		// the logged-in user's From: header, before the message is signed as that domain
		AuthorizationResult from = checkHeaderFrom(t);
		if (from != null) {
			abortTransaction();
			if (from.getStatus() == AuthorizationResult.Status.UNAVAILABLE) {
				logError("Can't check whether " + getPrincipal().getName() + " may send as the From: header's address: " + from.getReason());
				reply(LOCAL_ERROR, "4.7.0", "The " + SmtpCommand.SEND_AS + " permission can't be checked now, try again later");
			} else {
				reply(MAILBOX_UNAVAILABLE, "5.7.1", "From: <" + sanitize(from.getReason()) + "> refused: "
						+ reportMissingPermission("DATA From: <" + sanitize(from.getReason()) + ">", SmtpCommand.SEND_AS_PERMISSION));
			}
			return;
		}
		boolean quarantine = false;
		if (mayRelay()) {
			// our own users' mail: sign it with the key of its From domain, if any
			getQueue().dkimSign(t.id, t.incoming);
		} else {
			AuthResults auth = addAuthenticationResults(t);
			DmarcResult dmarc = auth == null ? null : auth.dmarc;
			DmarcRecord.Policy applied = DmarcRecord.Policy.NONE;
			String override = null;
			// the access lists: every recipient in a local domain has an allow entry for the message (the scanner is skipped),
			// or for the client's address (a failed DMARC check isn't enforced either)
			boolean scanExempt = t.localRecipients > 0 && t.allowedRecipients == t.localRecipients;
			boolean authExempt = t.localRecipients > 0 && t.addressAllowedRecipients == t.localRecipients;
			if (dmarc != null && dmarc.getResult() == DmarcResult.Result.FAIL && getQueue().getConfig().getDmarc().isEnforce()) {
				applied = dmarc.getDisposition();
				if (applied != DmarcRecord.Policy.NONE && authExempt) {
					applied = DmarcRecord.Policy.NONE;
					override = "allowed by an access list entry for " + getClientAddress().getHostAddress();
				} else if (applied != DmarcRecord.Policy.NONE && trustedArc(auth.arc)) {
					// a trusted intermediary vouches for the original authentication (RFC 8617 section 7.2)
					applied = DmarcRecord.Policy.NONE;
					override = auth.arc.toReportComment();
				}
			}
			if (dmarc != null) {
				report(t, auth, applied, override);
			}
			if (applied == DmarcRecord.Policy.REJECT) {
				abortTransaction();
				reply(MAILBOX_UNAVAILABLE, "5.7.1", "Rejected by the DMARC policy of " + dmarc.getFromDomain());
				return;
			}
			quarantine = applied == DmarcRecord.Policy.QUARANTINE;
			Spam.Outcome spam = scanExempt ? Spam.Outcome.NONE : checkSpam(t);
			if (spam.action == SpamVerdict.Action.REJECT) {
				abortTransaction();
				reply(MAILBOX_UNAVAILABLE, "5.7.1", spam.text);
				return;
			}
			if (spam.action == SpamVerdict.Action.DEFER) {
				abortTransaction();
				reply(LOCAL_ERROR, "4.7.1", spam.text);
				return;
			}
			if (!spam.headers.isEmpty()) {
				HeaderRewriter.insertAfterFirst(t.incoming, getQueue().incoming(t.id + "s"), spam.headers,
						f -> Spam.isSpamHeader(f.getName()));
			}
			quarantine |= spam.action == SpamVerdict.Action.QUARANTINE;
		}
		QueueEntry e = new QueueEntry(t.id);
		e.setQuarantine(quarantine);
		e.setInbound(!mayRelay());
		e.setFrom(t.from);
		e.setBody(t.body);
		e.setSmtpUtf8(t.smtpUtf8);
		e.setRet(t.ret);
		e.setEnvid(t.envid);
		long size = t.incoming.length();
		e.setSize(size);
		e.setSubmitter(isAuthenticated() ? getPrincipal().getName() : null);
		for (QueuedRecipient r : t.recipients) {
			e.addRecipient(r);
		}
		FileSource incoming = t.incoming;
		t.incoming = null;
		transaction = null;
		try {
			getQueue().commit(e, incoming);
		} catch (IOException ex) {
			incoming.delete();
			throw ex;
		}
		// The link between this session and the message's later life in the queue: the queue's
		// own lines start with the queue ID
		logInfo(queuedLine(t, size));
		reply(OK, "2.0.0", "Ok: queued as " + t.id);
	}

	/** "Queued MWC3C9SW14D56 from <a@x.test> to <b@y.test>, <c@y.test> (1234 bytes)"; at most 10 recipients are named. */
	private static String queuedLine(Transaction t, long size) {
		StringBuilder ret = new StringBuilder("Queued ").append(t.id).append(" from <").append(t.from == null ? "" : t.from.toString()).append("> to ");
		int n = 0;
		for (QueuedRecipient r : t.recipients) {
			if (n == 10) {
				ret.append(" and ").append(t.recipients.size() - n).append(" more");
				break;
			}
			ret.append(n == 0 ? "<" : ", <").append(r.getAddress()).append('>');
			n++;
		}
		ret.append(" (").append(size).append(" bytes)");
		// what a client sent is logged without control characters, so it can't start a log line of its own
		for (int i = 0; i < ret.length(); i++) {
			char c = ret.charAt(i);
			if (c < 0x20 || c == 0x7f) {
				ret.setCharAt(i, '?');
			}
		}
		return ret.toString();
	}

	/**
	 * SPF (RFC 7208) for MAIL FROM, or for the HELO name when the
	 * reverse-path is null. Null if SPF checking is off or the client is
	 * authenticated or trusted.
	 */
	public SpfResult checkSpf(MailAddress from) {
		Spf spf = getQueue().getConfig().getSpf();
		if (!spf.isCheck() || mayRelay()) {
			return null;
		}
		try {
			String sender = from == null ? null : from.getLocalPart() + "@" + from.getAsciiDomain();
			return spf.checker(getSmtpServer().getHostname()).checkMailFrom(getClientAddress(), sender, helo);
		} catch (RuntimeException e) {
			logError("SPF check failed", e);
			return null;
		}
	}

	/** The spam check of a message from outside (see {@link Spam}); {@link Spam.Outcome#NONE} if no filter applies. */
	private Spam.Outcome checkSpam(Transaction t) throws IOException {
		Spam spam = getSmtpServer().getSpam();
		Map<String, String> overrides = getQueue().getConfig().getSpamDomains();
		if (!spam.isActive(overrides)) {
			return Spam.Outcome.NONE;
		}
		List<String> rcpts = new ArrayList<>();
		for (QueuedRecipient r : t.recipients) {
			rcpts.add(r.getAddress().getLocalPart() + "@" + r.getAddress().getAsciiDomain());
		}
		String from = t.from == null ? "" : t.from.getLocalPart() + "@" + t.from.getAsciiDomain();
		FileSource incoming = t.incoming;
		return spam.check(new SpamRequest(getClientAddress(), helo, from, rcpts, null, getSmtpServer().getHostname(), t.id,
				incoming.length(), incoming::getInputStream), overrides);
	}

	/**
	 * Record the SPF result (Received-SPF, RFC 7208 section 9.1), verify the
	 * message's DKIM signatures, evaluate DMARC (RFC 7489), and put the results
	 * in an Authentication-Results field (RFC 8601) after our Received field.
	 * Authentication-Results and Received-SPF fields that claim to be from
	 * this server are removed (section 5).
	 *
	 * @return the results (null if nothing is checked)
	 */
	private AuthResults addAuthenticationResults(Transaction t) throws IOException {
		DeliveryConfig config = getQueue().getConfig();
		boolean dkim = config.getDkim().isVerify();
		boolean dmarcOn = config.getDmarc().isCheck();
		boolean arcOn = config.getArc().isVerify();
		if (t.spf == null && !dkim && !dmarcOn && !arcOn) {
			return null;
		}
		String host = getSmtpServer().getHostname();
		List<DkimResult> results = new ArrayList<>();
		if (dkim) {
			try (InputStream i = IoUtils.buffered(t.incoming.getInputStream())) {
				results = config.getDkim().verify(i);
			} catch (IOException | RuntimeException e) {
				logError("DKIM verification of " + t.id + " failed", e);
			}
		}
		ArcResult arc = null;
		if (arcOn) {
			try (InputStream i = IoUtils.buffered(t.incoming.getInputStream())) {
				arc = config.getArc().verifier(config.getDkim()).verify(i);
			} catch (IOException | RuntimeException e) {
				logError("ARC validation of " + t.id + " failed", e);
			}
		}
		DmarcResult dmarc = null;
		HeaderFields headers = null;
		if (dmarcOn) {
			try (InputStream i = IoUtils.buffered(t.incoming.getInputStream())) {
				headers = HeaderFields.read(i);
				dmarc = config.getDmarc().checker().check(headers, t.spf, results);
			} catch (IOException | RuntimeException e) {
				logError("DMARC check of " + t.id + " failed", e);
			}
		}
		StringBuilder fields = new StringBuilder();
		if (t.spf != null) {
			fields.append("Received-SPF: ").append(t.spf.toReceivedSpf(host)).append("\r\n");
		}
		StringBuilder ar = new StringBuilder("Authentication-Results: ").append(host);
		if (t.spf != null) {
			ar.append(";\r\n\t").append(t.spf.toAuthResults());
		}
		if (dkim) {
			for (DkimResult r : results) {
				ar.append(";\r\n\t").append(r.toAuthResults());
			}
		}
		if (dmarc != null) {
			ar.append(";\r\n\t").append(dmarc.toAuthResults());
		}
		if (arc != null) {
			// the chain status our seal records (cv=) when the message is forwarded
			ar.append(";\r\n\t").append(arc.toAuthResults(clientIp()));
		}
		fields.append(ar).append("\r\n");
		HeaderRewriter.insertAfterFirst(t.incoming, getQueue().incoming(t.id + "a"), fields.toString(),
				f -> (f.is("Authentication-Results") && host.equalsIgnoreCase(authServId(f.getValue())))
						|| (f.is("Received-SPF") && t.spf != null && claimsReceiver(f.getValue(), host)));
		return new AuthResults(dmarc, results, arc, headers, ar.substring("Authentication-Results: ".length()));
	}

	/** The client's address without an IPv6 zone. */
	private String clientIp() {
		String ip = getClientAddress().getHostAddress();
		int zone = ip.indexOf('%');
		return zone > 0 ? ip.substring(0, zone) : ip;
	}

	/** True if a chain passed and its newest seal is from a trusted sealer (organizational domains compared). */
	private boolean trustedArc(ArcResult arc) {
		if (arc == null || !arc.isPass()) {
			return false;
		}
		DeliveryConfig config = getQueue().getConfig();
		List<String> trusted = config.getArc().getTrustedSealers();
		if (trusted.isEmpty()) {
			return false;
		}
		us.bringardner.parley.smtp.dmarc.PublicSuffixList psl = config.getDmarc().getPublicSuffixList();
		String sealer = psl.organizationalDomain(arc.getLatestSealDomain());
		if (sealer == null) {
			return false;
		}
		for (String d : trusted) {
			if (sealer.equalsIgnoreCase(psl.organizationalDomain(d))) {
				return true;
			}
		}
		return false;
	}

	/** What addAuthenticationResults found. */
	private static final class AuthResults {
		final DmarcResult dmarc;
		final List<DkimResult> dkim;
		final ArcResult arc;
		final HeaderFields headers;
		final String authResults;

		AuthResults(DmarcResult dmarc, List<DkimResult> dkim, ArcResult arc, HeaderFields headers, String authResults) {
			this.dmarc = dmarc;
			this.dkim = dkim;
			this.arc = arc;
			this.headers = headers;
			this.authResults = authResults;
		}
	}

	/** Pass a DMARC evaluation to the reporter (aggregate and failure reports). */
	private void report(Transaction t, AuthResults auth, DmarcRecord.Policy applied, String override) {
		try {
			String from = t.from == null ? null : t.from.getLocalPart() + "@" + t.from.getAsciiDomain();
			getQueue().getConfig().getDmarc().getReporter().evaluated(auth.dmarc, getClientAddress(), from, t.spf, auth.dkim, applied,
					auth.headers, auth.authResults, override);
		} catch (RuntimeException e) {
			logError("DMARC report for " + t.id + " failed", e);
		}
	}

	/** True if a Received-SPF value names this server as the receiver (a forged one). */
	static boolean claimsReceiver(String value, String host) {
		String v = value.toLowerCase(java.util.Locale.ROOT);
		String h = host.toLowerCase(java.util.Locale.ROOT);
		return v.contains("receiver=" + h + ";") || v.contains("receiver=" + h + " ") || v.endsWith("receiver=" + h)
				|| v.contains("(" + h + ":");
	}

	/** The authserv-id of an Authentication-Results value: the text before the first ';' (version and comments removed). */
	static String authServId(String value) {
		String v = HeaderFields.stripComments(value);
		int semi = v.indexOf(';');
		String id = (semi < 0 ? v : v.substring(0, semi)).trim();
		int sp = id.indexOf(' ');
		return sp < 0 ? id : id.substring(0, sp); // "host 1" has a version
	}

	/** Add header lines after our Received header (the first header). */
	private void insertAfterTrace(Transaction t, String headers) throws IOException {
		FileSource src = t.incoming;
		FileSource dst = getQueue().incoming(t.id + "h");
		try (InputStream i = IoUtils.buffered(src.getInputStream());
				OutputStream o = IoUtils.buffered(dst.getOutputStream())) {
			copyInsertingAfterTrace(i, o, headers.getBytes(StandardCharsets.UTF_8));
		}
		src.delete();
		if (!dst.renameTo(src)) {
			throw new IOException("Can't store the message");
		}
	}

	/**
	 * Copy {@code in} to {@code out} with {@code added} after the first header field
	 * (the field ends at the first line that doesn't start with white space), a block at a time.
	 */
	static void copyInsertingAfterTrace(InputStream in, OutputStream out, byte[] added) throws IOException {
		byte[] buf = new byte[8192];
		int prev = -1;
		boolean done = false;
		int n;
		while (!done && (n = in.read(buf)) > 0) {
			int cut = -1;
			for (int k = 0; k < n; k++) {
				int b = buf[k] & 0xff;
				if (prev == '\n' && b != ' ' && b != '\t') {
					cut = k;
					break;
				}
				prev = b;
			}
			if (cut < 0) {
				out.write(buf, 0, n);
			} else {
				out.write(buf, 0, cut);
				out.write(added);
				out.write(buf, cut, n - cut);
				done = true;
			}
		}
		if (!done) {
			out.write(added);
		}
		in.transferTo(out);
	}

	/** What the header block of a message has. */
	static final class HeaderScan {
		int received;
		boolean date;
		boolean messageId;

		static HeaderScan of(FileSource f) throws IOException {
			try (InputStream in = f.getInputStream()) {
				return of(in);
			}
		}

		/** The header block of the message in {@code in}; stops at the first blank line (or after 4 MB). */
		static HeaderScan of(InputStream in) throws IOException {
			HeaderScan s = new HeaderScan();
			byte[] buf = new byte[8192];
			// only the start of a line matters, and the longest field name we look for is 11 chars
			byte[] head = new byte[12];
			int headLen = 0;
			boolean blank = true;		// nothing but white space so far on this line
			long total = 0;
			int n;
			while (total < MAX_HEADER_SCAN && (n = in.read(buf)) > 0) {
				int end = (int) Math.min(n, MAX_HEADER_SCAN - total);
				total += end;
				for (int k = 0; k < end; k++) {
					byte b = buf[k];
					if (b == '\n') {
						if (blank) {
							return s;
						}
						s.field(head, headLen);
						headLen = 0;
						blank = true;
						continue;
					}
					if ((b & 0xff) > ' ') {
						blank = false;
					}
					if (headLen < head.length) {
						head[headLen++] = b;
					}
				}
			}
			return s;
		}

		private static final long MAX_HEADER_SCAN = 4L * 1024 * 1024;

		private void field(byte[] head, int len) {
			if (startsWith(head, len, "received:")) {
				received++;
			} else if (startsWith(head, len, "date:")) {
				date = true;
			} else if (startsWith(head, len, "message-id:")) {
				messageId = true;
			}
		}

		/** Case-insensitive (ASCII) prefix test; {@code prefix} is lower case. */
		private static boolean startsWith(byte[] b, int len, String prefix) {
			if (len < prefix.length()) {
				return false;
			}
			for (int i = 0; i < prefix.length(); i++) {
				int c = b[i];
				if (c >= 'A' && c <= 'Z') {
					c += 'a' - 'A';
				}
				if (c != prefix.charAt(i)) {
					return false;
				}
			}
			return true;
		}
	}

}
