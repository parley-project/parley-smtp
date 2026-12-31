package us.bringardner.parley.smtp.server;

import java.io.IOException;
import java.io.InputStream;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import us.bringardner.parley.json.PlainJson;
import us.bringardner.parley.net.server.WebInterface;
import us.bringardner.parley.smtp.queue.MailQueue;
import us.bringardner.parley.smtp.queue.MailQueueBean;
import us.bringardner.parley.smtp.queue.QueuedMessageInfo;
import us.bringardner.parley.smtp.queue.QueuedRecipientInfo;

/**
 * The SMTP server's web page: the messages waiting in its queue, which can be read, tried again or deleted.
 * <p>
 * Requests, their answers JSON:
 * <ul>
 * <li>{@code GET /queue}: the oldest {@value #MAX_LISTED} messages and how many there are</li>
 * <li>{@code GET /queue/<id>}: the text of a message, the start of a long one</li>
 * <li>{@code POST /flush}: try every message now</li>
 * <li>{@code POST /queue/<id>/retry}, {@code POST /queue/<id>/delete}</li>
 * </ul>
 * A change is answered with the queue as {@code GET /queue} gives it.
 */
class SmtpWebInterface implements WebInterface {

	static final int MAX_LISTED = 500;
	static final int MAX_MESSAGE_VIEW = 256 * 1024;

	private final SmtpServer server;

	SmtpWebInterface(SmtpServer server) {
		this.server = server;
	}

	@Override
	public byte[] resource(String name) {
		if (!SCRIPT.equals(name) && !STYLES.equals(name)) {
			return null;
		}
		try (InputStream in = SmtpWebInterface.class.getResourceAsStream("web/" + name)) {
			return in == null ? null : in.readAllBytes();
		} catch (IOException e) {
			server.logError("Can't read the page file " + name, e);
			return null;
		}
	}

	@Override
	public String call(String method, String path, String body, String user) {
		// the JSON implementation is found through the context class loader: this server's, which sees it also when
		// the server came from a plugin folder and the thread that calls did not
		Thread thread = Thread.currentThread();
		ClassLoader callers = thread.getContextClassLoader();
		thread.setContextClassLoader(SmtpWebInterface.class.getClassLoader());
		try {
			return PlainJson.write(answer(method, path == null ? "" : path, user));
		} catch (IOException e) {
			server.logError("The web request " + method + " " + path + " failed", e);
			throw new IllegalStateException("The request failed, see the SMTP server's log: " + e.getMessage());
		} finally {
			thread.setContextClassLoader(callers);
		}
	}

	private Object answer(String method, String path, String user) throws IOException {
		MailQueue mail = server.getQueue();
		MailQueueBean queue = new MailQueueBean(mail, null);
		String[] p = path.substring(path.startsWith("/") ? 1 : 0).split("/");
		boolean get = "GET".equals(method);
		boolean post = "POST".equals(method);
		if (get && p.length == 1 && p[0].equals("queue")) {
			return list(queue);
		}
		if (get && p.length == 2 && p[0].equals("queue")) {
			return message(queue, p[1]);
		}
		if (post && p.length == 1 && p[0].equals("flush")) {
			queue.flush();
			server.logInfo(user + " told the queue to try every message now");
			return list(queue);
		}
		if (post && p.length == 3 && p[0].equals("queue") && p[2].equals("retry")) {
			if (!queue.retry(p[1])) {
				throw gone(p[1]);
			}
			server.logInfo(user + " told the queue to try " + p[1] + " now");
			return list(queue);
		}
		if (post && p.length == 3 && p[0].equals("queue") && p[2].equals("delete")) {
			if (!queue.delete(p[1])) {
				if (queue.getMessage(p[1]) == null) {
					throw gone(p[1]);
				}
				throw new IllegalStateException("The message is being delivered right now; try again in a moment");
			}
			server.logInfo(user + " deleted " + p[1] + " from the queue");
			return list(queue);
		}
		throw new IllegalArgumentException("Unknown request " + method + " " + path);
	}

	private static IllegalArgumentException gone(String id) {
		return new IllegalArgumentException("The message " + id + " is no longer in the queue");
	}

	private Map<String, Object> list(MailQueueBean queue) {
		List<QueuedMessageInfo> all = queue.getMessages();
		List<Object> messages = new ArrayList<>();
		for (QueuedMessageInfo m : all.subList(0, Math.min(all.size(), MAX_LISTED))) {
			List<Object> recipients = new ArrayList<>();
			boolean pending = false;
			for (QueuedRecipientInfo r : m.getRecipients()) {
				pending |= "PENDING".equals(r.getStatus());
				Map<String, Object> to = new LinkedHashMap<>();
				to.put("address", r.getAddress());
				to.put("status", r.getStatus());
				to.put("attempts", r.getAttempts());
				to.put("lastStatus", r.getLastStatus());
				to.put("lastResult", r.getLastResult());
				recipients.add(to);
			}
			Map<String, Object> o = new LinkedHashMap<>();
			o.put("id", m.getId());
			o.put("created", m.getCreated());
			o.put("from", m.getFrom());
			o.put("submitter", m.getSubmitter());
			o.put("size", m.getSize());
			o.put("pending", pending);
			o.put("nextAttempt", m.getNextAttempt());
			o.put("recipients", recipients);
			messages.add(o);
		}
		Map<String, Object> ret = new LinkedHashMap<>();
		ret.put("running", queue.isRunning());
		ret.put("total", all.size());
		ret.put("messages", messages);
		return ret;
	}

	private Map<String, Object> message(MailQueueBean queue, String id) throws IOException {
		QueuedMessageInfo info = queue.getMessage(id);
		String text = info == null ? null : queue.readContent(id, MAX_MESSAGE_VIEW);
		if (text == null) {
			throw gone(id);
		}
		if (info.getSize() > MAX_MESSAGE_VIEW) {
			text += "\r\n\r\n[... " + (info.getSize() - MAX_MESSAGE_VIEW) + " more bytes not shown]";
		}
		Map<String, Object> ret = new LinkedHashMap<>();
		ret.put("id", id);
		ret.put("text", text);
		return ret;
	}
}
