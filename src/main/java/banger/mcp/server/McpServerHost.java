package banger.mcp.server;

import java.net.BindException;
import java.net.URI;
import java.util.List;

import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.eclipse.jetty.ee11.servlet.ServletContextHandler;
import org.eclipse.jetty.ee11.servlet.ServletHolder;
import org.eclipse.jetty.server.Server;
import org.eclipse.jetty.server.ServerConnector;
import org.eclipse.jetty.util.thread.QueuedThreadPool;

import io.modelcontextprotocol.server.transport.DefaultServerTransportSecurityValidator;
import io.modelcontextprotocol.server.transport.ServerHttpHeaderValidator;

/**
 * Embedded HTTP server exposing a {@link ToolRegistry} over MCP Streamable HTTP at
 * {@code http://127.0.0.1:<port>/mcp}. Has no Ghidra dependencies.
 */
public final class McpServerHost {

	public static final String ENDPOINT = "/mcp";
	public static final String LOOPBACK = "127.0.0.1";

	private static final Logger LOG = LogManager.getLogger(McpServerHost.class);

	/**
	 * Binding to loopback keeps other machines out. Checking the Host header blocks DNS
	 * rebinding from web pages, and the default Origin policy rejects any browser Origin.
	 */
	private static final ServerHttpHeaderValidator HEADER_VALIDATOR =
		DefaultServerTransportSecurityValidator.builder()
				.allowedHosts(List.of(LOOPBACK + ":*", "localhost:*", "[::1]:*"))
				.build();

	private final ToolRegistry registry;
	private final ServerInfo info;
	private final int requestedPort;
	private volatile String bearerToken;

	private Server jetty;
	private ModernAdapter modern;
	private LegacyAdapter legacy;
	private int boundPort = -1;

	/**
	 * @param registry the tools to serve
	 * @param info     identity advertised to clients
	 * @param port     TCP port on the loopback interface; 0 picks a free port
	 */
	public McpServerHost(ToolRegistry registry, ServerInfo info, int port) {
		this.registry = registry;
		this.info = info;
		this.requestedPort = port;
	}

	/** Requires {@code Authorization: Bearer <token>} on every request; null disables. Set before start. */
	public McpServerHost bearerToken(String token) {
		this.bearerToken = token;
		return this;
	}

	public synchronized void start() throws Exception {
		if (jetty != null) {
			return;
		}
		quietDependencyLogging();
		QueuedThreadPool threads = new QueuedThreadPool(32, 2);
		threads.setName("banger-mcp");
		threads.setDaemon(true);

		Server server = new Server(threads);
		ServerConnector connector = new ServerConnector(server);
		connector.setHost(LOOPBACK);
		connector.setPort(requestedPort);
		server.addConnector(connector);

		modern = new ModernAdapter(registry, info, ENDPOINT, HEADER_VALIDATOR);
		legacy = new LegacyAdapter(registry, info, ENDPOINT, HEADER_VALIDATOR);

		ServletContextHandler context = new ServletContextHandler();
		context.setContextPath("/");
		ServletHolder holder =
			new ServletHolder("mcp",
				new ProtocolRouter(modern.servlet(), legacy.servlet(), bearerToken));
		holder.setAsyncSupported(true);
		context.addServlet(holder, ENDPOINT);
		server.setHandler(context);

		try {
			server.start();
		}
		catch (Exception e) {
			closeAdapters();
			server.stop();
			if (rootCause(e) instanceof BindException) {
				throw new BindException("Port " + requestedPort + " on " + LOOPBACK +
					" is already in use. Choose another port for BangerMCP.");
			}
			throw e;
		}
		jetty = server;
		boundPort = connector.getLocalPort();
		LOG.info("BangerMCP listening on " + endpoint());
	}

	public synchronized void stop() {
		if (jetty == null) {
			return;
		}
		try {
			closeAdapters();
			jetty.stop();
		}
		catch (Exception e) {
			LOG.warn("Error stopping BangerMCP server", e);
		}
		finally {
			jetty = null;
			boundPort = -1;
		}
	}

	private void closeAdapters() {
		if (modern != null) {
			modern.close();
		}
		if (legacy != null) {
			legacy.close();
		}
	}

	public ToolRegistry registry() {
		return registry;
	}

	public synchronized boolean isRunning() {
		return jetty != null && jetty.isRunning();
	}

	/** The bound port, or -1 when stopped. */
	public synchronized int port() {
		return boundPort;
	}

	/** The MCP endpoint URL, e.g. {@code http://127.0.0.1:8790/mcp}. */
	public synchronized URI endpoint() {
		int port = boundPort > 0 ? boundPort : requestedPort;
		return URI.create("http://" + LOOPBACK + ":" + port + ENDPOINT);
	}

	/**
	 * Ghidra's log configuration sends everything at DEBUG and above to application.log, and
	 * only sets levels for its own packages. Jetty and the MCP SDK then log every request at
	 * DEBUG: about 10 MB a minute while a client is busy. This limits them to INFO unless the
	 * log configuration names them itself. The logger names come from classes, so they are
	 * correct whether or not the dependencies are relocated.
	 */
	static void quietDependencyLogging() {
		try {
			if (!(org.apache.logging.log4j.LogManager.getContext(
				false) instanceof org.apache.logging.log4j.core.LoggerContext ctx)) {
				return;
			}
			var configured = ctx.getConfiguration().getLoggers().keySet();
			for (Class<?> c : List.of(Server.class, io.modelcontextprotocol.spec.McpSchema.class)) {
				String pkg = c.getPackageName(); // org.eclipse.jetty.server, io.modelcontextprotocol.spec
				String root = pkg.substring(0, pkg.lastIndexOf('.'));
				if (!configured.contains(root)) {
					org.apache.logging.log4j.core.config.Configurator.setLevel(root,
						org.apache.logging.log4j.Level.INFO);
				}
			}
		}
		catch (LinkageError | RuntimeException e) {
			LOG.debug("Could not limit dependency logging", e);
		}
	}

	private static Throwable rootCause(Throwable t) {
		while (t.getCause() != null && t.getCause() != t) {
			t = t.getCause();
		}
		return t;
	}
}
