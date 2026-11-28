package banger.mcp.server;

import java.io.IOException;

import jakarta.servlet.ServletConfig;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServlet;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

/**
 * Serves both MCP protocol generations on one URL.
 *
 * <p>The 2026-07-28 HTTP transport requires an {@code Mcp-Method} header on every request; no
 * earlier revision defines it. So the header alone decides the route, without reading the body:
 * present means modern, absent means legacy (including the legacy {@code initialize} handshake and
 * the GET a legacy client may send to open an SSE stream, which the stateless transport answers
 * with 405).
 */
final class ProtocolRouter extends HttpServlet {

	static final String MCP_METHOD_HEADER = "Mcp-Method";

	private final HttpServlet modern;
	private final HttpServlet legacy;

	ProtocolRouter(HttpServlet modern, HttpServlet legacy) {
		this.modern = modern;
		this.legacy = legacy;
	}

	@Override
	public void init(ServletConfig config) throws ServletException {
		super.init(config);
		modern.init(config);
		legacy.init(config);
	}

	@Override
	protected void service(HttpServletRequest req, HttpServletResponse resp)
			throws ServletException, IOException {
		HttpServlet target = req.getHeader(MCP_METHOD_HEADER) != null ? modern : legacy;
		target.service(req, resp);
	}

	@Override
	public void destroy() {
		try {
			modern.destroy();
		}
		finally {
			legacy.destroy();
		}
	}
}
