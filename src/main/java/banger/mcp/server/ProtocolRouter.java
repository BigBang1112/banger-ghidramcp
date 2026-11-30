package banger.mcp.server;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;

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
	private final String bearerToken;

	/**
	 * @param bearerToken when non-null, every request must carry
	 *                    {@code Authorization: Bearer <token>}
	 */
	ProtocolRouter(HttpServlet modern, HttpServlet legacy, String bearerToken) {
		this.modern = modern;
		this.legacy = legacy;
		this.bearerToken = bearerToken == null || bearerToken.isBlank() ? null : bearerToken;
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
		if (bearerToken != null && !authorized(req.getHeader("Authorization"))) {
			resp.setHeader("WWW-Authenticate", "Bearer realm=\"BangerMCP\"");
			resp.sendError(HttpServletResponse.SC_UNAUTHORIZED,
				"BangerMCP requires 'Authorization: Bearer <token>'; the token is shown in " +
					"Ghidra under Edit > Tool Options > BangerMCP, and Tools > BangerMCP copies a " +
					"client configuration that includes it.");
			return;
		}
		HttpServlet target = req.getHeader(MCP_METHOD_HEADER) != null ? modern : legacy;
		target.service(req, resp);
	}

	private boolean authorized(String header) {
		if (header == null || !header.regionMatches(true, 0, "Bearer ", 0, 7)) {
			return false;
		}
		byte[] given = header.substring(7).trim().getBytes(StandardCharsets.UTF_8);
		byte[] expected = bearerToken.getBytes(StandardCharsets.UTF_8);
		return MessageDigest.isEqual(given, expected); // constant time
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
