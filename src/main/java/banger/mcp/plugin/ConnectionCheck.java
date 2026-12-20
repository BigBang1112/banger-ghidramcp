package banger.mcp.plugin;

import java.io.IOException;
import java.net.ProxySelector;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;

import com.google.gson.JsonObject;
import com.google.gson.JsonParseException;
import com.google.gson.JsonParser;
import com.google.gson.JsonPrimitive;

import banger.mcp.server.ServerInfo;

/** Checks the connector through the same HTTP handshake used by MCP clients. */
final class ConnectionCheck {

	enum Result {
		CONNECTED("MCP connection verified."),
		UNREACHABLE("Could not reach the endpoint. Check that the server is listening."),
		AUTH_REQUIRED("The endpoint requires a bearer token."),
		AUTH_REJECTED("The endpoint rejected the bearer token. Check BangerMCP's token setting."),
		INVALID_TOKEN("The configured bearer token cannot be sent in an HTTP header."),
		WRONG_SERVER("A different MCP server answered. Check the endpoint and port."),
		PROTOCOL_ERROR("The endpoint did not return the expected MCP handshake."),
		SERVER_CHANGED("The server changed. Test the connection again.");

		private final String message;

		Result(String message) {
			this.message = message;
		}

		String message() {
			return message;
		}
	}

	private static final Duration TIMEOUT = Duration.ofSeconds(3);
	private static final String VERSION = "2025-11-25";

	private ConnectionCheck() {
	}

	/** Run off the Swing thread. The endpoint must be the URL of the local listener. */
	static Result check(URI endpoint, String token) {
		HttpRequest.Builder request = HttpRequest.newBuilder(endpoint)
				.timeout(TIMEOUT)
				.header("Content-Type", "application/json")
				.header("Accept", "application/json, text/event-stream")
				.POST(HttpRequest.BodyPublishers.ofString("""
					{"jsonrpc":"2.0","id":1,"method":"initialize","params":{
					  "protocolVersion":"%s","capabilities":{},
					  "clientInfo":{"name":"BangerMCP connection check","version":"1"}}}
					""".formatted(VERSION)));
		if (token != null) {
			try {
				request.header("Authorization", "Bearer " + token);
			}
			catch (IllegalArgumentException e) {
				return Result.INVALID_TOKEN;
			}
		}
		try (HttpClient http = HttpClient.newBuilder()
				.connectTimeout(TIMEOUT)
				.proxy(ProxySelector.of(null))
				.build()) {
			HttpResponse<String> reply =
				http.send(request.build(), HttpResponse.BodyHandlers.ofString());
			return switch (reply.statusCode()) {
				case 200 -> checkHandshake(reply.body());
				case 401 -> token == null ? Result.AUTH_REQUIRED : Result.AUTH_REJECTED;
				default -> Result.PROTOCOL_ERROR;
			};
		}
		catch (IOException e) {
			return Result.UNREACHABLE;
		}
		catch (InterruptedException e) {
			Thread.currentThread().interrupt();
			return Result.UNREACHABLE;
		}
	}

	private static Result checkHandshake(String body) {
		try {
			if (JsonParser.parseString(body) instanceof JsonObject response &&
				new JsonPrimitive("2.0").equals(response.get("jsonrpc")) &&
				new JsonPrimitive(1).equals(response.get("id")) &&
				response.get("result") instanceof JsonObject result &&
				new JsonPrimitive(VERSION).equals(result.get("protocolVersion")) &&
				result.get("serverInfo") instanceof JsonObject server &&
				server.get("name") instanceof JsonPrimitive name && name.isString()) {
				return ServerInfo.NAME.equals(name.getAsString()) ? Result.CONNECTED
						: Result.WRONG_SERVER;
			}
		}
		catch (JsonParseException e) {
			// An HTTP service on this port may respond with HTML or plain text.
		}
		return Result.PROTOCOL_ERROR;
	}
}
