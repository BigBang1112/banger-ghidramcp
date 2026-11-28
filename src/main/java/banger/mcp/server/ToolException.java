package banger.mcp.server;

/**
 * An error caused by the tool call itself (bad argument, unknown program, missing symbol...).
 * The message is returned to the model as an error result, so it should say how to fix the call.
 */
public class ToolException extends RuntimeException {

	public ToolException(String message) {
		super(message);
	}

	public ToolException(String message, Throwable cause) {
		super(message, cause);
	}
}
